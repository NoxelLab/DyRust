# Roadmap

With `v0.3.0`, DyRust delivers local single-machine disk reclamation (69–94%), zero-wait OS transparent in-place compression (`LZX` / `HFS` / `Btrfs zstd`), and a minimized CLI that auto-selects the optimal strategy per filesystem.

This roadmap splits upcoming work into two horizons:

- **`v0.4.0` (Implemented — Local Experience Maximization)**: unchanged workspace crate seeding across worktrees, live cross-repo deduplication with `CARGO_HOME` transparent compression and full `on disk` visibility, and `dyrust doctor` diagnostics.
- **`v0.5.0` (In Progress — Reliability & Verification Hardening)**: build-input provenance for workspace seeding (`workspace-provenance.json`), unconditional SHA-256 restore/hot verification and `DYRUST_VERIFY_PACK=1` source rehashing, child registration/generation-guarded recovery, transactional deferred `clean`, CAS durability barriers, immutable release SHA pinning with Cargo 1.91 CI checks, typed store reporting, and deterministic parser fuzzing.
- **`Future (v1.0+)` (Remote CAS & CI ⇄ Local Seeding)**: incremental crate-level remote caching and bidirectional CI-to-local seeding.

## Guiding Principles

- **Minimal public CLI**: Preserve `v0.3.0`'s minimal flag surface. Prefer automatic detection and safe defaults over new user-facing switches.
- **Non-invasive Cargo integration**: Stay compatible with stock Cargo 1.91+ (layout v1 and v2) with no `RUSTC_WRAPPER` requirement.
- **Zero false cache hits and zero data corruption**: Enforce strict allowlists, lock coordination, and safe fallback to normal Cargo compilation whenever eligibility cannot be proven.

---

## v0.4.0 Plan (Implemented)

| Track | Goal | Primary KPIs |
| --- | --- | --- |
| 1. Unchanged Workspace Crate Instant Seeding | Reuse unchanged workspace member artifacts across sibling worktrees | **60–80%** faster initial `check`/`test` (<=10% diff); **0** false cache hits |
| 2. Live Cross-Repo Auto-Dedup, `CARGO_HOME` Compression & Full Disk Visibility | Compress `CARGO_HOME` without deletion, dedup live `.rlib`/`.rmeta` even on `ext4`, and show `on disk` usage everywhere | **55–75%** `CARGO_HOME` reduction (0 re-downloads, <5% build regression); **40–70%** live `ext4` multi-repo reduction |
| 3. Build Storage & Performance Diagnostics (`dyrust doctor`) | Diagnose storage/build bottlenecks and apply safe, reversible fixes | **<1.5 s** read-only run; **<=3** public flags on `doctor`; 100% `v0.3.0` CLI/JSON compatibility |

### 1. Unchanged Workspace Crate Instant Seeding

#### Problem

`src/seed.rs` and `src/pool.rs` intentionally exclude `workspace_members` for safety. In multi-worktree workflows (such as parallel AI agents running `cargo test` or `cargo check` across branches of a large monorepo), unchanged first-party workspace crates are rebuilt from scratch in every new worktree.

#### High-Level Design

- **Eligibility and safety filter (`src/seed.rs`, `src/layout.rs`)**
  - Restrict candidates to idle sibling slots belonging to the same repository lineage with matching `toolchain_key`, matching `Cargo.lock` dependency fingerprints, and matching relative member paths.
  - Exclude units with build scripts (`build-script-*` / `run-build-script-*`), `proc-macro` targets (initially out of scope), and any unit whose `dep-info` references paths outside the workspace root or embeds the source worktree's absolute path (e.g., `CARGO_MANIFEST_DIR` or `include_str!` pointing outside the package tree).
- **Source content digest and transitive closure (`src/seed.rs`, `src/metadata.rs`, `src/store.rs`)**
  - Compute a per-member content digest over `dep-info` tracked files, the member `Cargo.toml`, and the workspace root `Cargo.toml`.
  - Fast path on clean Git worktrees via Git tree hashes; fallback to SHA-256 hashing with a 2-second racy-clean margin when working trees have uncommitted edits.
  - Require an exact transitive closure digest covering all depended-on workspace members and external `Cargo.lock` fingerprints before considering a unit seedable.
- **Cargo fingerprint compatibility and timestamp alignment (`src/seed.rs`)**
  - Gate implementation on Phase 0 verification confirming that Cargo 1.91+ (layout v1 and v2, Windows/Linux/macOS) produces identical unit hashes and workspace-relative `Fingerprint.path` entries (`lib-*.json`) across distinct worktree checkout paths.
  - Because a fresh worktree checkout assigns newer `mtime` values than the source slot's `invoked.timestamp`, refresh only the projected `invoked.timestamp` after proving full content equality of every tracked input. Never modify user source file `mtime` values.
- **Safe projection**
  - Prefer CoW reflinks (`fclonefileat` on macOS APFS, `FICLONE` on Linux Btrfs/XFS) and fall back to regular copies on non-CoW filesystems.
  - Disallow cross-slot hardlinks for mutable workspace member outputs so edits in one worktree can never corrupt another.
  - Integrate automatically into slot preparation in `src/lease.rs` without adding public CLI flags.

#### Goals

- Reduce initial `cargo check` / `cargo test` compilation time by **60–80%** on a fresh worktree with <=10% changed workspace crates in a multi-crate workspace.
- Keep added disk footprint near zero on CoW filesystems (and minimized via post-pack WOF compression on NTFS).
- Maintain **0 false cache hits**, verified across 3 OS integration tests covering 1-byte source edits, feature toggles, `RUSTFLAGS` changes, transitive dependency changes, `include_str!`, and `build.rs`.

### 2. Live Cross-Repo Auto-Dedup, `CARGO_HOME` Transparent Compression, and Full Disk Visibility

#### Problem

After compressing managed slots and referenced `target/` directories by ~79%, two major disk consumers remain:

1. `CARGO_HOME` (`registry/src`, `registry/cache`, `git/checkouts`), which can currently only be reclaimed via destructive deletion (`prune --cargo-cache`).
2. Duplicate immutable `.rlib`/`.rmeta` artifacts kept live across multiple repositories on non-CoW filesystems such as Linux `ext4`.

In addition, `dyrust status` currently shows `on disk` savings for `managed-v1` only, omitting actual on-disk bytes for external `target/` directories and `CARGO_HOME`.

#### High-Level Design

- **Non-destructive `CARGO_HOME` transparent compression (`src/cargo_home.rs`, `src/os_compress.rs`, `src/store.rs`)**
  - On filesystems supporting transparent compression (NTFS WOF `LZX`, APFS `HFS`, Btrfs `zstd`), compress `registry/src` and `git/checkouts` (plus uncompressed cache files; skip already-compressed `.crate` archives and `bin/`) in place while holding non-blocking exclusive locks on Cargo's `.package-cache` and `.package-cache-mutate`.
  - Integrate into the default auto-optimal `dyrust pack --apply` path; skip cleanly when Cargo holds the cache lock or the filesystem is unsupported.
  - Preserve offline builds with zero re-downloads while keeping `dyrust prune --cargo-cache` for full deletion.
- **Live cross-repo automatic deduplication (`src/hot.rs`, `src/store.rs`, `src/fs_util.rs`)**
  - Extend `managed-v1/hot/` and idle slot maintenance to deduplicate immutable external dependency artifacts (`is_hardlink_safe_artifact`, size >= `HOT_MIN_FILE_BYTES`) matching on `(size, SHA-256)` across repositories and slots without packing them into CAS.
  - Use CoW reflink + atomic replace on APFS/Btrfs/XFS, and strictly verified hardlink consolidation under `.dyrust-hot.lock` + `lease.lock` coordination on Linux `ext4` and same-volume NTFS (consistent with multi-root link counting in `src/os_compress.rs`).
  - Run non-blockingly during `pack --apply` and background maintenance.
- **Full `on disk` visibility in `status` (`src/scan.rs`, `src/cargo_home.rs`, `src/display.rs`)**
  - Add file-ID-deduplicated `disk_bytes` (via `file_disk_bytes`) to `scan::Totals` and `cargo_home::inspect()`.
  - Report logical vs. actual on-disk usage across `target/`, `CARGO_HOME`, and `managed-v1` in both human-readable `dyrust status` output and `--json`.

#### Goals

- Reduce `CARGO_HOME` (`registry/src`, `git/checkouts`) on-disk usage by **55–75%** on supported filesystems with **0** re-downloads and **<5%** regression in subsequent build times.
- Reduce live disk usage across 3–5 repositories on Linux `ext4` by **40–70%** with **0 s** unpack wait.
- Accurately display logical and on-disk usage across `target/`, `CARGO_HOME`, and `managed-v1` on all 3 OSes (text and `--json`).

### 3. Build Storage & Performance Diagnostics (`dyrust doctor`)

#### Problem

`dyrust status` reports size breakdowns, but does not explain *why* storage or build latency is high, detect misconfigurations (cross-drive storage, missing automation, conflicting env vars), or offer a single safe remediation entry point.

#### High-Level Design

- **Minimal CLI (`src/lib.rs`, new `src/doctor.rs`, `src/display.rs`)**
  - Add a single top-level subcommand: `dyrust doctor [--apply] [--json]`.
  - Default mode is strictly read-only and never creates the managed storage directory.
- **Rule engine (`src/doctor.rs`)**
  - Reuse `scan::analyze`, `cargo_home::inspect`, `store::inspect_readonly`, `os_compress::detect_backend`, and `setup` state checks without duplicate directory walks.
  - Emit structured findings containing `severity`, `category`, `estimated_reclaim_bytes`, `auto_fixable`, and `suggested_command`:
    1. **Debuginfo & crate bloat**: top `.pdb`/DWARF/`incremental`/`doc` consumers and recommendation for `DYRUST_STORAGE_MODE=lean` where appropriate.
    2. **Volume placement & cross-drive checks**: detect `DYRUST_STORAGE_DIR` on a different volume from `CARGO_TARGET_DIR`/workspaces (disabling hardlinks/reflinks) and low-free-space volumes.
    3. **Transparent compression & automation health**: filesystem backend capability, `policy --background`, shell hook and scheduler status, and uncompressed idle slots or `CARGO_HOME`.
    4. **Orphaned & stale state**: orphaned slots, expired `@incremental` buckets, and oversized CAS/pool state.
    5. **Environment & Cargo compatibility**: Cargo 1.91+ check, conflicting `CARGO_BUILD_BUILD_DIR`/`RUSTC_WRAPPER`/`CARGO_INCREMENTAL` settings, and platform tips (WSL `--host-volume`, Windows Defender exclusions).
- **Safe auto-remediation (`dyrust doctor --apply`)**
  - Apply only non-destructive, reversible actions (compress idle targets/`CARGO_HOME`, reclaim orphaned slots and expired `@incremental` buckets, enable `policy --background`).
  - Never modify active slots or user project files (`Cargo.toml`, source code, lockfiles).

#### Goals

- Complete read-only `dyrust doctor` in **<1.5 s** on a typical workspace.
- Pair every warning with an estimated byte savings or a concrete one-command fix (or automatic `--apply` remediation).
- Add only **1** top-level subcommand with **<=3** public flags while preserving 100% `v0.3.0` CLI and JSON compatibility.

### Implementation Phases & Verification Gates

1. **Phase 0 — Fingerprint verification spike**: Confirm Cargo 1.91+ unit hash and `Fingerprint.path` invariance across distinct worktree paths on Windows, Linux, and macOS (layout v1 and v2).
2. **Phase 1 — Disk visibility, `CARGO_HOME` compression, and live cross-repo dedup**: Ship `status` `on disk` reporting, lock-safe `CARGO_HOME` compression, and live cross-repo deduplication.
3. **Phase 2 — Unchanged workspace crate instant seeding**: Enable content-hashed transitive seeding across sibling worktrees behind Phase 0's validated allowlist.
4. **Phase 3 — `dyrust doctor`**: Add read-only diagnostics and safe `--apply` remediation.

**Verification gates**:

- 3 OS CI passing (`windows-latest`, `ubuntu-latest`, `macos-15-intel`).
- Extended multi-worktree and multi-repo real-world benchmarks in `benches/bench_real_world.py`.
- Zero-false-hit integration tests for workspace seeding.
- CLI surface regression checks (`visible_subcommand_flags_are_minimal`).

---

## Future (v1.0+): Remote CAS Sync and Bidirectional CI ⇄ Local Seeding

DyRust already stores build artifacts as profile-partitioned manifests (`archive.json` v2) backed by `toolchain_key`-scoped external crates (`pool`) and content-addressed zstd blobs (`objects/<sha256>`). Extending that layout across machines turns DyRust into a shared CI-and-local crate-level build substrate without re-uploading full `target/` tarballs or breaking `proc-macro`/`build.rs` with `RUSTC_WRAPPER`:

- **Commands**: `dyrust push` and `dyrust pull` uploading and downloading only missing SHA-256 blobs relative to a remote manifest.
- **CI ⇄ local bidirectional seeding**: Automatically seed newly cloned local workspaces (and first-time developer setups) with external dependency crates already built in CI, cutting cold builds from minutes to seconds.
- **Backends**: S3-compatible object stores (AWS S3, Cloudflare R2, MinIO), GitHub Actions Cache API, and optional self-hosted LAN cache servers.
- **Official GitHub Action**: One-line CI step that restores matching profile buckets and pushes newly produced external crates and changed workspace artifacts.
- **Open design items**:
  - Authentication and scoped read/write tokens (read-only PRs vs. writable main branch, cache poisoning protection).
  - Optional client-side encryption or namespace isolation for multi-tenant buckets.
  - Remote garbage collection and TTL coordination with `archive.json` manifests.
  - Deterministic key scoping across `rustc` version, target triple, `RUSTFLAGS`, and `CARGO_HOME` paths.
