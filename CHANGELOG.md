# Changelog

## 0.5.0 - 2026-12-28

- Record and verify exact workspace build-input provenance (`workspace-provenance.json` v2 with per-unit artifact/fingerprint SHA-256 `file_digests`, tracked input SHA-256 verification, and transitive workspace dependency digests); failed builds invalidate provenance and incomplete pre-build snapshots suppress fresh attribution.
- Enforce unconditional SHA-256 verification on CAS restore and hot reuse, hash live source files before accepting `index.json` hits during default packing, and run full existing-blob verification under `DYRUST_VERIFY_PACK=1`.
- Harden child registration and generation-guarded recovery, add transactional deferred `clean`, and quarantine unsafe seed/restore rollbacks with `seed-pending.json` and `restore-pending.json` (excluded from donor selection, packing, shared compression, live dedup, pool harvesting, and automatic eviction/reclamation) until strictly unscoped `dyrust clean` or `prune --all --apply`.
- Add CAS and adoption durability barriers with identity-verified atomic no-replace publication (`fsync` directory barriers on Unix; `FILE_ATTRIBUTE_TEMPORARY` clear, `FlushFileBuffers`, and `MOVEFILE_WRITE_THROUGH` on Windows), plus ownership-checked staging and safe cleanup guards.
- Introduce typed store reporting (`src/store/model.rs`), add deterministic parser and blob-decode fuzz tests (`src/fuzz_tests.rs`), pin release workflow builds to immutable tag commit SHAs, and add Cargo 1.91 boundary CI checks.
- Split `src/fs_util.rs` into `src/fs_util/{mod,locks,reflink,atomic,remove,tests}.rs`, simplify redundant guards, deduplicate shared atomic/CLI/pack/compression/lock/seeding helpers, and decompose long functions across `auto`, `doctor`, `display`, and `setup`.
- Fix `verify_pack_rehashes_source_replaced_with_same_size_and_mtime` to locate `.rmeta` artifacts recursively under `target/debug` for Cargo layout v2 compatibility.
- Unlock file locks explicitly on drop (`LockGuard`) so transient descriptor inheritance across concurrent Unix subprocess spawns cannot leave `flock` held after release.

## 0.4.0 - 2026-12-27

- Add unchanged workspace crate instant seeding across sibling Git worktrees sharing repository lineage, `toolchain_key`, root manifests, and external `Cargo.lock` fingerprints (layout v1 and v2), using strict `.d`/`dep-*`/`CheckDepInfo` validation, Git tree hash fast path with a 2-second racy-clean margin and SHA-256 fallback, transitive dependency closure checks, and CoW/copy-only projection (no cross-slot hardlinks for mutable member outputs).
- Add non-destructive `CARGO_HOME` transparent compression (`registry/src`, `git/checkouts`, and uncompressed files in `registry/cache`, skipping precompressed archives and `bin/`) under non-blocking exclusive `.package-cache` / `.package-cache-mutate` locks during default auto-optimal `pack --apply`.
- Add live cross-repo deduplication of immutable external artifacts (`size >= HOT_MIN_FILE_BYTES`, matching `(size, SHA-256)`) across idle slots using CoW reflinks or verified same-volume hardlink replacement during `pack --apply` and maintenance.
- Report file-ID-deduplicated actual `on disk` bytes alongside logical bytes across `target/`, `CARGO_HOME`, and `managed-v1` in `dyrust status` (text and `--json`).
- Add `dyrust doctor [--apply] [--json]` providing read-only diagnostics across debuginfo bloat, volume placement, compression/automation health, stale state, and Cargo/environment compatibility, with non-destructive, reversible `--apply` optimizations.
- Extend `benches/bench_real_world.py` with the `workspace_worktrees` scenario plus `live_dedup_*` and `doctor_ms` metrics.
- Harden workspace seeding by including `.gitignore`d files (`git status --ignored=matching`) so ignored `include_str!` assets fall back to SHA-256 verification.
- Harden concurrency and read-only inspection: tolerate disappearing temp files during concurrent `pack` walks, add lock-free/write-free `Store::open_readonly` for `status` and `doctor`, and report legacy or corrupt `incompatible_slots` without mutating the store while keeping write operations fail-closed.
- Optimize `dyrust doctor` on large shared `CARGO_TARGET_DIR` and `CARGO_HOME` installations (skipping redundant disk-size/handle queries and `registry/cache` walks) and eliminate redundant full-tree walks in `pack`.
- Deduplicate shared filesystem and parallel walker helpers into `src/fs_util.rs`, modularize `src/pack/`, `src/store/`, and `tests/storage/`, enforce `unsafe_op_in_unsafe_fn = "deny"` and `undocumented_unsafe_blocks = "deny"`, remove all non-test `.unwrap()`/`.expect()`/`panic!` calls from `src/`, and expand parser boundary and malformed-input unit tests.
- Guard child Cargo execution against `SIGINT` / `CTRL_C_EVENT` so `dyrust` waits for Cargo exit and cleanly finishes leases (removing `child.json`), make `Store::inventory_except` two-pass so write commands fail closed before mutating any slot on legacy/corrupt metadata, fix `doctor --apply` on uninitialized or incompatible stores (with accurate `auto_fixable` detection for unmanaged targets), and compare Win32 volume serial numbers in `fs_util::same_volume`.
- Cache destination Git tree queries in `workspace_seed` (with per-sibling `src_git_rel`), enforce panic-free production Clippy lints (`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`) in CI, add MSRV `1.88` CI verification, upgrade GitHub Actions workflows to Node 24, trim `Cargo.toml` packaging excludes, add unit tests for `lease`, `store::pack_ops`, and `store::cli`, and split `store`, `pack`, `seed`, and `workspace_seed` into focused submodules.
- Make `doctor --apply` orphan reclamation fail-closed on corrupt `pool/index.json` (checked before rewriting `policy.json`), eliminate the redundant pre-lock `CARGO_HOME` walk during `pack --apply` (locking first and reporting locked `before_logical_bytes`), and roll back replaced macOS APFS hardlink peers if a multi-peer replacement fails mid-way.
- Fix `low_free_space` reporting `0 B` when only `host_free_bytes` is present, let `scan --pack --apply` continue past per-project errors while exiting non-zero, unify `CARGO_TARGET_DIR` / `CARGO_BUILD_TARGET_DIR` resolution, detect installed hooks across both PowerShell 7 and 5.1 profiles on Windows, replace truncating integer casts with checked/saturating conversions (enforced in CI via `cast_possible_truncation`, `cast_sign_loss`, and `cast_possible_wrap`), and add `v0.4.0` `workspace_worktrees` and `doctor` measurements to `BENCHMARKS.md`.
- Add cooperative foreground preemption for background packing (`.dyrust-yield`, interruptible size/snapshot/dedup/compression walks, `DYRUST_BUSY_WAIT_SECS` with wait notice, lightweight yielded reporting, fail-closed `bg-status.json` recording surfaced by `dyrust doctor`, and `DYRUST_DEBUG=1` tracing).
- Add `quarantine/` retention and reclamation lifecycle in `prune` (filename-timestamp age tracking, inode-refcounted and external-hardlink-safe reclamation separated from managed `max_size` reduction, safe skipping of non-file/symlink orphan entries) and `pool/index.json` missing-blob repair preserving crates on transient I/O errors.
- Protect stale-slot recovery against PID reuse (`ChildRecord { pid, start_time }` in `child.json`, backward-compatible with legacy bare PIDs), keep recovery O(1) without scanning `target/` under the global lock, mask `SIGTERM` on detached GC threads, and forward Unix `SIGTERM` (via `waitid(..., WNOWAIT)` with safe `try_wait()` fallback) and Windows `CTRL_BREAK_EVENT`.
- Align uninitialized and initialized JSON schemas (`status --json`, `policy --json`), add a multi-process concurrency stress test (`tests/storage/stress.rs`), add native ARM64 `macos-15` CI and `actions/attest@v4` release provenance attestation, trigger first-time per-profile seeding, preserve comments and reject duplicate keys in VS Code JSONC/JSON editing, detect `shell_hook_outdated` in `setup`/`doctor`, and deduplicate `windows-sys` to `0.61`.

## 0.3.0 - 2026-12-27

- Minimize public CLI options across `status` (4), `scan` (4), `pack` (5), `prune` (6), `policy` (8), and `setup`, while keeping legacy and advanced flags as hidden compatibility options (`#[arg(hide = true)]`, with `--sync-pack` aliased to `--sync`).
- Change default `dyrust pack [--apply]` to automatically run OS transparent in-place compression (NTFS LZX / APFS HFS / Btrfs zstd) including referenced final `target/` directories on supported filesystems, falling back to CAS zstd archiving on unsupported filesystems (e.g. ext4); add `--archive` to explicitly force CAS archiving.
- Unify background compression settings under `dyrust policy --background` and `--sync` (default off; runs in-place + `target/` compression on supported filesystems with automatic CAS fallback on unsupported filesystems).
- Make `dyrust setup [TARGET]` optional with automatic shell detection (`NU_VERSION`, `FISH_VERSION`, `ZSH_VERSION`, `SHELL`, and OS default).
- Display a `Saved on disk:` summary in `dyrust status` when space savings come from in-place transparent compression.

## 0.2.2 - 2026-12-27

- Fix `pack --in-place --include-target` skipping Cargo's same-volume hardlinked binaries and `.pdb` files (`nlink >= 2`) by locking the final `target/` directory together with all matching idle slots and counting hardlinks across those locked roots (preserving hardlinks on Windows NTFS WOF, Linux Btrfs, and macOS APFS via staged multi-peer atomic replacement).
- Compress `.rlib`/`.rmeta` hardlinks shared across idle slots via live seeding during `pack --in-place --apply` while keeping files linked to unlocked roots (`hot/`, active slots, external files) safely untouched.
- Use `is_plain_path` across `layout::is_cargo_target_dir`, `cargo_home::dir_size_readonly`, and `metadata` cache watching so WOF-backed files are recognized consistently.
- Skip redundant Btrfs `BTRFS_IOC_DEFRAG_RANGE` calls on already-compressed files, preserve sub-second `mtime` after macOS APFS `ditto --hfsCompression`, record remaining live size instead of removed cold size in `pack --cold-only --apply` in-place actions, honor `--skip-slot` when excluding shared `CARGO_TARGET_DIR` paths, re-check slot size/state under `lease.lock` during `Store::collect` packing, and avoid treating `cargo nextest run -r <N>` as `--release`.

## 0.2.1 - 2026-12-26

- Accelerate packing with per-worker reusable `PackScratch` (`zstd` encoder and I/O buffers), an in-memory fast path for small files (`<= 128 KiB`), largest-first parallel scheduling, `quick_verify_sized` header/minimum-frame validation (with `DYRUST_VERIFY_PACK=1` forcing full verification), and removal of per-file `sync_all()`.
- Optimize the hot shared layer (`managed-v1/hot/`) by skipping auto-promotion on single-slot setups unless `--hot-max-size` is explicitly set, adding an independent `--hot-max-size` policy/prune cap, transparently compressing idle (`nlink == 1`) `hot/` entries during `pack --apply`, and synchronizing temp cleanup and replacement via `.dyrust-hot.lock` and a brief `store_lock`.
- Add `policy --background-pack-in-place` for detached OS transparent compression after successful builds/tests (skipping failed builds and `clean`, and protecting the current slot via `prune --protect-slot`), plus `pack --in-place --in-place-fast` (`XPRESS16K` on Windows NTFS).
- Add optional `pack --in-place --include-target` to transparently compress idle final Cargo `target/` directories referenced by managed slots, with custom-profile/Cargo 1.91+ lock coordination, symlink/permission tolerance, store containment guards, and `min_age_days` protection for shared `CARGO_TARGET_DIR` paths.
- Harden macOS APFS `ditto` re-verification, `os_compress` transient I/O handling (skipping Cargo v2 `.lock`), `quick_verify_sized` checks in `hot` restore, and non-Windows Clippy compliance (`needless_bool`).

## 0.2.0 - 2026-12-26

- Accelerate restore across all platforms with reusable `zstd` decoder/buffer scratch (`RestoreScratch`), RFC 8878 checksum fast path (with SHA-256 fallback for raw/unchecksummed blobs or `DYRUST_VERIFY_RESTORE=1`), removal of per-file `sync_all()` and synchronous NTFS LZNT1 compression, multi-bucket parallel restore, and detached GC overlapped with Cargo execution.
- Add transparent in-place OS compression (`dyrust pack --in-place`, plus automatic application to live profiles on `pack --cold-only`) for Windows NTFS WOF (`LZX` / `XPRESS16K`), Linux Btrfs (`zstd`), and macOS APFS (`ditto --hfsCompression`), with safe skipping of shared hardlinks and unsupported filesystems.
- Split external debuginfo artifacts (`.pdb`, `.dwp`, `.dwo`, `*.dSYM`, excluding `build_script_build`) into `<profile>@debuginfo` buckets so `check`, `clippy`, `doc`, `metadata`, `tree`, and lean test runs skip restoring them while full builds merge them back.
- Add bounded hot shared crate layer (`managed-v1/hot/`) with CoW reflink projection and mtime-matched hardlink fallback, parallel live seeding, and inode-refcounted eviction accounting.
- Detect external `CARGO_TARGET_DIR` and `.cargo/config.toml` `build.target-dir` targets in `dyrust scan`, and enrich `status` / `setup --install` with actual disk usage (`GetCompressedFileSizeW`, `UF_COMPRESSED`, `blocks`), archive vs. pool-only breakdowns, `in_place_backend`, `disk_saved_bytes`, and low-space/cross-drive storage hints.
- Harden concurrency, `@debuginfo` / `_root` repacking, WOF reparse-point safety (`FileId` verification), macOS `st_blocks()` accounting, and hot-layer cleanup on `prune --all`.
- Refresh benchmarks with real crates.io single-repo, 5-worktree, and 5-distinct-repo measurements across Windows 11 (NTFS), WSL2 Ubuntu-24.04 (ext4), and macOS 15 (APFS, CI), split into per-OS SVG charts.

## 0.1.0 - 2026-12-24

- Support Cargo 1.100 build-dir layout v2 alongside layout v1, centralize layout detection in `src/layout.rs`, and fall back to opaque profile packing for unknown layouts.
- Skip restoring `@incremental` buckets when `CARGO_INCREMENTAL=0`, adapt blob I/O buffer sizes to file size, and harden short flag clusters, `clean --doc`/`--workspace`, pool budget enforcement, adoption incremental splitting, and PowerShell cross-module hook scoping.

- Inspect Cargo output sizes, duplicate files, `CARGO_HOME` caches, and managed storage savings with read-only `status` command.
- Add `dyrust scan` to discover Cargo projects and non-destructively adopt idle intermediate directories (`--pack --apply`) while keeping final binaries intact and skipping active builds.
- Partition archives by profile (`archive.json` v2) for partial restore, and add differential re-packing via `index.json` with single-pass SHA-256/zstd streaming.
- Add warm dependency seeding across sibling worktrees sharing the same `Cargo.lock` and immediate eviction of orphaned slots whose workspace directory no longer exists.
- Add `dyrust setup <target> --install/--uninstall` (with marker blocks and strict VS Code JSON merging) and `dyrust prune --cargo-cache`.
- Add `dyrust prune --all` (composable with `--cargo-cache`), commit packed buckets individually, and estimate packing scratch space without blocking on `min_free_space`.
- Support `nextest` (distinguishing `--cargo-profile` from `--profile`), `hack`, `zigbuild`, `miri`, and `expand`; warn when Cargo metadata reports a null `build_directory` (Cargo < 1.91).
- Extend worktree warm seeding to match partial `Cargo.lock` package fingerprint overlap across sibling slots.
- Add bounded cross-project shared crate pool (`pool/index.json`, `--pool-max-size`), delta re-seeding on `Cargo.lock` updates, and CoW reflink projection (`fclonefileat` / `FICLONE`) with safe fallback.
- Split `<profile>@incremental` from main profile buckets, add `dyrust pack --cold-only`, skip expired incremental buckets on restore, and use fast header checks (`quick_verify`) for index hits.
- Add detached low-priority background packing (`pack --apply --background`, `policy --background-pack`), `prune --if-enabled`, and OS scheduler setup (`setup schedule --install/--uninstall`).
- Run packing compression outside the global storage lock with a shared/exclusive GC lock (`.dyrust-gc.lock`) so background packs do not block other workspaces.
- Tag shared pool entries and slots with a `rustc`/environment fingerprint (`toolchain_key`) to avoid seeding mismatched artifacts across toolchains or flag sets.
- Cache `cargo metadata` under `meta-cache` with manifest/config/env invalidation, accept safe leading Cargo flags (`--offline`, `--locked`, `--frozen`, `-q`, `-v`, `--color`), and add `setup fish` / `setup nushell`.
- Consolidate CLI into a single `dyrust` binary with direct Cargo forwarding (`dyrust test`, `dyrust build`, etc.) and `auto`, `lean`, `compact`, and `off` modes.
