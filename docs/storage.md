# Storage guide

This page documents DyRust's configuration, storage layout, profile-partitioned archiving, project adoption, worktree seeding, reclamation rules, and compression behavior. For measurements and reproduction scripts, see [BENCHMARKS.md](../BENCHMARKS.md).

## Modes

DyRust runs as a single `dyrust` binary. Automatic `CARGO_BUILD_BUILD_DIR` redirection requires **Cargo 1.91+**; read-only `status` and `scan` also work on older Cargo versions. When Cargo metadata exposes `build_directory` equal to `target_directory`, Cargo commands passed through `dyrust` redirect `CARGO_BUILD_BUILD_DIR` to a managed slot under `~/.dyrust/storage/managed-v1` (override with an absolute `DYRUST_STORAGE_DIR`).

Set `DYRUST_STORAGE_MODE` to choose a preset:

| Mode | Behavior |
| --- | --- |
| `auto` (default) | Preserves test debuginfo. Packs idle slots after `cold_days` (default 7 days) or under budget/free-space pressure. |
| `lean` | Sets `CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_PROFILE_TEST_STRIP=debuginfo` on eligible `test` invocations. |
| `compact` | Preserves debuginfo and packs after every passing eligible `test` invocation. |
| `off` | Disables automatic management and maintenance. Manual subcommands still work. |

When `DYRUST_STORAGE_MODE` is unset or empty and `CI` is truthy, the mode defaults to `off`. Setting `CARGO_BUILD_BUILD_DIR` or running `dyrust policy --disable` also skips managed redirection.

Run `dyrust status --json` to inspect resolved `settings`, savings summary, `CARGO_HOME` cache usage, slots, and free space without creating the storage directory.

## Environment variables

Only three environment variables configure DyRust:

- `DYRUST_STORAGE_DIR`: absolute path to the managed storage directory (default: `~/.dyrust/storage`).
- `DYRUST_STORAGE_MODE`: `auto`, `lean`, `compact`, or `off`.
- `DYRUST_STORAGE_SLOT`: slot name separating concurrent tools on the same checkout (default: `default`).

Standard `CARGO_HOME`, `CARGO_BUILD_BUILD_DIR`, and `CI` are also respected. Optional verification overrides `DYRUST_VERIFY_RESTORE=1` and `DYRUST_VERIFY_PACK=1` force full SHA-256 verification on restore and pack cache/collision checks.

## Cargo forwarding

Pass Cargo subcommands directly to `dyrust`:

```sh
dyrust build
dyrust test --lib
dyrust build --release
dyrust check --workspace
dyrust +stable test
```

Handled subcommands are `build`, `check`, `test`, `run`, `clippy`, `bench`, `doc`, `clean` (when a matching managed slot exists), `nextest`, `hack`, `zigbuild`, `miri`, and `expand`. Safe leading global flags (`--locked`, `--frozen`, `--offline`, `-q`/`--quiet`, `-v`/`-vv`/`--verbose`, `--color`) before the subcommand are recognized too. For `nextest`, `--cargo-profile` selects the Cargo build profile while nextest's own `--profile` flag is ignored for bucket restoration. `dyrust cargo ...` always forwards directly to `cargo`, which shell hooks use so `cargo` and `cargo --version` behave normally.

Resolved `cargo metadata` results are cached under `managed-v1/meta-cache` and invalidated immediately whenever `Cargo.toml`, `Cargo.lock`, ancestor `.cargo/config*` or `rust-toolchain*` files, `CARGO_HOME` config, or relevant environment variables change (with a 2-second racy-clean margin). On Cargo older than 1.91 where `build_directory` is `null`, DyRust prints a one-line warning and runs Cargo directly. When any of `--config`, `-C`, `-Z`, `--target-dir`, `--build-dir`, `--artifact-dir`, `--out-dir`, `-h`, `--help`, `-V`, `--version`, or `--dry-run` is present, for non-compiling `nextest` subcommands (`self`, `show-config`, `debug`), or when `cargo metadata` fails or reports a separate explicitly configured `build_directory`, `dyrust` leaves Cargo in charge silently without creating a slot.

- Slot contention waits up to 30 seconds before failing.
- If a wrapper process dies abruptly, a slot becomes reusable only after its `lease.lock` can be acquired and the recorded child PID has exited.

## Scanning and adopting existing projects

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

Without `--pack`, `scan` is read-only and never initializes the managed store. Skipped directories include `.git`, `node_modules`, `.hg`, `.svn`, `.dyrust`, `__pycache__`, `.venv`, `venv`, `target`, and symlinks/reparse points.

With `--pack --apply`, DyRust compresses intermediate directories (`deps`, `.fingerprint` excluding `run-build-script-*`, `incremental`, `examples`, `native`, and `doc`) into CAS blobs keyed by the project and target directory, writes `archive.json` and `index.json` durably, and only then removes adopted intermediate subdirectories. Final binaries remain in `target/<profile>/`. Active builds holding `target/.cargo-lock` are skipped (`skip_busy`).

## Profile-partitioned archives, hot/cold tiers, and differential re-packing

Archives use version 2 (`archive.json`), storing separate buckets for `debug`, `release`, `doc`, `<triple>/<profile>`, `<profile>@incremental`, and root metadata files (`_root`).

- **Hot/cold split**: `incremental/` directories are archived separately as `<profile>@incremental` before their parent profile bucket. With the hidden `--cold-only` flag, DyRust compresses only incremental caches and docs while keeping `deps/` live. During restore, expired `@incremental` buckets (older than `incremental_days`) are dropped instead of decompressed.
- **Partial restore**: `dyrust test` or `dyrust build` restores only the matching profile bucket (leaving `release` or `doc` compressed). `dyrust build --release` restores `release`, `dyrust doc` includes `doc` (without `incremental`), and `dyrust clean` (unscoped) drops archived buckets without decompressing them.
- **Per-bucket commit & differential re-packing**: During packing, each bucket is committed durably to `archive.json` and removed from the live target directory before proceeding to the next bucket, reducing peak temporary disk usage. `index.json` caches `(size, mtime, hash)` per bucket; unchanged files older than the racy-clean margin (2 seconds) skip re-reading and re-compressing when the cached CAS blob is still present (such as when shared across slots or the global pool) using a fast header check. Changed or new files are streamed in a single pass with SHA-256 hashing and zstd level 1 compression (up to 8 worker threads).

## Shared crate pool, CoW projection, and worktree seeding

- **Global crate pool & delta re-seeding**: Safe external crates (excluding workspace members, crates with `build/` output directories, and any package with `build-script-*` or `run-build-script-*` fingerprints) are harvested into `managed-v1/pool/index.json` (default cap `2 GiB`, configurable via `--pool-max-size`; `0` disables harvesting) tagged with a `rustc` / environment fingerprint (`toolchain_key`). Both new slots and existing slots whose `Cargo.lock` changed can reuse matching crates from idle live slots (across unrelated projects), the global pool, or packed sibling slots without overwriting existing files or unpacking mismatched toolchains.
- **Unchanged workspace crate instant seeding**: For sibling Git worktrees sharing the same repository lineage (`repo_lineage`), `toolchain_key`, workspace root manifests/lockfile, and external `Cargo.lock` fingerprints, DyRust also reuses unchanged workspace member crates across both Cargo layout v1 and v2. Eligibility strictly excludes `proc-macro` targets, build scripts, external path dependencies, non-`CheckDepInfo` fingerprints, `.d` entries outside the package boundary, unsupported `env-dep` entries, and binary `dep-*` entries with non-relative paths or unknown headers. Clean worktrees validate tracked inputs via Git tree hashes (with a 2-second `.git/index` racy-clean margin), falling back to parallel SHA-256 hashing for dirty inputs, across the full transitive workspace dependency closure. Projected artifacts use CoW reflinks or regular copies (never cross-slot hardlinks for mutable member outputs) with aligned `invoked.timestamp` / `dep-*` / output mtimes while leaving user source mtimes untouched.
- **Hot shared layer (`managed-v1/hot/`) & live cross-repo deduplication**: Immutable dependency artifacts are promoted into the bounded hot layer (default derived from `pool_max_size`, or set independently via `--hot-max-size`; `0` disables promotion). Single-slot setups skip auto-promotion unless `--hot-max-size` is explicitly configured. Idle (`nlink == 1`) `hot/` entries are transparently compressed during `pack --apply` under `.dyrust-hot.lock` and brief `store_lock` coordination. During `pack --apply` and maintenance, live immutable external artifacts (`size >= HOT_MIN_FILE_BYTES`, matching `(size, SHA-256)`) are also deduplicated across idle slots via CoW reflink (preserving mtime/mode) or strictly verified same-volume hardlink replacement, saving space even on filesystems without transparent compression such as `ext4`.
- **CoW Reflink projection**: When seeding from live slots, DyRust attempts zero-copy clones via `fclonefileat` on macOS APFS and `FICLONE` on Linux Btrfs/XFS, falling back to regular copies on filesystems that do not support reflinks. Failures or low disk space skip seeding without blocking Cargo.
- **Orphan eviction**: Slots whose `project` directory no longer exists (and whose filesystem root is still mounted) are marked `orphaned: true` in `dyrust status`. Running `dyrust prune` evicts orphaned slots first regardless of `inactive_days`.

## Shell, editor, and scheduler integration

Print a snippet or install/uninstall it directly:

```sh
dyrust setup --install
dyrust setup ide --install
dyrust setup schedule --install
```

Omitting `[TARGET]` auto-detects the current shell (`powershell`, `bash`, `zsh`, `fish`, or `nushell`); explicit shell targets remain supported. Shell hooks use `# >>> dyrust setup >>>` / `# <<< dyrust setup <<<` markers and update idempotently. `dyrust setup ide --install` merges the `rust-analyzer` override keys into VS Code's `settings.json` (strict JSON only; JSONC files with comments are left untouched). `dyrust setup schedule --install` registers a daily maintenance job (`schtasks` on Windows, `systemd --user` timer on Linux, `launchd` LaunchAgent on macOS) running `dyrust prune --apply --if-enabled` so disabled stores remain untouched. Pass `--path <file>` to choose a custom destination (or write unit/XML definitions without touching the OS scheduler).

## Background packing

Pass `--background` to `dyrust pack --apply` to launch a detached low-priority worker instead of blocking the terminal, or persist `dyrust policy --background` (`--sync` restores synchronous packing) so post-build/test compression runs asynchronously: OS transparent in-place compression (including referenced `target/` directories) on supported filesystems, with automatic fallback to CAS background packing on unsupported filesystems such as ext4. Background maintenance passes `--protect-slot` so the just-finished slot is not evicted or packed prematurely. Compression executes outside the global storage lock while holding a shared GC lock (`.dyrust-gc.lock`) and per-slot `lease.lock`, so other workspaces can build or run `dyrust status` concurrently while `prune --apply` stays synchronized with object reclamation. Urgent low-free-space maintenance still runs synchronously.

## Packing after passing tests (`compact`)

Under `compact`, a passing `cargo test` packs its live profile buckets (synchronously when no other managed build is active, or asynchronously per slot via `lease.lock` when `dyrust policy --background` is enabled) when free space covers the estimated packing scratch space (`size + 1 MiB` for `size <= 4 MiB`, otherwise `size / 2 + 16 MiB`, without subtracting `min_free_space` so low-space volumes can still compress). Packing is skipped for failing tests and invocations passing `--no-run`, `--message-format`, `--timings`, `--unit-graph`, or `--build-plan`.

## Lean test builds (`lean`)

Under `lean`, `dyrust` passes `CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_PROFILE_TEST_STRIP=debuginfo` only to the child `cargo test` process. Debug assertions, overflow checks, and incremental compilation are unchanged.

It is skipped when `--release`, `--profile`, or `-r` is passed, when any of `--no-run`/`--message-format`/`--unit-graph`/`--build-plan`/`--timings` is present, or when `CARGO_PROFILE_DEV_DEBUG`, `CARGO_PROFILE_TEST_DEBUG`, `CARGO_PROFILE_DEV_STRIP`, `CARGO_PROFILE_TEST_STRIP`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, or any `CARGO_TARGET_*_RUSTFLAGS` variable is already set.

## Read-only inspection and `CARGO_HOME` caches

```sh
dyrust status
dyrust status --duplicates
dyrust status --target-dir ../a/target --target-dir ../b/target --json
```

`status` reports Cargo target usage, `CARGO_HOME` cache sizes (`registry/cache`, `registry/src`, `registry/index`, `git/checkouts`, `git/db`, `bin`), and managed storage savings without creating or modifying files. On all 3 OSes, both text and `--json` outputs report logical bytes alongside file-ID-deduplicated actual `on disk` usage across `target/`, `CARGO_HOME`, and `managed-v1`. With `--duplicates`, same-sized files are hashed with SHA-256 to report redundant content.

## Diagnostics (`dyrust doctor`)

```sh
dyrust doctor
dyrust doctor --json
dyrust doctor --apply
```

`dyrust doctor` inspects five categories without creating or modifying the managed store by default:

1. **Debuginfo & crate bloat**: highlights large `.pdb`/DWARF/`incremental`/`doc` usage and recommends `DYRUST_STORAGE_MODE=lean` when appropriate.
2. **Volume placement**: detects cross-volume `DYRUST_STORAGE_DIR` / `CARGO_TARGET_DIR` / `CARGO_HOME` setups (which disable hardlinks/reflinks) and low free space.
3. **Compression & automation health**: reports transparent compression backend support, uncompressed idle slots or `CARGO_HOME`, and `policy --background`, shell hook, and scheduler state.
4. **Orphaned & stale state**: flags orphaned slots, expired `@incremental` buckets, and over-budget or quarantined storage.
5. **Environment & Cargo compatibility**: checks Cargo 1.91+, `CARGO_BUILD_BUILD_DIR`, `RUSTC_WRAPPER`, `CARGO_INCREMENTAL=0`, WSL `host_volume`, and Windows Defender exclusion tips.

Pass `--apply` to run only non-destructive, reversible optimizations: enable `policy --background` (unless explicitly disabled), reclaim orphaned slots / expired `@incremental` caches / unreferenced CAS blobs, and transparently compress idle slots, referenced `target/` directories, and `CARGO_HOME` (or run live cross-repo deduplication on unsupported filesystems). Active slots, destructive budget prunes, and user project files are never modified.

To reclaim regenerable `CARGO_HOME` caches (`registry/cache`, `registry/src`, `git/checkouts` only; `bin/` and `config.toml` are untouched):

```sh
dyrust prune --cargo-cache
dyrust prune --cargo-cache --apply
```

## Policy and reclamation

Without a saved `policy.json`, DyRust applies built-in defaults: `20 GiB` max size, `2 GiB` minimum free space, `3` days for incremental caches, `7` days for packing, and `30` days for full eviction.

```sh
dyrust policy
dyrust policy --max-size 20GiB --min-free-space 5GiB --inactive-days 30
dyrust policy --background
dyrust policy --sync
dyrust policy --disable
dyrust policy --reset

dyrust prune --max-size 20GiB
dyrust prune --max-size 20GiB --apply
dyrust prune --all
dyrust prune --all --apply
```

Pass `--all` to select all idle managed slots and clear the shared crate pool regardless of configured age limits (active builds remain protected). `--all` can be combined with `--cargo-cache`. To uninstall cleanly, run `dyrust setup <target> --uninstall` (including `schedule`) for each configured integration and then `dyrust prune --all --apply`.

For planned post-release work (remote CAS sync and CI caching), see [roadmap.md](roadmap.md).

When maintenance runs (at most once per hour on idle slots, or when free space falls below `min_free_space` or usage exceeds `max_size`), DyRust reclaims in order:

1. Orphaned idle slots whose workspace path no longer exists.
2. Incremental directories in idle slots.
3. Unreferenced CAS blobs.
4. Whole idle slots (ranked by rebuild cost, build count, and recency).

Running slots are never evicted. On WSL, pass `--host-volume /mnt/g` (or the drive holding the VHDX) to check host free space before builds and packing.

## Deduplication and compression

Files are keyed by uncompressed SHA-256 and shared across slots inside `objects/`. Internal hardlinks within a slot are recorded in `archive.json` and restored as links; external hardlinks stay independent.

- Blobs are compressed with zstd level 1. Files that save less than 5% are stored uncompressed with the `DyRaw01\0` header.
- Restore verifies file sizes and SHA-256 digests in a temporary staging directory before publishing. Corrupted blobs are quarantined under `quarantine/` and only the affected bucket falls back to a rebuild.

## OS transparent in-place compression

`dyrust pack --apply` automatically uses OS transparent in-place compression (including referenced final Cargo `target/` directories) on supported filesystems, falling back to CAS zstd archiving on unsupported ones. Pass `--archive` to force CAS archiving instead:

- **Windows (NTFS)**: Uses WOF external backing (`LZX` by default, or faster `XPRESS16K` with hidden `--in-place --in-place-fast`).
- **Linux (Btrfs)**: Uses `BTRFS_IOC_DEFRAG_RANGE` with `zstd`.
- **macOS (APFS)**: Uses `/usr/bin/ditto --hfsCompression` with post-compression identity/link re-verification and `mtime` restoration before atomic replace (including staged replacement for hardlinks shared within the locked set).

When compressing referenced final Cargo `target/` directories, DyRust coordinates Cargo locks (including custom profiles and Cargo 1.91+ `.cargo-artifact-lock`) together with matching idle slot leases so same-volume hardlinked binaries/PDBs and cross-slot seeded crates compress without breaking links, skips symlinks and files still linked to unlocked roots, respects `min_age_days` for shared `CARGO_TARGET_DIR` paths, and excludes directories overlapping the managed store. Unsupported filesystems fall back safely.

On supported filesystems, the default auto-optimal `dyrust pack --apply` path also transparently compresses unpacked `CARGO_HOME` directories (`registry/src`, `git/checkouts`, and uncompressed files in `registry/cache`, skipping already-compressed archives such as `.crate`/`.gz`/`.zst`/`.zip` and `bin/`) while holding non-blocking exclusive locks on `.package-cache` and `.package-cache-mutate`. If Cargo holds those locks, compression is skipped cleanly with zero re-downloads or disruption to offline builds.

## Advanced / legacy compatibility flags (hidden)

The following flags remain accepted for backward compatibility and fine-grained tuning, though omitted from `--help` so the default CLI stays minimal:

- `pack`: `--dry-run`, `--cold-only`, `--in-place`, `--in-place-fast`, `--include-target`
- `policy`: `--incremental-days`, `--cold-days`, `--host-volume`, `--pool-max-size`, `--hot-max-size`, `--background-pack`, `--background-pack-in-place`, `--sync-pack` (alias of `--sync`)
- `prune`: `--dry-run`, `--min-free-space`, `--incremental-days`, `--cold-days`, `--host-volume`, `--pool-max-size`, `--hot-max-size`, `--if-enabled`
- `scan`: `--max-depth`, `--dry-run`
- `status`: `--limit`

## Build-dir layouts and incremental handling

- Cargo 1.100 build-dir layout v2 (`build/<pkg>/<hash>/{out,fingerprint,run,artifact}`) is supported alongside layout v1 (`deps/`, `.fingerprint/`, `build/<pkg>-<hash>/`). Layout detection is centralized in `src/layout.rs`.
- If a future Cargo release introduces an unrecognized directory layout under a standard profile (`debug`, `release`, `doc`), DyRust safely skips warm crate seeding and falls back to opaque profile-level pack/restore.
- When `CARGO_INCREMENTAL=0` is set for a non-`clean` command, DyRust skips restoring `<profile>@incremental` buckets to avoid unnecessary decompression I/O while keeping them archived until `clean` or expiration.

## Recommended presets by workload

| Workload | Suggested setup |
| --- | --- |
| Single active repository | `auto` (default) + occasional `dyrust pack --apply` to compress idle targets (and referenced `target/` dirs) transparently with zero unpack wait, or `lean` if full test debuginfo is not needed. |
| Multiple worktrees / repositories | `auto` + `dyrust policy --background` + `dyrust setup schedule --install` so idle slots compress in the background while active slots share crates via seeding/pool. |
| Very tight disk (latency acceptable) | `compact` (optionally with `--background`) to pack each passing `cargo test` run immediately. |
| CI / custom `build-dir` | `off` (default automatically when `CI` is truthy and `DYRUST_STORAGE_MODE` is unset). |

## Troubleshooting

- **Bypassed automatically without creating a slot**: Check Cargo version (`cargo --version`, 1.91+ required for `CARGO_BUILD_BUILD_DIR`), whether `CARGO_BUILD_BUILD_DIR` is already set, whether `dyrust policy --disable` was run, or whether bypass flags (`--config`, `--target-dir`, `--build-dir`, `-Z`, `-C`, `-h`, `-V`, `clean -n`) were passed.
- **Slot contention (`busy`)**: Another `dyrust` invocation holds the slot's `lease.lock`. Use `DYRUST_STORAGE_SLOT=<name>` to isolate concurrent tools (for example, editor check vs terminal tests).
- **Low disk space (`Reserve`)**: Run `dyrust prune --apply` (or `dyrust prune --cargo-cache --apply`), or pack idle targets with `dyrust pack --apply`. On WSL, configure `--host-volume` so free space checks cover the VHDX host drive.
- **Corrupted archive blob**: Restore verifies SHA-256 and exact byte lengths before publishing; corrupted blobs are moved to `quarantine/`, and only the affected bucket is dropped from `archive.json` so Cargo rebuilds it cleanly.
