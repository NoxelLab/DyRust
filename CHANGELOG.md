# Changelog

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
