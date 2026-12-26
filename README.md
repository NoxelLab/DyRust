# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

English | [日本語](README.ja.md) | [简体中文](README.zh-CN.md) | [한국어](README.ko.md)

Cut Rust development disk usage by 69–94%.

DyRust deduplicates and zstd-compresses idle intermediate build artifacts across workspaces, then restores only the profile you need on the next build. Final binaries stay in Cargo's usual `target/` directory; only intermediate directories are redirected via `CARGO_BUILD_BUILD_DIR`.

- **Shrink without deleting, even on non-CoW filesystems**: Deduplicates and zstd-compresses idle intermediate artifacts and restores only the requested profile automatically—avoiding full rebuilds while cutting disk usage by 69–94% even on standard NTFS and ext4 volumes.
- **Non-invasive across Windows, Linux, and macOS**: Works with stock `cargo` (1.91+) without requiring a `RUSTC_WRAPPER`, a custom Cargo fork, or a replacement build system, while keeping final binaries in `target/`.

## Benchmark

### Windows 11 (NTFS)

![Windows 11 real-world storage reduction chart](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) real-world storage reduction chart](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 real-world storage reduction chart](docs/assets/storage-macos.svg)

Measured with real crates.io dependency graphs across a single repo (`-69–75%`), 5 distinct repos (`-77–90%`), and 5 worktrees (`-81–94%`) on Windows 11 (NTFS), WSL2 Ubuntu-24.04 (ext4), and macOS 15 (APFS, GitHub Actions `macos-15-intel`). Transparent `--in-place` compression achieved `-75–76%` on Windows NTFS and `-61–66%` on macOS APFS with zero unpack wait. Single-repo restore/test latency measured `~0.1 s` on Linux/WSL2, `0.53 s` (hot shared layer) / `1.17 s` (cold CAS) / `0.31 s` (`--in-place`) on Windows 11, and `0.67 s` (hot APFS CoW) / `3.24 s` (cold CAS) / `0.31 s` (`--in-place`) on macOS CI; shared crate seeding also trimmed total cold build time on 5-repo runs (`71.6 s → 69.3 s` on Windows, `30.3 s → 29.1 s` on WSL2, `190.7 s → 178.8 s` on macOS CI). See [BENCHMARKS.md](BENCHMARKS.md) and [docs/storage-real-world.json](docs/storage-real-world.json) for full results and reproduction steps.

## Install

### Prebuilt binaries (GitHub Releases)

Download the archive for your platform (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, or `x86_64-apple-darwin`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/NoxelLab/DyRust/releases/latest):

```sh
# Linux / macOS
sha256sum -c --ignore-missing SHA256SUMS.txt
```

```powershell
# Windows (PowerShell)
Get-FileHash .\dyrust-*-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

### `cargo-binstall`

```sh
cargo binstall dyrust
```

### Build from source

Requires Rust 1.88+ and a C toolchain (MSVC, gcc, or clang):

```sh
cargo install --locked dyrust
```

Or install the latest revision from Git:

```sh
cargo install --locked --git https://github.com/NoxelLab/DyRust
```

Or from a local clone:

```sh
cargo install --locked --path .
```

Automatic `CARGO_BUILD_BUILD_DIR` redirection requires **Cargo 1.91+**. Read-only `status` and `scan` also work on older Cargo versions.

## Usage

Inspect Cargo targets, `CARGO_HOME` caches, and managed storage (including total savings) without modifying anything:

```sh
dyrust status
dyrust status --duplicates
```

Scan existing projects across a directory and optionally adopt idle intermediate directories while keeping final binaries intact:

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7 --dry-run
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

Pass Cargo commands directly through `dyrust` to store intermediates under `~/.dyrust/storage/managed-v1` (override with `DYRUST_STORAGE_DIR`) and restore them automatically:

```sh
dyrust test --lib
dyrust build --release
dyrust nextest run --profile ci
```

Handled subcommands include `build`, `check`, `test`, `run`, `clippy`, `bench`, `doc`, `clean`, `nextest`, `hack`, `zigbuild`, `miri`, and `expand`.

Packing streams files in a single pass through SHA-256 and zstd level 1, splitting `<profile>@incremental` from main profile buckets so you can run `dyrust pack --cold-only --apply` to compress only incremental caches and docs while keeping `deps/` live. Restoring unpacks only the requested profile (`debug`, `release`, `doc`, or `<triple>/<profile>`) and skips expired incremental caches automatically. `index.json` skips re-hashing and re-compressing when the cached CAS blob is still present (such as when shared across slots or the global pool) using a fast header check.

Safe external crates (excluding workspace members and build-script crates) are harvested into a bounded shared crate pool tagged by `rustc` / environment fingerprint so unrelated projects and existing slots after `Cargo.lock` updates can reuse matching artifacts — via zero-copy CoW reflink (`fclonefileat` / `FICLONE`) on APFS, Btrfs, and XFS when available. Packing runs outside the global storage lock so background compression does not block other workspaces. Deleted workspaces are flagged as orphaned for immediate eviction on `prune`.

Pack idle slots, enforce limits, clean `CARGO_HOME` caches, or view and change the policy:

```sh
dyrust pack --min-age-days 7 --dry-run
dyrust pack --min-age-days 7 --apply
dyrust pack --cold-only --apply
dyrust pack --in-place --apply
dyrust pack --in-place --in-place-fast --include-target --apply
dyrust pack --apply --background

dyrust prune --max-size 20GiB --dry-run
dyrust prune --cargo-cache --dry-run
dyrust policy --max-size 20GiB --min-free-space 5GiB --incremental-days 3 --cold-days 7 --inactive-days 30 --pool-max-size 2GiB --hot-max-size 512MiB --background-pack
dyrust policy --background-pack-in-place
dyrust policy
```

`pack`, `prune`, and `scan --pack` preview changes unless you pass `--apply`. `prune --apply` can delete archived blobs and force a rebuild later.

## Comparison & interoperability

| Tool / approach | Strength | Difference from DyRust | Can combine? |
| --- | --- | --- | --- |
| `sccache` / `kache` (compiler caches) | Speeds up recompilation across workspaces via `RUSTC_WRAPPER` | Focuses on compile-time caching rather than compressing and restoring idle `target/` profiles (`kache` also relies on CoW reflinks for zero-copy space savings). | **Yes (complementary)** — cache builds with `sccache`/`kache` and compress idle slots with DyRust. |
| `mr-boxington` (`mbx`) / shared `CARGO_TARGET_DIR` / external `build-dir` pools | Fast active-build reuse, slot pooling, or disk-budget control across worktrees | Targets active/shared build reuse rather than zstd + CAS archival of idle workspaces; shared `CARGO_TARGET_DIR` also serializes concurrent builds. | **Avoid together** — overlapping `cargo` wrappers or `CARGO_BUILD_BUILD_DIR` redirection conflict. |
| `cargo-sweep` / `kondo` / `cargo-clean-all` (cleaners & GC) | Quickly deletes old `target/` directories | Deleted projects require a full rebuild; DyRust compresses idle intermediates and restores them automatically. | **Yes (with care)** — fine for unmanaged projects; use `dyrust prune` instead of deleting `~/.dyrust` directly. |
| `worktrunk` (CoW worktree seeding) / Btrfs, ZFS, APFS CoW | Instant zero-copy worktree cloning or filesystem-transparent compression | Requires CoW-capable filesystems; DyRust works on standard NTFS, ext4, and APFS (and uses CoW reflinks automatically where supported). | **Yes** — pair worktree management with DyRust, without duplicating full `target/` copies. |

## Modes

Set `DYRUST_STORAGE_MODE` to control automatic behavior:

| Mode | Behavior |
| --- | --- |
| `auto` (default) | Keeps test debuginfo. Packs idle slots after `cold_days` (default 7 days) or under budget/free-space pressure. |
| `lean` | Omits debuginfo for eligible `cargo test` runs (`CARGO_PROFILE_TEST_DEBUG=0`, `strip=debuginfo`). |
| `compact` | Keeps debuginfo and packs after each passing eligible `cargo test`. |
| `off` | Disables automatic management and maintenance. |

When `CI` is set, the mode defaults to `off` unless `DYRUST_STORAGE_MODE` is explicitly specified. You can also pause maintenance with `dyrust policy --disable` and revert to built-in defaults with `dyrust policy --reset`.

## Shell and editor setup

Print a shell hook or `rust-analyzer` snippet, or install/uninstall it directly with `--install` / `--uninstall`:

```sh
dyrust setup powershell --install
dyrust setup bash --install
dyrust setup zsh --install
dyrust setup fish --install
dyrust setup nushell --install
dyrust setup ide --install
dyrust setup schedule --install
```

Pass `--path <file>` to target a custom config file. Use `DYRUST_STORAGE_SLOT` (for example `editor` or `terminal`) to keep concurrent tools on separate intermediate directories.

## Uninstall

Remove installed hooks or editor settings, preview all managed storage, and delete idle slots:

```sh
dyrust setup bash --uninstall
dyrust setup ide --uninstall
dyrust setup schedule --uninstall
dyrust prune --all --dry-run
dyrust prune --all --apply
cargo uninstall dyrust
```

## Documentation

- [Storage guide](docs/storage.md) (modes, profiles, shared pool, background pack, scheduler, policies, Windows NTFS compression)
- [Roadmap](docs/roadmap.md) (post-release remote CAS sync and CI caching)
- [Benchmarks](BENCHMARKS.md)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
