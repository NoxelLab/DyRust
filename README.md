# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

English | [日本語](README.ja.md) | [简体中文](README.zh-CN.md) | [한국어](README.ko.md)

Cut the disk usage that builds up during Rust development by 62–90%.

DyRust deduplicates and zstd-compresses idle intermediate build artifacts across workspaces, then restores only the profile you need on the next build. Final binaries stay in Cargo's usual `target/` directory; only intermediate directories are redirected via `CARGO_BUILD_BUILD_DIR`.

## Benchmark

![Idle storage reduction chart](docs/assets/storage-auto.svg)

Logical file sizes across 2–3 workspace copies (including final outputs), measured before and after packing idle slots (single-workspace savings depend mainly on zstd compression rather than cross-copy deduplication). Active builds use slightly more space than plain Cargo, peak usage during pack/restore reached 1.06–1.31x Cargo's peak, and restoring adds latency to the next build. See [BENCHMARKS.md](BENCHMARKS.md) and [docs/storage-auto.json](docs/storage-auto.json) for full results and reproduction steps.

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
dyrust pack --apply --background

dyrust prune --max-size 20GiB --dry-run
dyrust prune --cargo-cache --dry-run
dyrust policy --max-size 20GiB --min-free-space 5GiB --incremental-days 3 --cold-days 7 --inactive-days 30 --pool-max-size 2GiB --background-pack
dyrust policy
```

`pack`, `prune`, and `scan --pack` preview changes unless you pass `--apply`. `prune --apply` can delete archived blobs and force a rebuild later.

## Comparison

| Approach | Strength | Difference from DyRust |
| --- | --- | --- |
| Shared `CARGO_TARGET_DIR` | Zero compression overhead | Serializes builds across checkouts and grows unbounded; DyRust isolates slots while deduplicating idle artifacts. |
| `sccache` | Distributed/local compilation cache | Does not compress or reclaim idle `target/` directories; can be used alongside DyRust for rebuilds. |
| `cargo-sweep` / `kondo` | Deletes old `target/` directories | Evicted projects require a full rebuild; DyRust compresses idle intermediates and restores them automatically. |
| Btrfs / ZFS CoW | Transparent filesystem deduplication and compression | Requires a CoW filesystem; DyRust works on standard NTFS, ext4, and APFS volumes. |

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
