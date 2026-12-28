# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

English | [日本語](README.ja.md) | [简体中文](README.zh-CN.md) | [한국어](README.ko.md)

Cut Rust development disk usage by 69–94%.

Final binaries stay in Cargo's usual `target/` directory; only intermediate build directories are redirected via `CARGO_BUILD_BUILD_DIR`.

Depending on the filesystem, DyRust automatically chooses zero-wait transparent in-place compression (NTFS / APFS / Btrfs, including referenced `target/` directories) or deduplicated zstd CAS archiving (ext4 and other filesystems, or when `--archive` is passed).

- **Shrink without deleting**: Automatically selects zero-wait transparent in-place compression on NTFS / APFS / Btrfs and deduplicated zstd (CAS) archiving on ext4 and others—cutting disk usage by 69–94%.
- **Selective auto-restore & shared seeding**: Restores only the requested profile on the next build, and reuses safe external crates across repositories and worktrees via the shared crate pool and CoW reflinks.
- **Non-invasive across 3 OSes**: Works with stock `cargo` (1.91+) and standard `target/` outputs on Windows, Linux, and macOS—no `RUSTC_WRAPPER`, Cargo fork, or replacement build system required.

## Benchmark

### Windows 11 (NTFS)

![Windows 11 real-world storage reduction chart](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) real-world storage reduction chart](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 real-world storage reduction chart](docs/assets/storage-macos.svg)

Measured with real crates.io dependency graphs on Windows 11 (NTFS), WSL2 Ubuntu-24.04 (ext4), and macOS 15 (APFS, GitHub Actions `macos-15-intel`).

- **Storage reduction**: single repo `-69–75%` / 5 distinct repos `-77–90%` / 5 worktrees `-81–94%`
  - Default transparent in-place compression alone (zero unpack wait) achieved `-75–76%` on Windows NTFS and `-61–66%` on macOS APFS.
- **Single-repo restore + test**: Linux/WSL2 `~0.1 s` / Windows 11 transparent `0.31 s` · Hot layer `0.53 s` · cold CAS `1.17 s` / macOS CI transparent `0.31 s` · Hot CoW `0.67 s` · cold CAS `3.24 s`.
- **5-repo total cold build speedup via shared seeding**: Windows `71.6 s → 69.3 s` / WSL2 `30.3 s → 29.1 s` / macOS CI `190.7 s → 178.8 s`.

### Developer environment Rust project (Windows 11 / NTFS, `v0.3.0`)

Measured on a real-world multi-crate Rust workspace in a developer environment, using deduplicated NTFS on-disk usage:

| Setup | On disk | Saved | Next test |
| :--- | ---: | ---: | ---: |
| Before pack (`auto`, uncompressed) | 2.25 GiB | — | — |
| `auto` + default `pack --apply` (transparent) | **480 MiB** | **-79.2%** | **2.6 s** |
| `auto` + `pack --archive --apply` (CAS) | 492 MiB | -78.7% | 33.1 s |
| `lean` + default `pack --apply` (transparent) | **247 MiB** | **-89.3%** | **2.0 s** |

- Default transparent compression also shrank final `target/` outputs (`139 → 29 MiB`, `-78.8%`) while preserving hardlinks, with zero unpack wait on the next test.
- `lean` alone reduced uncompressed build size to `796 MiB` (`-65.5%`), and default `pack --apply` brought it down to `247 MiB` (`-69.0%` vs `lean` uncompressed, `-89.3%` vs `auto`).

See [BENCHMARKS.md](BENCHMARKS.md) and [docs/storage-real-world.json](docs/storage-real-world.json) for full results and reproduction steps.

## Install

### Prebuilt binaries (GitHub Releases)

Download the archive for your platform and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/NoxelLab/DyRust/releases/latest), then verify the checksum.

Supported targets:
- `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`
- `x86_64-pc-windows-msvc`
- `aarch64-apple-darwin` / `x86_64-apple-darwin`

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

Requires Rust 1.88+ and a C toolchain (MSVC, gcc, or clang).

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

Automatic `CARGO_BUILD_BUILD_DIR` redirection requires **Cargo 1.91+**.

Read-only `status` and `scan` also work on older Cargo versions.

## Usage

Inspect Cargo targets, `CARGO_HOME` caches, and managed storage (including total savings) without modifying anything:

```sh
dyrust status
dyrust status --duplicates
```

Scan existing projects across a directory and optionally adopt idle intermediate directories while keeping final binaries intact:

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

Pass Cargo commands directly through `dyrust` to store intermediates under `~/.dyrust/storage/managed-v1` (override with `DYRUST_STORAGE_DIR`) and restore them automatically:

```sh
dyrust test --lib
dyrust build --release
dyrust nextest run --profile ci
```

Handled subcommands:
`build` / `check` / `test` / `run` / `clippy` / `bench` / `doc` / `clean` / `nextest` / `hack` / `zigbuild` / `miri` / `expand`

How optimization works:

- **Auto-optimal compression**: `dyrust pack --apply` selects the fastest optimal strategy for the filesystem—transparent in-place compression (NTFS=LZX / APFS=HFS / Btrfs=zstd) including referenced `target/` directories while preserving hardlinks, or CAS zstd archiving on other filesystems (such as ext4).
- **Explicit CAS archiving**: Pass `--archive` to force CAS archiving (single-pass SHA-256 + zstd level 1). `index.json` skips re-hashing and re-compressing via a fast header check when the cached CAS blob is still present (such as when shared across slots or the global pool).
- **Profile partitioning & minimal restore**: Splits `<profile>@incremental` and `<profile>@debuginfo` buckets so restores unpack only the requested profile and automatically skip expired incremental caches, external debuginfo for `check` / `clippy` / `doc` / `lean`, and incremental caches when `CARGO_INCREMENTAL=0`.
- **Shared crate pool, workspace seeding & live dedup**: Harvests safe external crates tagged by `rustc` / environment fingerprint into a bounded pool for reuse across projects and `Cargo.lock` updates (via zero-copy CoW reflinks on APFS / Btrfs / XFS), seeds unchanged workspace crates across sibling Git worktrees without cross-slot hardlinks, and deduplicates live immutable external artifacts across idle slots even on `ext4`.
- **Non-destructive `CARGO_HOME` compression & full `on disk` visibility**: Default `pack --apply` also transparently compresses unpacked `CARGO_HOME` sources under non-blocking Cargo cache locks (skipping precompressed archives and `bin/`), while `status` reports logical vs. actual `on disk` usage across `target/`, `CARGO_HOME`, and `managed-v1`.
- **Non-blocking & orphan eviction**: Packing runs outside the global storage lock so background compression never blocks other workspaces. Deleted workspaces are flagged as orphaned for immediate eviction on `prune`.

Pack idle slots, enforce limits, clean `CARGO_HOME` caches, or view and change the policy:

```sh
dyrust doctor
dyrust doctor --apply

dyrust pack --apply
dyrust pack --min-age-days 7
dyrust pack --min-age-days 7 --apply
dyrust pack --archive --apply
dyrust pack --apply --background

dyrust prune --max-size 20GiB
dyrust prune --cargo-cache
dyrust policy --max-size 20GiB --min-free-space 5GiB --inactive-days 30 --background
dyrust policy --sync
dyrust policy
```

`pack`, `prune`, and `scan --pack` preview changes unless you pass `--apply`.

`prune --apply` can delete archived blobs and force a rebuild later.

## Comparison & interoperability

| Tool / approach | Strength | Difference from DyRust | Can combine? |
| --- | --- | --- | --- |
| `sccache` / `kache` (compiler caches) | Speeds up recompilation across workspaces via `RUSTC_WRAPPER` | Focuses on compile-time caching rather than compressing and restoring idle `target/` profiles (`kache` also relies on CoW reflinks for zero-copy space savings). | **Yes (complementary)** — cache builds with `sccache`/`kache` and compress idle slots with DyRust. |
| `mr-boxington` (`mbx`) / shared `CARGO_TARGET_DIR` / external `build-dir` pools | Fast active-build reuse, slot pooling, or disk-budget control across worktrees | Targets active/shared build reuse rather than transparent compression or zstd + CAS archival of idle workspaces; shared `CARGO_TARGET_DIR` also serializes concurrent builds. | **Avoid together** — overlapping `cargo` wrappers or `CARGO_BUILD_BUILD_DIR` redirection conflict. |
| `cargo-sweep` / `kondo` / `cargo-clean-all` (cleaners & GC) | Quickly deletes old `target/` directories | Deleted projects require a full rebuild; DyRust compresses idle intermediates and restores them automatically. | **Yes (with care)** — fine for unmanaged projects; use `dyrust prune` instead of deleting `~/.dyrust` directly. |
| `worktrunk` (CoW worktree seeding) / Btrfs, ZFS, APFS CoW | Instant zero-copy worktree cloning or filesystem-transparent compression | Requires CoW-capable filesystems; DyRust works on standard NTFS, ext4, and APFS, and automatically uses OS transparent compression and CoW reflinks where supported. | **Yes** — pair worktree management with DyRust, without duplicating full `target/` copies. |

## Modes

Set `DYRUST_STORAGE_MODE` to control automatic behavior:

| Mode | Behavior |
| --- | --- |
| `auto` (default) | Keeps test debuginfo. Packs idle slots after `cold_days` (default 7 days) or under budget/free-space pressure. |
| `lean` | Omits debuginfo for eligible `cargo test` runs (`CARGO_PROFILE_TEST_DEBUG=0`, `strip=debuginfo`). |
| `compact` | Keeps debuginfo and packs after each passing eligible `cargo test`. |
| `off` | Disables automatic management and maintenance. |

- When `CI` is set, the mode defaults to `off` unless `DYRUST_STORAGE_MODE` is explicitly specified.
- Pause maintenance with `dyrust policy --disable` and revert to built-in defaults with `dyrust policy --reset`.

## Shell and editor setup

Print a shell hook or `rust-analyzer` snippet, or install/uninstall it directly with `--install` / `--uninstall`:

```sh
dyrust setup --install
dyrust setup ide --install
dyrust setup schedule --install
```

- When `[TARGET]` is omitted, `setup` auto-detects the current shell (`powershell`, `bash`, `zsh`, `fish`, or `nushell`); explicit shell targets remain supported.
- Pass `--path <file>` to target a custom config file.
- Use `DYRUST_STORAGE_SLOT` (for example `editor` or `terminal`) to keep concurrent tools on separate intermediate directories.

## Uninstall

Remove installed hooks or editor settings, preview all managed storage, and delete idle slots:

```sh
dyrust setup --uninstall
dyrust setup ide --uninstall
dyrust setup schedule --uninstall
dyrust prune --all
dyrust prune --all --apply
cargo uninstall dyrust
```

## Documentation

- [Storage guide](docs/storage.md) (modes, profiles, shared pool, background pack, scheduler, policies, OS transparent compression (NTFS / APFS / Btrfs))
- [Roadmap](docs/roadmap.md) (`v0.4.0` implemented: unchanged workspace crate seeding, `CARGO_HOME` transparent compression, live cross-repo dedup, `dyrust doctor`; `v0.5.0` implemented: provenance v2, SHA-256 restore/pack verification, durability/quarantine hardening, fuzzing / future: remote CAS sync & bidirectional CI seeding)
- [Benchmarks](BENCHMARKS.md)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
