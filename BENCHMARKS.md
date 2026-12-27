# Benchmarks

All storage numbers report logical file sizes (including final outputs) across isolated workspace copies unless marked `disk_bytes` / `--in-place`. Test names and outcomes were verified against default Cargo in every phase. See [`docs/storage.md`](docs/storage.md) for methodology and settings.

## Real-world workloads

Generated from [`docs/storage-real-world.json`](docs/storage-real-world.json) using [`benches/bench_real_world.py`](benches/bench_real_world.py). Each workload builds real crates.io dependency graphs (`web-api`: `axum`, `tokio`, `serde`, `tower`, `tracing`, `tracing-subscriber`, `uuid`, `anyhow`; `http-worker`: `tokio`, `hyper`, `tower`, `futures`, `serde`, `tracing`; `cli-tool`: `clap`, `regex`, `rayon`, `zstd`, `sha2`, `tempfile`; `data-pipe`: `rayon`, `regex`, `zstd`, `sha2`, `rand`, `uuid`, `tempfile`; `proxy-svc`: `axum`, `hyper`, `tokio`, `tower`, `clap`, `tracing`, `tracing-subscriber`, `serde`).

- **Windows 11**: `rustc 1.93.0` / `cargo 1.93.0`, NTFS (with Windows WOF LZX `--in-place` support)
- **WSL2 Ubuntu-24.04**: `rustc 1.100.1` / `cargo 1.100.1`, ext4 (`--in-place` unsupported and skipped)
- **macOS 15** (GitHub Actions `macos-15-intel`, x86_64): `rustc 1.101.0` / `cargo 1.101.0`, APFS (with APFS `--in-place` transparent compression and CoW cloning)

### Windows 11 (NTFS)

![Windows 11 real-world storage reduction chart](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) real-world storage reduction chart](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 real-world storage reduction chart](docs/assets/storage-macos.svg)

### Storage reduction (MiB)

| OS | Scenario | Plain Cargo | `auto` packed | `--in-place` (disk) | `lean` packed | `lean` (7d) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| Windows 11 | `single` (`web-api × 1`) | 303.1 | 75.4 (**-75.1%**) | 71.6 (**-76.4%**) | 59.3 (-80.4%) | 56.7 (**-81.3%**) |
| Windows 11 | `worktrees5` (`web-api × 5`) | 1,313.3 | 245.0 (**-81.3%**) | 329.0 (**-74.9%**) | 150.3 (-88.6%) | 138.3 (**-89.5%**) |
| Windows 11 | `multirepo5` (5 distinct repos) | 1,377.1 | 311.2 (**-77.4%**) | 643.8 (-53.2%) | 226.5 (-83.6%) | 214.2 (**-84.4%**) |
| WSL2 ext4 | `single` (`web-api × 1`) | 314.1 | 78.0 (**-75.2%**) | unsupported | 50.6 (-83.9%) | 48.5 (**-84.5%**) |
| WSL2 ext4 | `worktrees5` (`web-api × 5`) | 1,382.9 | 163.9 (**-88.1%**) | unsupported | 98.9 (-92.8%) | 89.6 (**-93.5%**) |
| WSL2 ext4 | `multirepo5` (5 distinct repos) | 1,562.3 | 263.9 (**-83.1%**) | unsupported | 163.1 (-89.6%) | 153.2 (**-90.2%**) |
| macOS 15 (CI) | `single` (`web-api × 1`) | 207.0 | 64.5 (**-68.8%**) | 71.8 (**-65.9%**) | 46.1 (-77.7%) | 46.1 (**-77.7%**) |
| macOS 15 (CI) | `worktrees5` (`web-api × 5`) | 903.5 | 125.2 (**-86.1%**) | 359.0 (**-60.9%**) | 98.6 (-89.1%) | 98.6 (**-89.1%**) |
| macOS 15 (CI) | `multirepo5` (5 distinct repos) | 1,008.7 | 211.4 (**-79.0%**) | 478.6 (-53.2%) | 151.3 (-85.0%) | 151.3 (**-85.0%**) |

### Restore, test, and build timings

| OS | Scenario | Detail |
| :--- | :--- | :--- |
| Windows 11 | `single` | Cargo warm test `128 ms` / check `6.12 s`; DyRust warm `260 ms` / `--in-place` test **`310 ms`** / Hot layer restore **`529 ms`** (`hot` 194.7 MiB) / cold CAS restore **`1.17 s`** / `check` `6.56 s` (`@debuginfo` skipped) |
| Windows 11 | `worktrees5` | Seeded `743.1 MiB`, shared pool `52` crates (`177.1 MiB`), `pack` `48.9 s`, `--in-place` `16.0 s`, `check` `11.5 s` (`@debuginfo` skipped), merge `test` `449 ms` |
| Windows 11 | `multirepo5` | Total cold build `71.6 s → 69.3 s` (faster than Cargo), seeded `903.2 MiB`, shared pool `136` crates (`542.3 MiB`), `pack` `73.7 s`, `--in-place` `12.6 s` |
| WSL2 ext4 | `single` | Cargo warm test `36 ms` / check `4.11 s`; DyRust warm `50 ms` / Hot layer restore **`101 ms`** (`hot` 166.9 MiB) / cold CAS restore **`108 ms`** / `pack` **`403 ms`** / `check` `3.87 s` |
| WSL2 ext4 | `worktrees5` | Total cold build `33.9 s → 32.8 s`, seeded `647.9 MiB`, shared pool `51` crates (`162.0 MiB`), `pack` `1.31 s`, `check` `3.78 s`, merge `test` `50 ms` |
| WSL2 ext4 | `multirepo5` | Total cold build `30.3 s → 29.1 s`, seeded `643.2 MiB`, shared pool `128` crates (`452.1 MiB`), `pack` `1.61 s`, `check` `3.70 s`, merge `test` `55 ms` |
| macOS 15 (CI) | `single` | Cargo warm test `213 ms` / check `30.3 s`; DyRust warm `396 ms` / `--in-place` test **`306 ms`** / Hot layer (APFS CoW) restore **`670 ms`** (`hot` 132.1 MiB logical / 54.0 MiB disk) / cold CAS restore **`3.24 s`** / `check` `25.9 s` |
| macOS 15 (CI) | `worktrees5` | Total cold build `242.5 s → 219.4 s` (`lean` `167.2 s`), seeded `568.8 MiB`, shared pool `51` crates (`142.2 MiB`), `pack` `19.8 s`, `--in-place` `21.9 s` (test `336 ms`), merge `test` `247 ms` |
| macOS 15 (CI) | `multirepo5` | Total cold build `190.7 s → 178.8 s` (`lean` `158.2 s`), seeded `550.5 MiB`, shared pool `128` crates (`399.1 MiB`), `pack` `20.9 s`, `--in-place` `26.3 s` (test `260 ms`), merge `test` `256 ms` |

### Notes on measured behavior

- **`auto` `packed_7d_bytes` in the raw JSON**: In the `auto` arm, the restore benchmarks immediately precede the 7-day `prune` step, promoting `132.1–194.7 MiB` into `hot/` (`54.0 MiB` on disk with APFS compression on macOS). Because that sits below the default `hot` budget (`1 GiB`), `prune` retains `hot/` for fast subsequent restores (`280.0 / 431.8 / 500.1 MiB` on Windows; `254.7 / 327.2 / 428.3 MiB` on WSL2; `209.3 / 270.0 / 356.2 MiB` logical and `133.3 / 194.9 / 283.2 MiB` disk on macOS). The `lean` arm runs no intermediate restore, so `packed_7d_bytes` reflects pure archived storage with expired incremental caches removed. Under budget pressure or `--pool-max-size 0`, `hot/` is evicted automatically.
- **`--in-place` across shared slots**: `dyrust pack --in-place` skips files hard-linked outside the target slot to avoid altering other live targets, so `multirepo5` on Windows and macOS shows `-53.2%` rather than the higher savings seen on `worktrees5` and `single`. On Linux ext4, `--in-place` reports unsupported and exits cleanly.
- **macOS (CI / APFS)**: Measurements ran on GitHub Actions `macos-15-intel` (x86_64) via `.github/workflows/benchmark-macos.yml`; wall-clock times reflect shared CI hardware. Because `usage()` deduplicates by `(st_dev, st_ino)`, APFS CoW clones count as separate inodes, making active `multirepo5` figures conservative (`1,237.8 MiB` logical vs `1,008.7 MiB` plain Cargo).
- **`@debuginfo` skip on `check`**: Verified `true` on all Windows scenarios (`debug@debuginfo` stays archived on `dyrust check --lib`). On Linux and macOS default profiles, external `.pdb`/`.dSYM` debuginfo files are not emitted.

## Developer environment Rust project (Windows 11 / NTFS, `v0.3.0`)

Measured with `DyRust v0.3.0` on a single multi-crate Rust workspace in a developer environment on Windows 11 (NTFS). Sizes report deduplicated NTFS on-disk usage across managed build directories and final `target/` outputs.

| Setup | On disk | Saved (vs. `auto`) | Next test |
| :--- | ---: | ---: | ---: |
| Before pack (`auto`, uncompressed) | 2,308.6 MiB (2.25 GiB) | — | — |
| `auto` + default `pack --apply` (transparent LZX) | **479.5 MiB** | **-79.2%** | **2.62 s** |
| `auto` + `pack --archive --apply` (CAS zstd) | 491.5 MiB | -78.7% | 33.08 s |
| `lean` + default `pack --apply` (transparent LZX) | **246.8 MiB** | **-89.3%** | **2.01 s** |

- **Final `target/` & hardlinks**: Default `pack --apply` shrank `target/` alone from `139.1 MiB` to `29.5 MiB` (`-78.8%`) while preserving all hardlinks (`nlink >= 2`).
- **`lean` pre-pack baseline**: `lean` omitted test debuginfo and reduced uncompressed usage to `796.5 MiB` (`-65.5%` vs. `auto`), then `pack --apply` shrank it by another `69.0%` (`-549.7 MiB`) to `246.8 MiB`.
- **Pack duration & zero unpack wait**: Default `pack --apply` took `19.2 s` (`auto`) and `13.4 s` (`lean`), and subsequent tests ran with zero unpack wait (`2.62 s` / `2.01 s` total, `~0.2 s` build).

## Workspace worktree seeding & doctor diagnostics (`v0.4.0`)

Measured using `python benches/bench_real_world.py --scenarios workspace_worktrees --offline` (2 sibling Git worktrees, 17 workspace crates, isolated temporary directories).

| OS | Toolchain | `wt1 check` (Cargo → DyRust) | `wt1 test` (Cargo → DyRust) | Seeded (`test`) | `doctor` (bench) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Windows 11 (NTFS) | `rustc 1.93.0` (layout v1) | `435.2 ms → 515.2 ms` (`-18.4%`) | **`4,417.8 ms → 2,035.1 ms` (-53.9%)** | 86.2 MiB | `626 ms` |
| WSL2 Ubuntu-24.04 (ext4) | `rustc 1.100.1` (layout v2) | **`186.1 ms → 90.6 ms` (-51.3%)** | **`991.7 ms → 392.9 ms` (-60.4%)** | 132.9 MiB | **`12 ms`** |

- **Real developer-scale `dyrust doctor --json` (Windows 11)**: Against a large shared `CARGO_TARGET_DIR`, `CARGO_HOME`, and 642 legacy incompatible slots (read-only, non-destructive), `doctor` completed in `899 ms` cold / `736 ms` warm (`731 ms` / `721 ms` internal elapsed).
- **Single-run variability**: Sub-second `check` timings on Windows NTFS are sensitive to process startup and AV scanning; across repeated runs on the same `workspace_worktrees` fixture, `wt1 test` speedup ranged from `53.9%` to `79.7%` depending on OS cache state.

---

## Upstream crate benchmarks (1–3 copies, historical)

### Idle storage reduction (`auto`)

Generated from [`docs/storage-auto.json`](docs/storage-auto.json). Two or three workspace copies per case; observed peak disk usage during active pack/restore cycles was 1.06–1.31x default Cargo.

| Project · OS | Active (MiB) | Packed idle (MiB) | Saved |
| :--- | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 30.5 | 11.5 | 62.3% |
| `httpdate-1.0.4` · Windows | 643.5 | 141.5 | 78.0% |
| `percent-encoding-2.3.2` · WSL2 | 29.6 | 9.4 | 68.3% |
| `httpdate-1.0.4` · WSL2 | 681.3 | 65.8 | 90.3% |
| `grep-regex-0.1.15` · Windows | 133.6 | 29.3 | 78.1% |
| `tokio-1.54.2` · Windows | 827.9 | 232.8 | 71.9% |
| `bevy_ecs-0.19.0` · Windows | 2,211.7 | 779.4 | 64.8% |
| `axum-0.8.9` \* · Windows | 166.2 | 49.7 | 70.1% |
| `tauri-2.13.1` \* · Windows | 1,758.1 | 390.8 | 77.8% |
| `ra_ap_syntax-0.0.285` \* · Windows | 310.3 | 80.2 | 74.2% |

\* Minimal consumer test (upstream crate archives omit full test fixtures). Windows additional crates used Rust 1.97.1 with `CARGO_PROFILE_TEST_DEBUG=0`; `percent-encoding` and `httpdate` used default profiles.

### Single workspace (`--copies 1`)

Generated from [`docs/storage-single.json`](docs/storage-single.json) (Windows, Rust 1.93.0, default profiles, single workspace copy). Unlike the 2–3 copy runs above, savings come strictly from zstd compression rather than cross-copy deduplication.

| Project · OS | Active (MiB) | Packed idle (MiB) | Saved | Peak vs Cargo | Restore (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 10.17 | 3.86 | 62.1% | 1.01x | 223.6 |
| `httpdate-1.0.4` · Windows | 214.50 | 58.40 | 72.8% | 1.23x | 839.3 |

Compared with 3 copies of `httpdate-1.0.4` (78.0% saved), cross-copy deduplication adds the remaining ~5.2 percentage points on top of zstd compression.

### Active `disk_bytes` (historical snapshot)

From [`docs/storage-active.json`](docs/storage-active.json) (sum of 3 workspaces; `GetCompressedFileSizeW` on Windows NTFS, `st_blocks * 512` on WSL2 ext4). Post-test packing was disabled. The WSL2 rows are historical measurements from an earlier revision that included Linux ext4 incremental packing.

| Project · OS | Cargo post-edit | DyRust post-edit | Post-edit saved | Post-restore saved |
| :--- | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 30.43 MiB | 26.92 MiB | 11.55% | 32.74% |
| `httpdate-1.0.4` · Windows | 643.28 MiB | 438.45 MiB | 31.84% | 49.19% |
| `percent-encoding-2.3.2` · WSL2 | 30.01 MiB | 25.33 MiB | 15.59% | 15.59% |
| `httpdate-1.0.4` · WSL2 | 687.32 MiB | 683.07 MiB | 0.62% | 0.61% |

Observed logical peaks were 0.94–1.09x default Cargo. Restoring and retesting `httpdate` on Windows took 0.96–4.45 s in that earlier revision (prior to removing per-file `sync_all()` and adding the hot shared layer and checksum fast path).

### Active `lean` mode (no test debuginfo)

From [`docs/storage-lean.json`](docs/storage-lean.json) (sum of 3 workspaces; median timings; before packing). Windows: Rust 1.93.0; WSL2: Rust 1.100.1.

| Project · OS | Default Cargo | `lean` | Saved | Warm no-op (Cargo / `lean`) | Post-edit (Cargo / `lean`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 30.43 MiB | 15.13 MiB | 50.29% | 57.8 / 90.2 ms | 523.2 / 531.0 ms |
| `httpdate-1.0.4` · Windows | 643.29 MiB | 360.37 MiB | 43.98% | 131.0 / 181.0 ms | 531.1 / 578.9 ms |
| `percent-encoding-2.3.2` · WSL2 | 30.01 MiB | 9.79 MiB | 67.37% | 11.4 / 12.8 ms | 75.5 / 69.8 ms |
| `httpdate-1.0.4` · WSL2 | 687.32 MiB | 343.30 MiB | 50.05% | 33.3 / 33.6 ms | 100.1 / 93.6 ms |

Repeated test-function edit loops (10 alternating rounds, single workspace, delayed 10 s NTFS allocation check) are recorded in [`docs/storage-loop-delayed.json`](docs/storage-loop-delayed.json).

### `compact` mode (pack after every passing test)

From [`docs/storage-test-packed.json`](docs/storage-test-packed.json) (sum of 3 workspaces; timings include unpack, test, and repack).

| Project · OS | Default Cargo | Packed post-edit | Saved | Warm no-op (Cargo / `compact`) | Post-edit (Cargo / `compact`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 30.43 MiB | 11.47 MiB | 62.31% | 60.1 / 1,243.5 ms | 655.8 / 3,607.3 ms |
| `httpdate-1.0.4` · Windows | 643.27 MiB | 141.53 MiB | 78.00% | 133.6 / 6,266.6 ms | 545.8 / 7,403.4 ms |
| `percent-encoding-2.3.2` · WSL2 | 30.01 MiB | 9.82 MiB | 67.27% | 15.1 / 83.7 ms | 85.2 / 143.4 ms |
| `httpdate-1.0.4` · WSL2 | 687.32 MiB | 68.00 MiB | 90.11% | 40.5 / 355.9 ms | 174.9 / 448.2 ms |

## Reproducing

Build the binary with `cargo build --release --locked --bin dyrust`. The scripts require Python 3.12+ and cached Cargo dependencies.

```sh
# Real-world workloads (single, 5 worktrees, 5 distinct repos)
python benches/bench_real_world.py --check-templates
python benches/bench_real_world.py --binary target/release/dyrust.exe --output docs/storage-real-world-win.json
python3 benches/bench_real_world.py --binary target/release/dyrust --output docs/storage-real-world-wsl.json
python3 benches/bench_real_world.py --binary target/release/dyrust --output docs/storage-real-world-macos.json
python benches/report_real_world.py
# Or trigger .github/workflows/benchmark-macos.yml via workflow_dispatch

# Historical pinned upstream crate benchmarks
python benches/bench_storage_auto.py --binary target/release/dyrust.exe --archives <crate-archive-directory> --copies 3 --output samples.json
python benches/bench_storage_auto.py --binary target/release/dyrust.exe --archives <crate-archive-directory> --copies 1 --output single.json
python benches/bench_storage_auto.py --binary target/release/dyrust.exe --workspace <tokio-1.54.2> -p tokio --edit-file tokio/src/lib.rs --features full,test-util --output tokio.json
python benches/bench_storage_loop.py --binary target/release/dyrust.exe --archives <crate-archive-directory> --rounds 10 --output loop.json
python benches/report_storage.py
```

Pass `--active` with new JSON files to `report_storage.py` to update `storage-active.json`, `storage-lean.json`, or `storage-test-packed.json`.
