# Benchmarks

All storage numbers report logical file sizes (including final outputs) across isolated workspace copies unless marked `disk_bytes`. Test names and outcomes were verified against default Cargo in every phase. See [`docs/storage.md`](docs/storage.md) for methodology and settings.

## Idle storage reduction (`auto`)

Generated from [`docs/storage-auto.json`](docs/storage-auto.json). Two or three workspace copies per case; observed peak disk usage during active pack/restore cycles was 1.06–1.31x default Cargo.

![Idle storage reduction chart](docs/assets/storage-auto.svg)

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

## Single workspace (`--copies 1`)

Generated from [`docs/storage-single.json`](docs/storage-single.json) (Windows, Rust 1.93.0, default profiles, single workspace copy). Unlike the 2–3 copy runs above, savings come strictly from zstd compression rather than cross-copy deduplication.

| Project · OS | Active (MiB) | Packed idle (MiB) | Saved | Peak vs Cargo | Restore (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 10.17 | 3.86 | 62.1% | 1.01x | 223.6 |
| `httpdate-1.0.4` · Windows | 214.50 | 58.40 | 72.8% | 1.23x | 839.3 |

Compared with 3 copies of `httpdate-1.0.4` (78.0% saved), cross-copy deduplication adds the remaining ~5.2 percentage points on top of zstd compression.

## Active `disk_bytes` (historical snapshot)

From [`docs/storage-active.json`](docs/storage-active.json) (sum of 3 workspaces; `GetCompressedFileSizeW` on Windows NTFS, `st_blocks * 512` on WSL2 ext4). Post-test packing was disabled. The WSL2 rows are historical measurements from an earlier revision that included Linux ext4 incremental packing.

| Project · OS | Cargo post-edit | DyRust post-edit | Post-edit saved | Post-restore saved |
| :--- | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 30.43 MiB | 26.92 MiB | 11.55% | 32.74% |
| `httpdate-1.0.4` · Windows | 643.28 MiB | 438.45 MiB | 31.84% | 49.19% |
| `percent-encoding-2.3.2` · WSL2 | 30.01 MiB | 25.33 MiB | 15.59% | 15.59% |
| `httpdate-1.0.4` · WSL2 | 687.32 MiB | 683.07 MiB | 0.62% | 0.61% |

Observed logical peaks were 0.94–1.09x default Cargo. Restoring and retesting `httpdate` on Windows took 0.96–4.45 s because NTFS-compressed files >= 1 MiB are synced before publishing.

## Active `lean` mode (no test debuginfo)

From [`docs/storage-lean.json`](docs/storage-lean.json) (sum of 3 workspaces; median timings; before packing). Windows: Rust 1.93.0; WSL2: Rust 1.100.1.

| Project · OS | Default Cargo | `lean` | Saved | Warm no-op (Cargo / `lean`) | Post-edit (Cargo / `lean`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 30.43 MiB | 15.13 MiB | 50.29% | 57.8 / 90.2 ms | 523.2 / 531.0 ms |
| `httpdate-1.0.4` · Windows | 643.29 MiB | 360.37 MiB | 43.98% | 131.0 / 181.0 ms | 531.1 / 578.9 ms |
| `percent-encoding-2.3.2` · WSL2 | 30.01 MiB | 9.79 MiB | 67.37% | 11.4 / 12.8 ms | 75.5 / 69.8 ms |
| `httpdate-1.0.4` · WSL2 | 687.32 MiB | 343.30 MiB | 50.05% | 33.3 / 33.6 ms | 100.1 / 93.6 ms |

Repeated test-function edit loops (10 alternating rounds, single workspace, delayed 10 s NTFS allocation check) are recorded in [`docs/storage-loop-delayed.json`](docs/storage-loop-delayed.json).

## `compact` mode (pack after every passing test)

From [`docs/storage-test-packed.json`](docs/storage-test-packed.json) (sum of 3 workspaces; timings include unpack, test, and repack).

| Project · OS | Default Cargo | Packed post-edit | Saved | Warm no-op (Cargo / `compact`) | Post-edit (Cargo / `compact`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `percent-encoding-2.3.2` · Windows | 30.43 MiB | 11.47 MiB | 62.31% | 60.1 / 1,243.5 ms | 655.8 / 3,607.3 ms |
| `httpdate-1.0.4` · Windows | 643.27 MiB | 141.53 MiB | 78.00% | 133.6 / 6,266.6 ms | 545.8 / 7,403.4 ms |
| `percent-encoding-2.3.2` · WSL2 | 30.01 MiB | 9.82 MiB | 67.27% | 15.1 / 83.7 ms | 85.2 / 143.4 ms |
| `httpdate-1.0.4` · WSL2 | 687.32 MiB | 68.00 MiB | 90.11% | 40.5 / 355.9 ms | 174.9 / 448.2 ms |

## Reproducing

Build the binary with `cargo build --release --locked --bin dyrust`. The scripts require Python 3.12+, local `.crate` archives matching `PINNED_ARCHIVES` in `benches/bench_storage_auto.py`, and cached Cargo dependencies.

```sh
python benches/bench_storage_auto.py --binary target/release/dyrust.exe --archives <crate-archive-directory> --copies 3 --output samples.json
python benches/bench_storage_auto.py --binary target/release/dyrust.exe --archives <crate-archive-directory> --copies 1 --output single.json
python benches/bench_storage_auto.py --binary target/release/dyrust.exe --workspace <tokio-1.54.2> -p tokio --edit-file tokio/src/lib.rs --features full,test-util --output tokio.json
python benches/bench_storage_loop.py --binary target/release/dyrust.exe --archives <crate-archive-directory> --rounds 10 --output loop.json
python benches/report_storage.py
```

Pass `--active` with new JSON files to `report_storage.py` to update `storage-active.json`, `storage-lean.json`, or `storage-test-packed.json`.
