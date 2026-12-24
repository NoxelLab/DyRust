# Contributing to DyRust

Use stable Rust 1.88+, a C toolchain, and Python 3.12+. From the repository root, run:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python -B -m unittest discover -s benches -p "test_*.py"
```

Source modules live in [src/](src/) and integration tests in [tests/storage.rs](tests/storage.rs). Tests must use temporary workspaces and a private `DYRUST_STORAGE_DIR` so existing Cargo targets, active builds, and user configuration remain untouched.

For changes to compression or reclamation, verify read-only inspection, dry runs, interrupted jobs, and restoration. Compare test outcomes against Cargo and report active size, packed size, peak usage, and restore cost separately. See [BENCHMARKS.md](BENCHMARKS.md).
