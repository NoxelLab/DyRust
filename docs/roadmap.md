# Roadmap

Post-release improvements planned after `v0.1.0` packaging (`crates.io` publication, GitHub Releases binaries, and `cargo-binstall` verification).

## Remote CAS sync and CI caching

DyRust already stores build artifacts as profile-partitioned manifests (`archive.json` v2) backed by content-addressed zstd blobs (`objects/<sha256>`). Extending that layout across machines unlocks incremental remote caching without re-uploading full `target/` tarballs:

- **Commands**: `dyrust push` and `dyrust pull` uploading and downloading only missing SHA-256 blobs relative to a remote manifest.
- **Backends**: S3-compatible object stores (AWS S3, Cloudflare R2, MinIO) and GitHub Actions Cache API.
- **GitHub Action**: Drop-in CI step that restores matching profile buckets and pushes newly produced external crates and changed workspace artifacts.
- **Open design items**:
  - Authentication and scoped read/write tokens (read-only PRs vs writable main branch).
  - Optional client-side encryption or namespace isolation for multi-tenant buckets.
  - Remote garbage collection and TTL coordination with `archive.json` manifests.
  - Deterministic key scoping across `rustc` version, target triple, `RUSTFLAGS`, and `CARGO_HOME` paths.
