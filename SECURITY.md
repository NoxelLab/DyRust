# Security

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/NoxelLab/DyRust/security/advisories/new). Include the OS, filesystem, Cargo and DyRust versions, a minimal reproduction, and affected paths with personal details removed.

## Safe use

- Use a private, dedicated storage directory (`DYRUST_STORAGE_DIR` or the default `~/.dyrust/storage`). Anyone who can write to it can affect subsequent builds.
- Only build trusted workspaces. Cargo runs build scripts and project code with your privileges; DyRust manages storage layout, not sandboxing.
- `dyrust status` and `dyrust scan` (without `--pack`) are read-only and do not initialize the storage directory. Pass `--target-dir` to avoid invoking `cargo metadata`.
- Check `--dry-run` output before passing `--apply` to `scan --pack`, `pack`, or `prune` (including `--cargo-cache`). Pruning can delete archived outputs and require a rebuild.
- Verify the path to `dyrust` and review generated shell or editor configuration before using `dyrust setup <target> --install`. Redact local paths from JSON reports before sharing them.
