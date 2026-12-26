# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

[English](README.md) | [日本語](README.ja.md) | 简体中文 | [한국어](README.ko.md)

将 Rust 开发的磁盘占用减少 69–94%。

DyRust 会把多个工作区中闲置的中间构建产物去重后以 zstd 压缩保存，并在下次构建时仅自动恢复所需的 profile。最终可执行文件和库仍输出到 Cargo 默认的 `target/`，仅通过 `CARGO_BUILD_BUILD_DIR` 重定向中间产物目录。

- **不删除即可大幅瘦身，非 CoW 文件系统同样有效**：对休眠的中间构建产物进行内容去重与 zstd 压缩，下次构建时仅自动恢复所需 profile；既避免全量重编，又能在不支持 CoW / Reflink 的常规 Windows（NTFS）和 Linux（ext4）上稳定减少 69–94% 磁盘占用。
- **无侵入且原生支持三大平台**：无需强制启用 `RUSTC_WRAPPER`、修改 Cargo 或替换构建系统，直接配合原生 `cargo`（1.91+）运行并保留 `target/` 中的最终产物，完整支持 Windows / Linux / macOS。

## 基准测试

### Windows 11 (NTFS)

![Windows 11 真实工作负载存储缩减图表](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) 真实工作负载存储缩减图表](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 真实工作负载存储缩减图表](docs/assets/storage-macos.svg)

基于真实 crates.io 依赖图在 Windows 11（NTFS）、WSL2 Ubuntu-24.04（ext4）和 macOS 15（APFS，GitHub Actions `macos-15-intel`）上的实测结果：单仓库 `-69–75%`、5 个独立项目 `-77–90%`、5 个 worktree `-81–94%`。零解压等待的 `--in-place` 透明压缩在 Windows NTFS 上减少 `75–76%`，在 macOS APFS 上减少 `61–66%`。单仓库恢复并测试耗时在 Linux/WSL2 上约 `0.1 秒`，在 Windows 11 上为热共享层 `0.53 秒` / 冷 CAS `1.17 秒` / `--in-place` `0.31 秒`，在 macOS CI 上为热 APFS CoW `0.67 秒` / 冷 CAS `3.24 秒` / `--in-place` `0.31 秒`；跨工作区共享预热还缩短了 5 项目冷构建总耗时（Windows: `71.6 s → 69.3 s`，WSL2: `30.3 s → 29.1 s`，macOS CI: `190.7 s → 178.8 s`）。完整数据与复现方式见 [BENCHMARKS.md](BENCHMARKS.md) 和 [docs/storage-real-world.json](docs/storage-real-world.json)。

## 安装

### 预编译二进制文件（GitHub Releases）

从 [GitHub Releases](https://github.com/NoxelLab/DyRust/releases/latest) 下载对应平台的归档（`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` / `x86_64-pc-windows-msvc` / `aarch64-apple-darwin` / `x86_64-apple-darwin`）和 `SHA256SUMS.txt`，并校验哈希:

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

### 从源码构建

构建需要 Rust 1.88+ 和 MSVC / gcc / clang:

```sh
cargo install --locked dyrust
```

或者从 Git 安装最新版本：

```sh
cargo install --locked --git https://github.com/NoxelLab/DyRust
```

或者从本地克隆安装：

```sh
cargo install --locked --path .
```

通过 `CARGO_BUILD_BUILD_DIR` 实现自动管理需要 **Cargo 1.91+**；`status` 和 `scan` 也可在更早版本的 Cargo 上运行。

## 用法

在不修改任何文件的前提下检查 Cargo 目标目录、`CARGO_HOME` 缓存、管理存储及节省空间统计：

```sh
dyrust status
dyrust status --duplicates
```

批量扫描现有项目，并在保留最终二进制文件的前提下将闲置中间产物无损压缩纳管：

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7 --dry-run
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

直接通过 `dyrust` 执行 Cargo 命令，即可将中间产物交由 `~/.dyrust/storage/managed-v1` 管理（可通过 `DYRUST_STORAGE_DIR` 修改），并在下次构建时自动恢复：

```sh
dyrust test --lib
dyrust build --release
dyrust nextest run --profile ci
```

支持的子命令包括 `build`、`check`、`test`、`run`、`clippy`、`bench`、`doc`、`clean`、`nextest`、`hack`、`zigbuild`、`miri` 和 `expand`。

压缩采用单遍 SHA-256 与 zstd level 1，并将 `<profile>@incremental` 与主 profile 分离。通过 `dyrust pack --cold-only --apply` 可在保留 `deps/` 的同时优先压缩 `incremental` 与 `doc`；恢复时仅解压所需 profile 并跳过过期增量缓存。当缓存 CAS blob 仍存在时（例如跨槽位或全局共享池引用），`index.json` 会通过快速头部校验跳过重哈希与重压缩。

安全的外部依赖（排除工作区成员与含构建脚本的 crate）会附带 `rustc` / 环境指纹收入带容量上限的全局共享池，供其他无关项目以及 `Cargo.lock` 更新后的现有槽位按匹配环境复用；在 APFS / Btrfs / XFS 上优先使用零拷贝 CoW Reflink（`fclonefileat` / `FICLONE`）。压缩阶段在全局锁外执行，后台压缩不会阻塞其他工作区。已删除的工作区会在 `prune` 时被优先回收。

压缩闲置槽位、设置容量上限、清理 `CARGO_HOME` 缓存，或查看与修改策略：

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

`pack`、`prune` 与 `scan --pack` 默认仅预览变更，传入 `--apply` 才会实际执行。`prune --apply` 可能删除已归档文件，之后需要重新编译。

## 与其他工具对比与并用

| 工具 / 方案 | 优势 | 与 DyRust 的区别 | 能否并用 |
| --- | --- | --- | --- |
| `sccache` / `kache`（编译缓存） | 通过 `RUSTC_WRAPPER` 跨工作区复用编译结果、加快重编 | 侧重编译期缓存，不对休眠 `target/` 做按 profile 压缩与恢复（`kache` 的零拷贝省空间也依赖 CoW Reflink）。 | **可（互补）** — 用 `sccache` / `kache` 加速编译，用 DyRust 压缩保管休眠产物。 |
| `mr-boxington` (`mbx`) / 共享 `CARGO_TARGET_DIR` / 外部 `build-dir` 槽位池 | 活跃构建或 worktree 间快速复用与磁盘预算控制 | 以活跃期共享复用为主，不做休眠期 zstd + CAS 归档；共享 `CARGO_TARGET_DIR` 在并发构建时会发生锁竞争。 | **不建议同时启用** — 会与 `cargo` 封装层或 `CARGO_BUILD_BUILD_DIR` 重定向冲突。 |
| `cargo-sweep` / `kondo` / `cargo-clean-all`（清理 / GC 工具） | 快速删除陈旧 `target/` 释放空间 | 删除后需要全量重编；DyRust 会压缩保存休眠中间产物并按需自动恢复。 | **可（需注意）** — 可用于清理未托管项目；清理 `~/.dyrust` 托管目录请使用 `dyrust prune`。 |
| `worktrunk`（CoW 预热）/ Btrfs、ZFS、APFS CoW | 在支持 CoW 的文件系统上实现零拷贝 worktree 复制或透明压缩 | 依赖特定 CoW 文件系统；DyRust 可运行在常规 NTFS / ext4 / APFS 上，并在支持的文件系统中自动利用 Reflink。 | **可** — 可与 worktree 管理工具配合使用（无需再整目录复制 `target/`）。 |

## 模式

通过 `DYRUST_STORAGE_MODE` 调整自动行为：

| 模式 | 行为 |
| --- | --- |
| `auto`（默认） | 保留测试调试信息，在达到 `cold_days`（默认 7 天）或容量吃紧时压缩休眠槽位。 |
| `lean` | 为符合条件的 `cargo test` 省略调试信息（`CARGO_PROFILE_TEST_DEBUG=0`, `strip=debuginfo`）。 |
| `compact` | 保留调试信息，在每次符合条件的 `cargo test` 通过后执行压缩。 |
| `off` | 关闭自动管理与自动维护。 |

设置了 `CI` 且未显式指定 `DYRUST_STORAGE_MODE` 时，默认为 `off`。也可使用 `dyrust policy --disable` 暂停维护，或用 `dyrust policy --reset` 恢复默认策略。

## Shell 与编辑器集成

既可以输出配置片段，也可以直接用 `--install` / `--uninstall` 安全地写入或移除：

```sh
dyrust setup powershell --install
dyrust setup bash --install
dyrust setup zsh --install
dyrust setup fish --install
dyrust setup nushell --install
dyrust setup ide --install
dyrust setup schedule --install
```

可传入 `--path <file>` 指定自定义配置文件。并行使用编辑器或多个终端时，可设置 `DYRUST_STORAGE_SLOT`（例如 `editor`、`terminal`）来区分各自的中间产物目录。

## 卸载

移除已安装的钩子与编辑器配置，预览并清理管理存储中的全部休眠槽位：

```sh
dyrust setup bash --uninstall
dyrust setup ide --uninstall
dyrust setup schedule --uninstall
dyrust prune --all --dry-run
dyrust prune --all --apply
cargo uninstall dyrust
```

## 文档

- [存储管理指南](docs/storage.md)（模式、profile 拆分、共享池、后台压缩、定时任务、策略、Windows NTFS 压缩）
- [路线图](docs/roadmap.md)（发布后改进：远程 CAS 同步与 CI 缓存）
- [基准测试](BENCHMARKS.md)
- [参与贡献](CONTRIBUTING.md) · [安全说明](SECURITY.md) · [更新日志](CHANGELOG.md)

## 许可证

采用 [Apache-2.0](LICENSE-APACHE) 或 [MIT](LICENSE-MIT) 双重许可。
