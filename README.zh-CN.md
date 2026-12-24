# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

[English](README.md) | [日本語](README.ja.md) | 简体中文 | [한국어](README.ko.md)

将 Rust 开发过程中容易膨胀的磁盘占用减少 62–90%。

DyRust 会把多个工作区中闲置的中间构建产物去重后以 zstd 压缩保存，并在下次构建时仅自动恢复所需的 profile。最终可执行文件和库仍输出到 Cargo 默认的 `target/`，仅通过 `CARGO_BUILD_BUILD_DIR` 重定向中间产物目录。

## 基准测试

![闲置存储占用缩减图表](docs/assets/storage-auto.svg)

数据为 2–3 个工作区副本的逻辑文件大小（含最终输出）在闲置压缩前后的对比（单个工作区的缩减比例主要取决于 zstd 压缩效果）。活跃构建时占用略高于原生 Cargo，压缩与恢复期间峰值为原生 Cargo 的 1.06–1.31 倍，恢复操作会增加下次构建耗时。完整数据与复现方式见 [BENCHMARKS.md](BENCHMARKS.md) 和 [docs/storage-auto.json](docs/storage-auto.json)。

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
dyrust pack --apply --background

dyrust prune --max-size 20GiB --dry-run
dyrust prune --cargo-cache --dry-run
dyrust policy --max-size 20GiB --min-free-space 5GiB --incremental-days 3 --cold-days 7 --inactive-days 30 --pool-max-size 2GiB --background-pack
dyrust policy
```

`pack`、`prune` 与 `scan --pack` 默认仅预览变更，传入 `--apply` 才会实际执行。`prune --apply` 可能删除已归档文件，之后需要重新编译。

## 与其他方案对比

| 方案 | 优势 | 与 DyRust 的区别 |
| --- | --- | --- |
| 共享 `CARGO_TARGET_DIR` | 无压缩/恢复开销 | 多工作区并发会锁竞争且体积不断膨胀；DyRust 隔离槽位并去重休眠产物。 |
| `sccache` | 本地/分布式编译缓存 | 不压缩或回收闲置 `target/`；可与 DyRust 并用。 |
| `cargo-sweep` / `kondo` | 删除旧 `target/` | 清理后需要全量重编；DyRust 压缩保存休眠中间产物并自动恢复。 |
| Btrfs / ZFS CoW | 文件系统透明去重与压缩 | 依赖特定文件系统；DyRust 可直接运行在常见 NTFS / ext4 / APFS 上。 |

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
