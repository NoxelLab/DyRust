# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

[English](README.md) | 日本語 | [简体中文](README.zh-CN.md) | [한국어](README.ko.md)

Rust 開発でのディスク使用量を 69〜94% 削減します。

複数ワークスペースに残る中間生成物を重複排除と zstd 圧縮でまとめて保管し、次のビルド前に必要なプロファイルだけを自動で復元します。最終バイナリは通常の `target/` に残し、`CARGO_BUILD_BUILD_DIR` を使って中間生成物だけを管理領域へ分離します。

- **消さずに縮めて自動で戻す（非 CoW 環境でも有効）**: 休眠中の中間生成物を重複排除と zstd 圧縮で保管し、次回ビルド時に必要なプロファイルだけを自動で復元します。フルリビルドを避けつつ、CoW / Reflink が使えない通常の Windows（NTFS）や Linux（ext4）でも 69〜94% 削減できます。
- **非侵襲＆3 OS 完結**: `RUSTC_WRAPPER` や Cargo の改造・独自ビルドシステムへの置き換えを強制せず、通常の `cargo`（1.91+）と `target/` の最終バイナリをそのまま保ったまま Windows / Linux / macOS で動作します。

## ベンチマーク

### Windows 11 (NTFS)

![Windows 11 実運用ワークロードのディスク容量削減グラフ](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) 実運用ワークロードのディスク容量削減グラフ](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 実運用ワークロードのディスク容量削減グラフ](docs/assets/storage-macos.svg)

実在の crates.io 依存構成を用い、Windows 11（NTFS）・WSL2 Ubuntu-24.04（ext4）・macOS 15（APFS, GitHub Actions `macos-15-intel`）で単一リポ（`-69〜75%`）・5 つの別プロジェクト（`-77〜90%`）・5 worktree（`-81〜94%`）を実測した結果です。展開待ち 0 秒の `--in-place` 透過圧縮では Windows NTFS で `-75〜76%`、macOS APFS で `-61〜66%` を達成します。単一リポの復元＋テスト時間は Linux/WSL2 で約 `0.1 秒`、Windows 11 で Hot 層 `0.53 秒` / コールド CAS `1.17 秒` / `--in-place` `0.31 秒`、macOS CI で Hot CoW `0.67 秒` / コールド CAS `3.24 秒` / `--in-place` `0.31 秒` でした。また共有シードにより 5 リポ初回合計ビルド時間も短縮されました（Windows: `71.6 s → 69.3 s`、WSL2: `30.3 s → 29.1 s`、macOS CI: `190.7 s → 178.8 s`）。全データと再現手順は [BENCHMARKS.md](BENCHMARKS.md) と [docs/storage-real-world.json](docs/storage-real-world.json) を参照してください。

## インストール

### プリビルドバイナリ（GitHub Releases）

[GitHub Releases](https://github.com/NoxelLab/DyRust/releases/latest) から環境に合ったアーカイブ（`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` / `x86_64-pc-windows-msvc` / `aarch64-apple-darwin` / `x86_64-apple-darwin`）と `SHA256SUMS.txt` を取得し、チェックサムを検証します:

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

### ソースからビルド

ビルドには Rust 1.88 以降と MSVC / gcc / clang が必要です:

```sh
cargo install --locked dyrust
```

Git の最新版を入れる場合:

```sh
cargo install --locked --git https://github.com/NoxelLab/DyRust
```

ローカルクローンから入れる場合:

```sh
cargo install --locked --path .
```

`CARGO_BUILD_BUILD_DIR` による自動管理には **Cargo 1.91 以降**が必要です。`status` と `scan` はそれより古い Cargo でも利用できます。

## 使い方

既存の `target/`、`CARGO_HOME` キャッシュ、管理領域の削減効果を変更せずに確認するには:

```sh
dyrust status
dyrust status --duplicates
```

既存プロジェクトを横断スキャンし、最終バイナリを残したまま休眠中の中間生成物だけを非破壊で圧縮・取り込みできます。

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7 --dry-run
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

Cargo コマンドをそのまま `dyrust` 経由で実行すると、中間生成物が `~/.dyrust/storage/managed-v1`（`DYRUST_STORAGE_DIR` で変更可能）で管理され、次回ビルド時に自動復元されます。

```sh
dyrust test --lib
dyrust build --release
dyrust nextest run --profile ci
```

対応サブコマンドは `build` / `check` / `test` / `run` / `clippy` / `bench` / `doc` / `clean` / `nextest` / `hack` / `zigbuild` / `miri` / `expand` です。

圧縮は SHA-256 と zstd level 1 のシングルパス処理で行い、`<profile>@incremental` を本体から分離します。`dyrust pack --cold-only --apply` なら `deps/` を残したまま `incremental` と `doc` だけを先に圧縮でき、復元時は必要なプロファイルだけを展開して期限切れの `incremental` はスキップします。`index.json` は CAS ブロブが残っている場合（他スロットや共有プール参照中）に高速ヘッダ確認で再ハッシュ・再圧縮をスキップします。

安全な外部クレート（ワークスペース本体とビルドスクリプト付きクレートを除外）は `rustc` / 環境フィンガープリント付きで上限付きグローバル共有プールへ収集され、別リポジトリや `Cargo.lock` 更新後の既存スロットからも一致する成果物だけを再利用できます。APFS / Btrfs / XFS ではゼロコピーの CoW Reflink（`fclonefileat` / `FICLONE`）で投影します。圧縮処理はグローバルロック外で実行されるため、裏パック中も別ワークスペースのビルドや `status` をブロックしません。削除済みワークスペースは孤立スロットとして `prune` 時に優先回収されます。

休眠スロットの圧縮、容量上限の設定、`CARGO_HOME` キャッシュ整理、ポリシーの確認・変更:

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

`pack`、`prune`、`scan --pack` は `--apply` を付けるまでプレビューのみ行います。`prune --apply` は圧縮済みの保管ファイルも削除する場合があり、その場合は次回再ビルドになります。

## 他ツールとの比較と併用

| ツール / 手法 | 強み | DyRust との違い | 併用 |
| --- | --- | --- | --- |
| `sccache` / `kache`（コンパイラキャッシュ） | `RUSTC_WRAPPER` でワークスペース横断の再コンパイルを短縮 | 休眠中 `target/` の圧縮保管・プロファイル別復元は対象外（`kache` はゼロコピー省容量に CoW Reflink を前提とする）。 | **可（補完関係）** — ビルド高速化は `sccache` / `kache`、休眠領域の圧縮保管は DyRust と使い分け可能。 |
| `mr-boxington` (`mbx`) / 共有 `CARGO_TARGET_DIR` / 外部 `build-dir` プール系 | アクティブビルドや worktree 間の高速再利用・ディスク予算制御 | アクティブ時の共有・再利用が中心で休眠時の zstd＋CAS 圧縮保管は行わない。共有 `CARGO_TARGET_DIR` は並列ビルドでロック競合する。 | **非推奨（競合）** — `cargo` ラッパーや `CARGO_BUILD_BUILD_DIR` の制御が重複するため同時有効化は避ける。 |
| `cargo-sweep` / `kondo` / `cargo-clean-all`（削除・GC 系） | 古い `target/` を即座に削除して空き容量を確保 | 削除後はフルリビルドが必要。DyRust は休眠中の中間生成物を圧縮保管して自動復元する。 | **可（注意あり）** — 管理外プロジェクトの掃除には併用可。`~/.dyrust` 管理領域の削除は `dyrust prune` を使う。 |
| `worktrunk`（CoW シード） / Btrfs・ZFS・APFS CoW | 対応 FS でのゼロコピー worktree 複製や透過圧縮 | CoW 対応 FS が前提。DyRust は通常の NTFS / ext4 / APFS 上で動作し、対応 FS では共有プール展開に Reflink も自動活用する。 | **可** — worktree 管理と併用可能（`target/` 丸ごと複製は DyRust の外部管理と重複するため不要）。 |

## モード

`DYRUST_STORAGE_MODE` で自動動作を切り替えられます。

| モード | 動作 |
| --- | --- |
| `auto`（既定） | テストのデバッグ情報を維持。`cold_days`（既定 7 日）経過や容量逼迫時に休眠スロットを圧縮する。 |
| `lean` | 対象の `cargo test` でデバッグ情報を省く（`CARGO_PROFILE_TEST_DEBUG=0`, `strip=debuginfo`）。 |
| `compact` | デバッグ情報を維持したまま、対象の `cargo test` 成功後に毎回圧縮する。 |
| `off` | 自動管理と自動メンテナンスを止める。 |

`CI` が設定されている場合は、`DYRUST_STORAGE_MODE` を明示しない限り `off` になります。`dyrust policy --disable` で自動メンテナンスを停止でき、`dyrust policy --reset` で既定値に戻せます。

## シェル・エディタ連携

スニペット出力に加え、`--install` / `--uninstall` でシェルプロファイルや VS Code 設定ファイルへ安全に追記・撤去できます。

```sh
dyrust setup powershell --install
dyrust setup bash --install
dyrust setup zsh --install
dyrust setup fish --install
dyrust setup nushell --install
dyrust setup ide --install
dyrust setup schedule --install
```

任意のファイルを指定したい場合は `--path <file>` を付けます。エディタや複数ターミナルを並行して使う場合は、`DYRUST_STORAGE_SLOT`（例: `editor`、`terminal`）で中間生成物のスロットを分けられます。

## アンインストール

導入したフックやエディタ設定を外し、管理領域の休眠スロットを削除してアンインストールします。

```sh
dyrust setup bash --uninstall
dyrust setup ide --uninstall
dyrust setup schedule --uninstall
dyrust prune --all --dry-run
dyrust prune --all --apply
cargo uninstall dyrust
```

## ドキュメント

- [ストレージ管理ガイド](docs/storage.md)（モード、プロファイル分離、共有プール、非同期パック、定期実行、ポリシー、Windows NTFS 圧縮）
- [ロードマップ](docs/roadmap.md)（公開後改善: リモート CAS 同期・CI キャッシュ）
- [ベンチマーク](BENCHMARKS.md)
- [コントリビューション](CONTRIBUTING.md) · [セキュリティ](SECURITY.md) · [変更履歴](CHANGELOG.md)

## ライセンス

[Apache-2.0](LICENSE-APACHE) または [MIT](LICENSE-MIT) のデュアルライセンスです。
