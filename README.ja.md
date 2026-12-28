# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

[English](README.md) | 日本語 | [简体中文](README.zh-CN.md) | [한국어](README.ko.md)

Rust 開発でのディスク使用量を 69〜94% 削減。

最終バイナリは通常の `target/` に残したまま、`CARGO_BUILD_BUILD_DIR` を使って中間生成物だけを管理領域へ分離します。

ファイルシステムに応じて、展開待ち 0 秒の透過インプレース圧縮（NTFS / APFS / Btrfs、参照先 `target/` を含む）または重複排除＋zstd（CAS）保管（ext4 等、または `--archive` 指定時）を自動で選択します。

- **消さずに縮めて自動で戻す**: 対応 FS（NTFS / APFS / Btrfs）では展開待ち 0 秒の透過インプレース圧縮、ext4 等では重複排除＋zstd（CAS）を自動選択し、69〜94% 削減します。
- **必要な分だけ自動復元＆共有シード**: 次回ビルド時は要求されたプロファイルだけを復元し、共通の外部クレートは共有プールや CoW Reflink でリポ・worktree 間に再利用します。
- **非侵襲＆3 OS 完結**: `RUSTC_WRAPPER` や Cargo の改造・独自ビルドシステムは不要です。通常の `cargo`（1.91+）と `target/` の最終バイナリを保ったまま Windows / Linux / macOS で動作します。

## ベンチマーク

### Windows 11 (NTFS)

![Windows 11 実運用ワークロードのディスク容量削減グラフ](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) 実運用ワークロードのディスク容量削減グラフ](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 実運用ワークロードのディスク容量削減グラフ](docs/assets/storage-macos.svg)

実在の crates.io 依存構成を用い、Windows 11（NTFS）・WSL2 Ubuntu-24.04（ext4）・macOS 15（APFS, GitHub Actions `macos-15-intel`）で実測した結果です。

- **容量削減**: 単一リポ `-69〜75%` / 5 つの別プロジェクト `-77〜90%` / 5 worktree `-81〜94%`
  - 既定の透過インプレース圧縮（展開待ち 0 秒）のみで Windows NTFS `-75〜76%`、macOS APFS `-61〜66%` を達成。
- **単一リポの復元＋テスト**: Linux/WSL2 約 `0.1 秒` / Windows 11 透過圧縮 `0.31 秒`・Hot 層 `0.53 秒`・コールド CAS `1.17 秒` / macOS CI 透過圧縮 `0.31 秒`・Hot CoW `0.67 秒`・コールド CAS `3.24 秒`。
- **共有シードによる 5 リポ初回合計ビルド短縮**: Windows `71.6 s → 69.3 s` / WSL2 `30.3 s → 29.1 s` / macOS CI `190.7 s → 178.8 s`。

### 開発者環境の Rust プロジェクト実測（Windows 11 / NTFS、`v0.3.0`）

開発者の実運用マルチクレート Rust ワークスペースでの、重複排除済み NTFS 実占有サイズの実測結果です。

| 構成 | ディスク使用量 | 削減率 | 直後テスト |
| :--- | ---: | ---: | ---: |
| 圧縮前（`auto` 未圧縮） | 2.25 GiB | — | — |
| `auto` ＋ 既定 `pack --apply`（透過圧縮） | **480 MiB** | **-79.2%** | **2.6 s** |
| `auto` ＋ `pack --archive --apply`（CAS） | 492 MiB | -78.7% | 33.1 s |
| `lean` ＋ 既定 `pack --apply`（透過圧縮） | **247 MiB** | **-89.3%** | **2.0 s** |

- 既定の透過圧縮はハードリンクを保ったまま `target/` 単体も `139 → 29 MiB`（`-78.8%`）へ圧縮し、展開待ちゼロでテストへ戻れます。
- `lean` は圧縮前時点で `796 MiB`（`-65.5%`）、既定 `pack --apply` 後に `247 MiB`（`lean` 圧縮前比 `-69.0%`、`auto` 比 `-89.3%`）まで縮小しました。

全データと再現手順は [BENCHMARKS.md](BENCHMARKS.md) と [docs/storage-real-world.json](docs/storage-real-world.json) を参照してください。

## インストール

### プリビルドバイナリ（GitHub Releases）

[GitHub Releases](https://github.com/NoxelLab/DyRust/releases/latest) から環境に合ったアーカイブと `SHA256SUMS.txt` を取得し、チェックサムを検証します。

対応ターゲット:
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

### ソースからビルド

ビルドには Rust 1.88 以降と MSVC / gcc / clang が必要です。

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

`CARGO_BUILD_BUILD_DIR` による自動管理には **Cargo 1.91 以降**が必要です。

`status` と `scan` はそれより古い Cargo でも利用できます。

## 使い方

既存の `target/`、`CARGO_HOME` キャッシュ、管理領域の削減効果を変更せずに確認するには:

```sh
dyrust status
dyrust status --duplicates
```

既存プロジェクトを横断スキャンし、最終バイナリを残したまま休眠中の中間生成物だけを非破壊で圧縮・取り込みできます。

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

Cargo コマンドをそのまま `dyrust` 経由で実行すると、中間生成物が `~/.dyrust/storage/managed-v1`（`DYRUST_STORAGE_DIR` で変更可能）で管理され、次回ビルド時に自動復元されます。

```sh
dyrust test --lib
dyrust build --release
dyrust nextest run --profile ci
```

対応サブコマンド:
`build` / `check` / `test` / `run` / `clippy` / `bench` / `doc` / `clean` / `nextest` / `hack` / `zigbuild` / `miri` / `expand`

主な最適化の仕組み:

- **自動最適圧縮**: `dyrust pack --apply` はファイルシステムに応じて最速・最適な方式を自動選択します（NTFS=LZX / APFS=HFS / Btrfs=zstd の透過インプレース圧縮＋ハードリンクを維持した参照先 `target/` 圧縮、ext4 等は CAS zstd アーカイブ）。
- **明示 CAS アーカイブ**: `--archive` を指定すると CAS 圧縮を実行します（シングルパス SHA-256 + zstd level 1）。`index.json` は CAS ブロブが残っている場合（他スロットや共有プール参照中）に高速ヘッダ確認で再ハッシュ・再圧縮をスキップします。
- **プロファイル分離と最小復元**: `<profile>@incremental` と `<profile>@debuginfo` を分離し、復元時は必要なプロファイルだけを展開します。期限切れの増分キャッシュ、`check` / `clippy` / `doc` / `lean` 実行時の外部デバッグ情報、`CARGO_INCREMENTAL=0` 時の増分キャッシュは自動でスキップします。
- **共有クレートプール・ワークスペースシード・ライブ重複排除**: 安全な外部クレートを `rustc` / 環境フィンガープリント付きで上限付き共有プールへ収集し別リポジトリや `Cargo.lock` 更新後に再利用（APFS / Btrfs / XFS ではゼロコピー CoW Reflink）。同一リポジトリの兄弟 Git worktree 間では未変更ワークスペースクレートもクロススロットハードリンクなしで即時シードし、`ext4` を含む環境で休眠スロット間の不変外部アーティファクトをライブ重複排除します。
- **`CARGO_HOME` の非破壊透過圧縮と全体 `on disk` 可視化**: 既定の `pack --apply` は非ブロッキングの Cargo キャッシュロック下で未圧縮の `CARGO_HOME` ソースも透過圧縮（圧縮済みアーカイブ・`bin/` は除外）し、`status` は `target/`・`CARGO_HOME`・`managed-v1` 横断の論理サイズと実占有 `on disk` サイズを表示します。
- **非ブロッキング＆孤立回収**: 圧縮処理はグローバルロック外で実行されるため、別ワークスペースのビルドや `status` をブロックしません。削除済みワークスペースは孤立スロットとして `prune` 時に優先回収されます。

休眠スロットの圧縮、容量上限の設定、`CARGO_HOME` キャッシュ整理、ポリシーの確認・変更:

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

`pack`、`prune`、`scan --pack` は `--apply` を付けるまでプレビューのみ行います。

`prune --apply` は圧縮済みの保管ファイルも削除する場合があり、その場合は次回再ビルドになります。

## 他ツールとの比較と併用

| ツール / 手法 | 強み | DyRust との違い | 併用 |
| --- | --- | --- | --- |
| `sccache` / `kache`（コンパイラキャッシュ） | `RUSTC_WRAPPER` でワークスペース横断の再コンパイルを短縮 | 休眠中 `target/` の圧縮保管・プロファイル別復元は対象外（`kache` はゼロコピー省容量に CoW Reflink を前提とする）。 | **可（補完関係）** — ビルド高速化は `sccache` / `kache`、休眠領域の圧縮保管は DyRust と使い分け可能。 |
| `mr-boxington` (`mbx`) / 共有 `CARGO_TARGET_DIR` / 外部 `build-dir` プール系 | アクティブビルドや worktree 間の高速再利用・ディスク予算制御 | アクティブ時の共有・再利用が中心で休眠時の透過圧縮や zstd＋CAS 圧縮保管は行わない。共有 `CARGO_TARGET_DIR` は並列ビルドでロック競合する。 | **非推奨（競合）** — `cargo` ラッパーや `CARGO_BUILD_BUILD_DIR` の制御が重複するため同時有効化は避ける。 |
| `cargo-sweep` / `kondo` / `cargo-clean-all`（削除・GC 系） | 古い `target/` を即座に削除して空き容量を確保 | 削除後はフルリビルドが必要。DyRust は休眠中の中間生成物を圧縮保管して自動復元する。 | **可（注意あり）** — 管理外プロジェクトの掃除には併用可。`~/.dyrust` 管理領域の削除は `dyrust prune` を使う。 |
| `worktrunk`（CoW シード） / Btrfs・ZFS・APFS CoW | 対応 FS でのゼロコピー worktree 複製や透過圧縮 | CoW 対応 FS が前提。DyRust は通常の NTFS / ext4 / APFS 上で動作し、対応 FS では透過圧縮や Reflink も自動活用する。 | **可** — worktree 管理と併用可能（`target/` 丸ごと複製は DyRust の外部管理と重複するため不要）。 |

## モード

`DYRUST_STORAGE_MODE` で自動動作を切り替えられます。

| モード | 動作 |
| --- | --- |
| `auto`（既定） | テストのデバッグ情報を維持。`cold_days`（既定 7 日）経過や容量逼迫時に休眠スロットを圧縮する。 |
| `lean` | 対象の `cargo test` でデバッグ情報を省く（`CARGO_PROFILE_TEST_DEBUG=0`, `strip=debuginfo`）。 |
| `compact` | デバッグ情報を維持したまま、対象の `cargo test` 成功後に毎回圧縮する。 |
| `off` | 自動管理と自動メンテナンスを止める。 |

- `CI` が設定されている場合は、`DYRUST_STORAGE_MODE` を明示しない限り `off` になります。
- `dyrust policy --disable` で自動メンテナンスを停止でき、`dyrust policy --reset` で既定値に戻せます。

## シェル・エディタ連携

スニペット出力に加え、`--install` / `--uninstall` でシェルプロファイルや VS Code 設定ファイルへ安全に追記・撤去できます。

```sh
dyrust setup --install
dyrust setup ide --install
dyrust setup schedule --install
```

- ターゲットを省略すると現在のシェル（`powershell` / `bash` / `zsh` / `fish` / `nushell`）を自動判定します（明示指定も可能）。
- 任意のファイルを指定したい場合は `--path <file>` を付けます。
- エディタや複数ターミナルを並行して使う場合は、`DYRUST_STORAGE_SLOT`（例: `editor`、`terminal`）で中間生成物のスロットを分けられます。

## アンインストール

導入したフックやエディタ設定を外し、管理領域の休眠スロットを削除してアンインストールします。

```sh
dyrust setup --uninstall
dyrust setup ide --uninstall
dyrust setup schedule --uninstall
dyrust prune --all
dyrust prune --all --apply
cargo uninstall dyrust
```

## ドキュメント

- [ストレージ管理ガイド](docs/storage.md)（モード、プロファイル分離、共有プール、非同期パック、定期実行、ポリシー、OS 透過圧縮（NTFS / APFS / Btrfs））
- [ロードマップ](docs/roadmap.md)（`v0.4.0` 実装済み: ワークスペース未変更クレートシード・`CARGO_HOME` 透過圧縮・ライブ重複排除・`dyrust doctor`、`v0.5.0` 実装済み: provenance v2・SHA-256 復元/パック検証・永続化/隔離強化・ファズテスト / 将来案: リモート CAS 同期・CI 双方向シード）
- [ベンチマーク](BENCHMARKS.md)
- [コントリビューション](CONTRIBUTING.md) · [セキュリティ](SECURITY.md) · [変更履歴](CHANGELOG.md)

## ライセンス

[Apache-2.0](LICENSE-APACHE) または [MIT](LICENSE-MIT) のデュアルライセンスです。
