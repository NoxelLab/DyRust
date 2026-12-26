# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

[English](README.md) | [日本語](README.ja.md) | [简体中文](README.zh-CN.md) | 한국어

Rust 개발의 디스크 사용량을 69–94% 줄입니다.

여러 작업 공간의 유휴 중간 산출물을 중복 제거와 zstd 압축으로 보관하고, 다음 빌드 시 필요한 프로파일만 자동으로 복원합니다. 최종 바이너리와 라이브러리는 기존 `target/`에 그대로 두고, `CARGO_BUILD_BUILD_DIR`로 중간 산출물만 관리 디렉터리로 분리합니다.

- **삭제하지 않고 줄였다가 자동 복원(비 CoW 환경에서도 유효)**: 유휴 중간 산출물을 중복 제거와 zstd 압축으로 보관하고 다음 빌드 시 필요한 프로파일만 자동으로 복원합니다. 전체 재빌드를 피하면서도 CoW / Reflink가 없는 일반 Windows(NTFS)나 Linux(ext4)에서도 69–94%를 절감할 수 있습니다.
- **비침습적이며 3개 OS 완벽 지원**: `RUSTC_WRAPPER`나 Cargo 포크, 별도 빌드 시스템 교체를 강제하지 않고 기본 `cargo`(1.91+)와 `target/`의 최종 바이너리를 그대로 유지한 채 Windows / Linux / macOS에서 동작합니다.

## 벤치마크

### Windows 11 (NTFS)

![Windows 11 실사용 워크로드 디스크 절감 그래프](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) 실사용 워크로드 디스크 절감 그래프](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 실사용 워크로드 디스크 절감 그래프](docs/assets/storage-macos.svg)

실제 crates.io 의존성 그래프를 사용해 Windows 11(NTFS), WSL2 Ubuntu-24.04(ext4), macOS 15(APFS, GitHub Actions `macos-15-intel`)에서 단일 저장소(`-69–75%`), 서로 다른 5개 프로젝트(`-77–90%`), 5개 worktree(`-81–94%`)를 실측한 결과입니다. 해제 대기 0초의 `--in-place` 투명 압축은 Windows NTFS에서 `75–76%`, macOS APFS에서 `61–66%`를 절감합니다. 단일 저장소 복원+테스트 시간은 Linux/WSL2에서 약 `0.1초`, Windows 11에서 Hot 계층 `0.53초` / 콜드 CAS `1.17초` / `--in-place` `0.31초`, macOS CI에서 Hot APFS CoW `0.67초` / 콜드 CAS `3.24초` / `--in-place` `0.31초`였으며, 공유 시딩 덕분에 5개 저장소 초기 전체 빌드 시간도 단축되었습니다(Windows: `71.6 s → 69.3 s`, WSL2: `30.3 s → 29.1 s`, macOS CI: `190.7 s → 178.8 s`). 전체 결과와 재현 방법은 [BENCHMARKS.md](BENCHMARKS.md)와 [docs/storage-real-world.json](docs/storage-real-world.json)을 참고하세요.

## 설치

### 사전 빌드된 바이너리 (GitHub Releases)

[GitHub Releases](https://github.com/NoxelLab/DyRust/releases/latest)에서 플랫폼에 맞는 아카이브(`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` / `x86_64-pc-windows-msvc` / `aarch64-apple-darwin` / `x86_64-apple-darwin`)와 `SHA256SUMS.txt`를 내려받아 체크섬을 확인합니다:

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

### 소스에서 빌드

빌드에는 Rust 1.88 이상과 MSVC / gcc / clang이 필요합니다:

```sh
cargo install --locked dyrust
```

Git의 최신 버전을 설치하는 경우:

```sh
cargo install --locked --git https://github.com/NoxelLab/DyRust
```

로컬 클론에서 설치하는 경우:

```sh
cargo install --locked --path .
```

`CARGO_BUILD_BUILD_DIR` 자동 리디렉션에는 **Cargo 1.91 이상**이 필요합니다. 읽기 전용 `status`와 `scan`은 이전 Cargo 버전에서도 동작합니다.

## 사용법

기존 `target/`, `CARGO_HOME` 캐시, 관리 저장소와 절감 용량을 변경 없이 확인하려면:

```sh
dyrust status
dyrust status --duplicates
```

기존 프로젝트를 일괄 스캔하고 최종 바이너리는 유지한 채 유휴 중간 산출물만 비파괴 압축·편입할 수 있습니다.

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7 --dry-run
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

Cargo 명령을 `dyrust`로 바로 실행하면 중간 산출물이 `~/.dyrust/storage/managed-v1`(`DYRUST_STORAGE_DIR`로 변경 가능)에서 관리되며 다음 빌드 때 자동으로 복원됩니다.

```sh
dyrust test --lib
dyrust build --release
dyrust nextest run --profile ci
```

지원하는 하위 명령은 `build`, `check`, `test`, `run`, `clippy`, `bench`, `doc`, `clean`, `nextest`, `hack`, `zigbuild`, `miri`, `expand`입니다.

압축은 단일 패스 SHA-256과 zstd level 1로 수행하며 `<profile>@incremental`을 본 프로파일에서 분리합니다. `dyrust pack --cold-only --apply`로 `deps/`를 유지한 채 `incremental`과 `doc`만 먼저 압축할 수 있으며, 복원 시 요청한 프로파일만 해제하고 만료된 증분 캐시는 건너뜁니다. CAS 블롭이 남아 있는 경우(다른 슬롯·공유 풀 참조 중) `index.json`이 빠른 헤더 검증으로 재해싱과 재압축을 생략합니다.

안전한 외부 의존성(워크스페이스 멤버 및 빌드 스크립트 포함 크레이트 제외)은 `rustc` / 환경 핑거프린트와 함께 용량 제한이 있는 전역 공유 풀에 수집되어 다른 프로젝트나 `Cargo.lock` 변경 후 기존 슬롯에서 일치하는 아티팩트만 재사용하며, APFS / Btrfs / XFS에서는 제로 카피 CoW Reflink(`fclonefileat` / `FICLONE`)를 우선 사용합니다. 압축 단계는 전역 락 밖에서 실행되어 백그라운드 압축 중에도 다른 작업 공간을 막지 않습니다. 삭제된 작업 공간은 `prune` 시 우선 회수됩니다.

유휴 슬롯 압축, 용량 제한 설정, `CARGO_HOME` 캐시 정리, 정책 확인·변경:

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

`pack`, `prune`, `scan --pack`은 `--apply`를 지정해야 실제 반영됩니다. `prune --apply`는 압축 보관 파일까지 삭제할 수 있으며 이후 재빌드가 필요할 수 있습니다.

## 다른 도구와 비교 및 병용

| 도구 / 방식 | 장점 | DyRust와의 차이 | 병용 여부 |
| --- | --- | --- | --- |
| `sccache` / `kache` (컴파일 캐시) | `RUSTC_WRAPPER`로 작업 공간 간 재컴파일 단축 | 유휴 `target/`의 프로파일별 압축 보관·복원은 다루지 않습니다(`kache`는 제로 카피 공간 절감에 CoW Reflink가 필요). | **가능(상호 보완)** — 빌드 가속은 `sccache` / `kache`, 유휴 슬롯 압축 보관은 DyRust로 역할을 나눌 수 있습니다. |
| `mr-boxington` (`mbx`) / 공유 `CARGO_TARGET_DIR` / 외부 `build-dir` 풀 | 활성 빌드·worktree 간 빠른 재사용 및 디스크 예산 제어 | 활성 시점의 공유·재사용이 중심이며 유휴 zstd + CAS 압축 보관은 수행하지 않습니다. 공유 `CARGO_TARGET_DIR`는 동시 빌드 시 잠금 경합이 발생합니다. | **동시 사용 비권장** — `cargo` 래퍼나 `CARGO_BUILD_BUILD_DIR` 제어가 충돌합니다. |
| `cargo-sweep` / `kondo` / `cargo-clean-all` (정리 / GC 도구) | 오래된 `target/`를 즉시 삭제해 공간 확보 | 삭제 후 전체 재빌드가 필요합니다. DyRust는 유휴 중간 산출물을 압축 보관하고 자동 복원합니다. | **가능(주의 필요)** — 비관리 프로젝트 정리에 병용할 수 있습니다. `~/.dyrust` 관리 영역 정리는 `dyrust prune`을 사용하세요. |
| `worktrunk` (CoW 시딩) / Btrfs·ZFS·APFS CoW | 지원 파일시스템에서 제로 카피 worktree 복제 및 투명 압축 | CoW 지원 파일시스템이 필요합니다. DyRust는 일반 NTFS / ext4 / APFS에서 동작하며 지원 FS에서는 Reflink도 자동 활용합니다. | **가능** — worktree 관리 도구와 함께 사용할 수 있습니다(`target/` 전체 복제는 불필요). |

## 모드

`DYRUST_STORAGE_MODE` 환경 변수로 자동 동작을 제어합니다.

| 모드 | 동작 |
| --- | --- |
| `auto` (기본값) | 테스트 디버그 정보를 유지하며 `cold_days`(기본 7일) 경과나 용량 부족 시 유휴 슬롯을 압축합니다. |
| `lean` | 대상 `cargo test`에서 디버그 정보를 제외합니다(`CARGO_PROFILE_TEST_DEBUG=0`, `strip=debuginfo`). |
| `compact` | 디버그 정보를 유지하고 통과한 대상 `cargo test` 직후마다 압축합니다. |
| `off` | 자동 관리와 유지보수를 중지합니다. |

`CI`가 설정되어 있고 `DYRUST_STORAGE_MODE`를 지정하지 않으면 기본값은 `off`입니다. `dyrust policy --disable`로 유지보수를 끄고, `dyrust policy --reset`으로 기본 정책으로 되돌릴 수 있습니다.

## 셸 및 에디터 연동

스니펫을 출력하거나 `--install` / `--uninstall`로 셸 프로필 및 VS Code 설정에 직접 추가·제거할 수 있습니다.

```sh
dyrust setup powershell --install
dyrust setup bash --install
dyrust setup zsh --install
dyrust setup fish --install
dyrust setup nushell --install
dyrust setup ide --install
dyrust setup schedule --install
```

`--path <file>`로 대상 파일을 직접 지정할 수 있습니다. 에디터와 여러 터미널을 동시에 쓸 때는 `DYRUST_STORAGE_SLOT`(예: `editor`, `terminal`)으로 중간 산출물 슬롯을 분리할 수 있습니다.

## 제거

설치한 훅과 에디터 설정을 제거하고, 관리 저장소의 모든 유휴 슬롯을 미리 본 뒤 삭제합니다.

```sh
dyrust setup bash --uninstall
dyrust setup ide --uninstall
dyrust setup schedule --uninstall
dyrust prune --all --dry-run
dyrust prune --all --apply
cargo uninstall dyrust
```

## 문서

- [스토리지 가이드](docs/storage.md) (모드, 프로파일 분리, 공유 풀, 백그라운드 압축, 스케줄러, 정책, Windows NTFS 압축)
- [로드맵](docs/roadmap.md) (출시 후 개선: 원격 CAS 동기화 및 CI 캐시)
- [벤치마크](BENCHMARKS.md)
- [기여 안내](CONTRIBUTING.md) · [보안](SECURITY.md) · [변경 기록](CHANGELOG.md)

## 라이선스

[Apache-2.0](LICENSE-APACHE) 또는 [MIT](LICENSE-MIT) 듀얼 라이선스입니다.
