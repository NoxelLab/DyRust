# DyRust

[![CI](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml/badge.svg)](https://github.com/NoxelLab/DyRust/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/dyrust.svg)](https://crates.io/crates/dyrust) [![License](https://img.shields.io/crates/l/dyrust.svg)](LICENSE-MIT)

[English](README.md) | [日本語](README.ja.md) | [简体中文](README.zh-CN.md) | 한국어

Rust 개발의 디스크 사용량을 69–94% 절감.

최종 바이너리와 라이브러리는 기존 `target/`에 그대로 두고, `CARGO_BUILD_BUILD_DIR`로 중간 산출물만 관리 디렉터리로 분리합니다.

파일시스템에 따라 해제 대기 0초의 투명 제자리 압축(NTFS / APFS / Btrfs, 참조된 `target/` 포함) 또는 중복 제거＋zstd(CAS) 보관(ext4 등, 또는 `--archive` 지정 시)을 자동으로 선택합니다.

- **삭제하지 않고 줄였다가 자동 복원**: NTFS / APFS / Btrfs에서는 해제 대기 0초의 투명 제자리 압축을, ext4 등에서는 중복 제거＋zstd(CAS)를 자동 선택해 69–94% 절감합니다.
- **필요한 만큼만 자동 복원 & 공유 시딩**: 다음 빌드 시 요청된 프로파일만 복원하고, 안전한 외부 크레이트는 공유 풀과 CoW Reflink로 저장소·worktree 간에 재사용합니다.
- **비침습적 & 3개 OS 완벽 지원**: `RUSTC_WRAPPER`, Cargo 포크, 별도 빌드 시스템 교체가 필요 없습니다. 기본 `cargo`(1.91+)와 `target/` 출력을 유지한 채 Windows / Linux / macOS에서 동작합니다.

## 벤치마크

### Windows 11 (NTFS)

![Windows 11 실사용 워크로드 디스크 절감 그래프](docs/assets/storage-windows.svg)

### Linux (WSL2 / ext4)

![Linux (WSL2) 실사용 워크로드 디스크 절감 그래프](docs/assets/storage-linux.svg)

### macOS 15 (APFS, CI)

![macOS 15 실사용 워크로드 디스크 절감 그래프](docs/assets/storage-macos.svg)

실제 crates.io 의존성 그래프를 사용해 Windows 11(NTFS), WSL2 Ubuntu-24.04(ext4), macOS 15(APFS, GitHub Actions `macos-15-intel`)에서 실측한 결과입니다.

- **용량 절감**: 단일 저장소 `-69–75%` / 서로 다른 5개 프로젝트 `-77–90%` / 5개 worktree `-81–94%`
  - 기본 투명 제자리 압축(해제 대기 0초)만으로 Windows NTFS `-75–76%`, macOS APFS `-61–66%`를 달성했습니다.
- **단일 저장소 복원＋테스트**: Linux/WSL2 약 `0.1초` / Windows 11 투명 압축 `0.31초` · Hot 계층 `0.53초` · 콜드 CAS `1.17초` / macOS CI 투명 압축 `0.31초` · Hot CoW `0.67초` · 콜드 CAS `3.24초`.
- **공유 시딩으로 5개 저장소 초기 전체 빌드 단축**: Windows `71.6 s → 69.3 s` / WSL2 `30.3 s → 29.1 s` / macOS CI `190.7 s → 178.8 s`.

### 개발자 환경의 Rust 프로젝트 실측 (Windows 11 / NTFS, `v0.3.0`)

개발자의 실제 멀티 크레이트 Rust 워크스페이스에서 중복 제거된 NTFS 실제 디스크 점유량으로 측정한 결과입니다.

| 구성 | 디스크 점유 | 절감률 | 직후 테스트 |
| :--- | ---: | ---: | ---: |
| 압축 전 (`auto`, 미압축) | 2.25 GiB | — | — |
| `auto` + 기본 `pack --apply` (투명 압축) | **480 MiB** | **-79.2%** | **2.6 s** |
| `auto` + `pack --archive --apply` (CAS) | 492 MiB | -78.7% | 33.1 s |
| `lean` + 기본 `pack --apply` (투명 압축) | **247 MiB** | **-89.3%** | **2.0 s** |

- 기본 투명 압축은 하드링크를 유지한 채 최종 `target/` 출력도 `139 → 29 MiB`(`-78.8%`)로 줄이며, 다음 테스트에서 해제 대기 시간이 없습니다.
- `lean`은 압축 전 단계에서 `796 MiB`(`-65.5%`)로 줄이고, 기본 `pack --apply` 후 `247 MiB`(`lean` 압축 전 대비 `-69.0%`, `auto` 대비 `-89.3%`)까지 절감했습니다.

전체 결과와 재현 방법은 [BENCHMARKS.md](BENCHMARKS.md)와 [docs/storage-real-world.json](docs/storage-real-world.json)을 참고하세요.

## 설치

### 사전 빌드된 바이너리 (GitHub Releases)

[GitHub Releases](https://github.com/NoxelLab/DyRust/releases/latest)에서 플랫폼에 맞는 아카이브와 `SHA256SUMS.txt`를 내려받아 체크섬을 확인합니다.

지원 대상:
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

### 소스에서 빌드

빌드에는 Rust 1.88 이상과 MSVC / gcc / clang이 필요합니다.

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

`CARGO_BUILD_BUILD_DIR` 자동 리디렉션에는 **Cargo 1.91 이상**이 필요합니다.

읽기 전용 `status`와 `scan`은 이전 Cargo 버전에서도 동작합니다.

## 사용법

기존 `target/`, `CARGO_HOME` 캐시, 관리 저장소와 절감 용량을 변경 없이 확인하려면:

```sh
dyrust status
dyrust status --duplicates
```

기존 프로젝트를 일괄 스캔하고 최종 바이너리는 유지한 채 유휴 중간 산출물만 비파괴 압축·편입할 수 있습니다.

```sh
dyrust scan ~/Projects
dyrust scan ~/Projects --pack --min-age-days 7
dyrust scan ~/Projects --pack --min-age-days 7 --apply
```

Cargo 명령을 `dyrust`로 바로 실행하면 중간 산출물이 `~/.dyrust/storage/managed-v1`(`DYRUST_STORAGE_DIR`로 변경 가능)에서 관리되며 다음 빌드 때 자동으로 복원됩니다.

```sh
dyrust test --lib
dyrust build --release
dyrust nextest run --profile ci
```

지원하는 하위 명령:
`build` / `check` / `test` / `run` / `clippy` / `bench` / `doc` / `clean` / `nextest` / `hack` / `zigbuild` / `miri` / `expand`

주요 최적화 동작:

- **자동 최적 압축**: `dyrust pack --apply`는 파일시스템에 따라 가장 빠르고 최적의 방식을 자동 선택합니다(NTFS=LZX / APFS=HFS / Btrfs=zstd 투명 제자리 압축 및 하드링크를 유지한 참조 `target/` 압축, ext4 등은 CAS zstd 아카이브로 자동 폴백).
- **명시적 CAS 아카이브**: `--archive`를 지정하면 CAS 아카이브를 수행합니다(단일 패스 SHA-256 + zstd level 1). CAS 블롭이 남아 있는 경우(다른 슬롯·공유 풀 참조 중) `index.json`이 빠른 헤더 검증으로 재해싱과 재압축을 생략합니다.
- **프로파일 분리와 최소 복원**: `<profile>@incremental`과 `<profile>@debuginfo`를 분리해 복원 시 필요한 프로파일만 해제하며, 만료된 증분 캐시, `check` / `clippy` / `doc` / `lean` 실행 시 외부 디버그 정보, `CARGO_INCREMENTAL=0`일 때의 증분 캐시를 자동으로 건너뜁니다.
- **공유 크레이트 풀, 워크스페이스 시딩 & 라이브 중복 제거**: 안전한 외부 의존성을 `rustc` / 환경 핑거프린트와 함께 용량 제한 전역 공유 풀에 수집해 다른 프로젝트나 `Cargo.lock` 변경 후 기존 슬롯에서 재사용하며(APFS / Btrfs / XFS에서는 제로 카피 CoW Reflink), 동일 저장소의 Git worktree 간 미변경 워크스페이스 크레이트를 교차 슬롯 하드링크 없이 시딩하고 `ext4`를 포함한 파일시스템에서 유휴 슬롯 간 불변 외부 산출물을 라이브 중복 제거합니다.
- **비파괴 `CARGO_HOME` 투명 압축 & 전체 `on disk` 가시성**: 기본 `pack --apply`는 비차단 Cargo 캐시 락 아래에서 미압축 `CARGO_HOME` 소스도 투명 압축(기압축 아카이브 및 `bin/` 제외)하며, `status`는 `target/`, `CARGO_HOME`, `managed-v1` 전역의 논리 크기와 실제 `on disk` 점유량을 함께 표시합니다.
- **비차단 & 고아 슬롯 회수**: 압축 단계는 전역 락 밖에서 실행되어 다른 작업 공간을 막지 않습니다. 삭제된 작업 공간은 고아 슬롯으로 표시되어 `prune` 시 우선 회수됩니다.

유휴 슬롯 압축, 용량 제한 설정, `CARGO_HOME` 캐시 정리, 정책 확인·변경:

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

`pack`, `prune`, `scan --pack`은 `--apply`를 지정해야 실제 반영됩니다.

`prune --apply`는 압축 보관 파일까지 삭제할 수 있으며 이후 재빌드가 필요할 수 있습니다.

## 다른 도구와 비교 및 병용

| 도구 / 방식 | 장점 | DyRust와의 차이 | 병용 여부 |
| --- | --- | --- | --- |
| `sccache` / `kache` (컴파일 캐시) | `RUSTC_WRAPPER`로 작업 공간 간 재컴파일 단축 | 유휴 `target/`의 프로파일별 압축 보관·복원은 다루지 않습니다(`kache`는 제로 카피 공간 절감에 CoW Reflink가 필요). | **가능(상호 보완)** — 빌드 가속은 `sccache` / `kache`, 유휴 슬롯 압축 보관은 DyRust로 역할을 나눌 수 있습니다. |
| `mr-boxington` (`mbx`) / 공유 `CARGO_TARGET_DIR` / 외부 `build-dir` 풀 | 활성 빌드·worktree 간 빠른 재사용 및 디스크 예산 제어 | 활성 시점의 공유·재사용이 중심이며 유휴 시 투명 압축이나 zstd + CAS 압축 보관은 수행하지 않습니다. 공유 `CARGO_TARGET_DIR`는 동시 빌드 시 잠금 경합이 발생합니다. | **동시 사용 비권장** — `cargo` 래퍼나 `CARGO_BUILD_BUILD_DIR` 제어가 충돌합니다. |
| `cargo-sweep` / `kondo` / `cargo-clean-all` (정리 / GC 도구) | 오래된 `target/`를 즉시 삭제해 공간 확보 | 삭제 후 전체 재빌드가 필요합니다. DyRust는 유휴 중간 산출물을 압축 보관하고 자동 복원합니다. | **가능(주의 필요)** — 비관리 프로젝트 정리에 병용할 수 있습니다. `~/.dyrust` 관리 영역 정리는 `dyrust prune`을 사용하세요. |
| `worktrunk` (CoW 시딩) / Btrfs·ZFS·APFS CoW | 지원 파일시스템에서 제로 카피 worktree 복제 및 투명 압축 | CoW 지원 파일시스템이 필요합니다. DyRust는 일반 NTFS / ext4 / APFS에서 동작하며 지원 FS에서는 투명 압축과 Reflink도 자동 활용합니다. | **가능** — worktree 관리 도구와 함께 사용할 수 있습니다(`target/` 전체 복제는 불필요). |

## 모드

`DYRUST_STORAGE_MODE` 환경 변수로 자동 동작을 제어합니다.

| 모드 | 동작 |
| --- | --- |
| `auto` (기본값) | 테스트 디버그 정보를 유지하며 `cold_days`(기본 7일) 경과나 용량 부족 시 유휴 슬롯을 압축합니다. |
| `lean` | 대상 `cargo test`에서 디버그 정보를 제외합니다(`CARGO_PROFILE_TEST_DEBUG=0`, `strip=debuginfo`). |
| `compact` | 디버그 정보를 유지하고 통과한 대상 `cargo test` 직후마다 압축합니다. |
| `off` | 자동 관리와 유지보수를 중지합니다. |

- `CI`가 설정되어 있고 `DYRUST_STORAGE_MODE`를 지정하지 않으면 기본값은 `off`입니다.
- `dyrust policy --disable`로 유지보수를 끄고, `dyrust policy --reset`으로 기본 정책으로 되돌릴 수 있습니다.

## 셸 및 에디터 연동

스니펫을 출력하거나 `--install` / `--uninstall`로 셸 프로필 및 VS Code 설정에 직접 추가·제거할 수 있습니다.

```sh
dyrust setup --install
dyrust setup ide --install
dyrust setup schedule --install
```

- `[TARGET]`을 생략하면 현재 셸(`powershell`, `bash`, `zsh`, `fish`, `nushell`)을 자동 감지하며 직접 지정할 수도 있습니다.
- `--path <file>`로 대상 파일을 직접 지정할 수 있습니다.
- 에디터와 여러 터미널을 동시에 쓸 때는 `DYRUST_STORAGE_SLOT`(예: `editor`, `terminal`)으로 중간 산출물 슬롯을 분리할 수 있습니다.

## 제거

설치한 훅과 에디터 설정을 제거하고, 관리 저장소의 모든 유휴 슬롯을 미리 본 뒤 삭제합니다.

```sh
dyrust setup --uninstall
dyrust setup ide --uninstall
dyrust setup schedule --uninstall
dyrust prune --all
dyrust prune --all --apply
cargo uninstall dyrust
```

## 문서

- [스토리지 가이드](docs/storage.md) (모드, 프로파일 분리, 공유 풀, 백그라운드 압축, 스케줄러, 정책, OS 투명 압축 (NTFS / APFS / Btrfs))
- [로드맵](docs/roadmap.md) (`v0.4.0` 구현 완료: 미변경 워크스페이스 크레이트 시딩, `CARGO_HOME` 투명 압축, 라이브 교차 저장소 중복 제거, `dyrust doctor`; `v0.5.0` 구현 완료: provenance v2, SHA-256 복원/패킹 검증, 내구성/격리 강화, 퍼즈 테스트 / 향후 계획: 원격 CAS 동기화 및 CI 양방향 시딩)
- [벤치마크](BENCHMARKS.md)
- [기여 안내](CONTRIBUTING.md) · [보안](SECURITY.md) · [변경 기록](CHANGELOG.md)

## 라이선스

[Apache-2.0](LICENSE-APACHE) 또는 [MIT](LICENSE-MIT) 듀얼 라이선스입니다.
