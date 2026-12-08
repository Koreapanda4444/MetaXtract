# MetaXtract v0.5.0 완료·검증·인계 기록

기준: 2026-12-08. 이 문서는 릴리즈 main과 분리된 문서 브랜치의 기록이다.

## 현재 상태 — 요청 작업 완료

기존01~06을 보존하고07~35 구현·검증·커밋·푸시와 정식 릴리즈를 완료했다. 제품 main·v0.5.0 태그·검증 CI의 SHA는 모두 `0daae318ceec402a76721c3037ba4eecaa48e41d`이다. 이 요청의 제품 구현·배포 작업은 남아 있지 않으며 릴리즈를 다시 만들거나01번부터 재구현하지 않는다.

- [v0.5.0 정식 릴리즈](https://github.com/Koreapanda4444/MetaXtract/releases/tag/v0.5.0): draft=false,prerelease=false,latest=true. 게시 시각 2026-12-08 14:18:07 KST.
- [준비 CI47972322357](https://github.com/Koreapanda4444/MetaXtract/actions/runs/47972322357): 준비SHA `f10534078c42a5aa164168b21cac3e4abd39b3aa`,10개 작업 전체success.
- [게시 CI47982287774](https://github.com/Koreapanda4444/MetaXtract/actions/runs/47982287774): 게시SHA `0daae318ceec402a76721c3037ba4eecaa48e41d`,10개 작업 전체success. 세 OS 빌드·추출·설치·v0.4.1 업그레이드·sanitizer 포함.
- [자동 게시47993092491](https://github.com/Koreapanda4444/MetaXtract/actions/runs/47993092491): 전체success. 앱/worker/대응 소스의0.5.0 버전·커밋·clean 상태,업로드 자산과 재다운로드 체크섬을 검증했다.
- 35번은 준비 SHA의 직접 자식이며 release-intent.json 한 파일만 변경해 validated_commit/validated_run을 연결했다. 제품 main은 이후 변경하지 않았다.
- 수정 중 제품 파일: 없음. 실제01~35 SHA 목록과 결과·범위는 아래 표에 있다.

### 로컬 복구 완료

실행 환경 복구 후 이전 작업 폴더가 비어 있는 것을 확인하고 원격 main을 새로 받아 로컬을 복구했다. 로컬 HEAD·origin/main·v0.5.0 태그는 모두 `0daae318ceec402a76721c3037ba4eecaa48e41d`이며 작업 트리는 clean이다. 기존 파일을 초기화하거나 덮어쓰지 않았다.

이전 저장 체크포인트도 검증했다. 기준 SHA는 `f10534078c42a5aa164168b21cac3e4abd39b3aa`, tracked patch0bytes·미추적 소스0개·상태clean이므로 이어받지 못한 미완료 소스는 없다. 이전 체크포인트는 최종 체크포인트의 history에 원본 그대로 보존한다. 로컬 동기화 미수행 상태는 이번 후속 작업에서 해소됐다. 제품 main과 정식 릴리즈는 변경하지 않았다.

## 게시 CI 검증 결과

게시 SHA `0daae318ceec402a76721c3037ba4eecaa48e41d`의 [Linux job147194266543](https://github.com/Koreapanda4444/MetaXtract/actions/runs/47982287774/job/147194266543)은 전체 성공했다. 실제 완료 로그에서 Rust173/0(30그룹), native CTest1/1, debug/release 각각976계약 통과를 확인했다.

- 새 scoped 측정 로그: records=10050, elapsed_ms=196651, peak_rss_bytes=66224128(약63.2MiB).
- 새 actual10022파일 검증 로그:19단계,permission_executed=true,30.019초.
- 새 scoped artifact16133933447:2310bytes,ZIP SHA256 `e174102d64775ecbe933987a07ed28d98357e11abd30133f5c35f1cc8166936c`.
- 새 actual-file artifact16133248129:3022bytes,ZIP SHA256 `bac9ce78bcfd3a60d2490557a9401f966f5b889cd154fe27c280f3049fdfc2e2`.
- 새 수치는 완료 로그와 GitHub artifact 메타데이터에서 확인했다. 실행 환경 오프라인으로 새 ZIP 본문은 직접 디코드하지 않았으며, 아래 상세 clean/input-digest/작업별 수치는 직접 읽은 준비 SHA 결과로 구분한다.
- 게시 SHA의 sanitizer job147194266429도 전체 성공했다. 실제 로그에서 ASan/UBSan native1/1, FFI976, selective7/7, protected8/8과 detect_leaks/halt/UBSan stacktrace 설정을 확인했다. sanitizer 오류 보고가 없다.
- 게시 SHA의 macOS native job147194266455도 전체 성공했다. 실제 로그에서 Rust173/0, CTest1/1, debug/release 각각976계약을 확인했다.
- 게시 SHA의 Windows native job147194266534도 전체 성공했다. 실제 로그에서 Rust167/0(30그룹), CTest1/1, debug/release 각각976계약을 확인했다.
- 게시 SHA 설치 jobs147227459645(Linux),147227459556(macOS),147227459559(Windows) 모두success. 실제 최종 영수증에서 동일한게시 SHA/0.5.0, 이전d8833e382517d23d27bb681c91fac79d1bf2b5d0/0.4.1, previous-package 업그레이드를 확인했다.
- 세 플랫폼의 기존데이터/대기배치 재개/프리셋 유지, GUI CSV미리보기·프리셋 저장/재열기·공통출력 일치, 보호입력105/세션10/선택이미지19/HEIF24사본·12거부가 모두 통과했다. Linux 독립디코더1.21.2, 다른플랫폼 decoder=null이다.
- Windows는 이전NSIS 설치 프로그램을 사용한 교차버전 설치/업그레이드/삭제와 사용자데이터 보존을 확인했다(unsigned). macOS는 이전portable.app→현재.app 상태보존 업그레이드와 별도현재DMG mount/copy/run/remove를 확인했다(ad-hoc,notarization=false).
- 자동 게시47993092491도success. draft와 공개 상태에서 모든 자산을 재다운로드해체크섬을 대조했고, v0.5.0이최신 정식릴리즈로공개된것을확인했다.

## 정식 릴리즈 자산 검증

[게시 검증 job147229795020](https://github.com/Koreapanda4444/MetaXtract/actions/runs/47993092491/job/147229795020)의 완료 로그에서 `Published and downloaded assets verified`를 확인했다. release.py는 게시 CI의 세 플랫폼 패키지와 대응 소스를 검증한 뒤 draft/public 양쪽에서27개 자산을 내려받아 각각의 SHA256을대조한다. 로컬 실행 환경에서 수동 재다운로드했다고 주장하는 것이 아니다.

공개 API에서도 tag/main/CI 모두같은SHA, draft=false,prerelease=false,latest=true,27개 자산의 uploaded 상태·양수 크기·GitHub SHA256을 확인했다. 구성은 주요13개(실행/설치/압축배포7,대응소스3,서명보고3),개별.sha256 13개,[SHA256SUMS](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/SHA256SUMS)1개다. 전체27개 메타데이터와 검증 상태는 [기계 판독용 기록](MetaXtract_v0.5.0_Status.json)에 보존했다.

Windows x64는 unsigned,macOS ARM64는 ad-hoc 서명·not-notarized다. Linux x64는 서명/공증 대상이 아니다. 서명 보고서의 실제 상태를 정식 배포 여부와 구분한다.

| 주요 자산 | bytes | GitHub SHA256 |
|---|---:|---|
| [MetaXtract-0.5.0-aarch64-apple-darwin.tar.gz](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-0.5.0-aarch64-apple-darwin.tar.gz) | 26040441 | `9b731501dba977fb962cc475842f98468ed77d425e8a155b28db177a340ce3c3` |
| [MetaXtract-0.5.0-amd64.deb](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-0.5.0-amd64.deb) | 25689190 | `9496c246429ca44fa48c9f384c61764f541a485bb80f8168fc66d5275362baef` |
| [MetaXtract-0.5.0-macOS.dmg](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-0.5.0-macOS.dmg) | 35351179 | `21366ca237822d0fd51a8bd999291c364d4807d8d4555a0bb9edd2d5728dc851` |
| [MetaXtract-0.5.0-Windows-Setup.exe](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-0.5.0-Windows-Setup.exe) | 28074967 | `d065178f7596e0eadbe68aaa69a889b24698bd267a96dd1c0901629b6bfe4532` |
| [MetaXtract-0.5.0-x86_64-pc-windows-msvc.zip](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-0.5.0-x86_64-pc-windows-msvc.zip) | 29408550 | `a4b8d06554da44b26b7f8f281a4664b815666a16738dcfa24330598ea7b011e9` |
| [MetaXtract-0.5.0-x86_64-unknown-linux-gnu.tar.gz](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-0.5.0-x86_64-unknown-linux-gnu.tar.gz) | 32663158 | `4f7c8485679e738f0db7314eb1deaf8f3c1b8355d7152eb5685bfe6501546601` |
| [MetaXtract-0.5.0-x86_64.AppImage](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-0.5.0-x86_64.AppImage) | 30960120 | `73669f4b04715c145ac5c5fa24c983153e364c3e9454c51300969b574781eeb5` |
| [MetaXtract-signing-0.5.0-aarch64-apple-darwin.json](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-signing-0.5.0-aarch64-apple-darwin.json) | 224 | `8093069ff9f03b4a82f011edb3de6b0a8b96e711b9b4a5b7f93c4cf9b6f6bf48` |
| [MetaXtract-signing-0.5.0-x86_64-pc-windows-msvc.json](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-signing-0.5.0-x86_64-pc-windows-msvc.json) | 237 | `1554607f06ad2104838d6b171694f5d186e1baa1bb5babacacfde0ae5af47e5d` |
| [MetaXtract-signing-0.5.0-x86_64-unknown-linux-gnu.json](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-signing-0.5.0-x86_64-unknown-linux-gnu.json) | 237 | `1af5ec08dc69b8eeade3ecaebdda1d1b0c3c814e6a6f9a9b6fdfdc691ac43e57` |
| [MetaXtract-sources-0.5.0-aarch64-apple-darwin.tar.gz](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-sources-0.5.0-aarch64-apple-darwin.tar.gz) | 56471890 | `f490ca389066e7056a8b5aacdebf18373d1fd5d22457bda47d00a0c4bffd1a7c` |
| [MetaXtract-sources-0.5.0-x86_64-pc-windows-msvc.tar.gz](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-sources-0.5.0-x86_64-pc-windows-msvc.tar.gz) | 56679160 | `0654c82ace2da099ef53385e9d6a5df301ae840f6bbcc1b7bc1a4f0593916195` |
| [MetaXtract-sources-0.5.0-x86_64-unknown-linux-gnu.tar.gz](https://github.com/Koreapanda4444/MetaXtract/releases/download/v0.5.0/MetaXtract-sources-0.5.0-x86_64-unknown-linux-gnu.tar.gz) | 61171193 | `3355a839ddf0d5afbd3efa989d3dcf7b00a1927e6fd8c12ea586f03d796f90c2` |

## 구현 범위

| 영역 | 구현 |
|---|---|
| A 독립 분석 | 범위·케이스 수정 고정, 취소/한도 상태, 디스크 인덱스·페이지, 정확한 시각/위치 후보, 스캔 비교, 스트리밍 보고서 |
| B 제조사 | Canon/Sony/Fujifilm MakerNote의 검증 레이아웃과 카메라군, 원시 태그·바이트 출처, 대안/충돌 보존 |
| C CSV | 순서 있는 file/claim/raw 열, typed 값·상태·다중값, GUI 미리보기·프리셋·공통 CLI, 열 선택 전 비식별화 |
| D 이미지 | JPEG/PNG/WebP 선택 정책과 HEIC/HEIF·AVIF 손실 없는 항목 재배치, 단일/배치/미리보기/영수증/재개 |
| E 메일 | MSG 속성·코드페이지·named/MV·수신자·첨부·중첩 MSG, 명시 mboxo/mboxrd 스트리밍·출처 유지 |
| F 보호 입력 | 세션 암호의 root 범위, ZipCrypto/WinZip AE-1·AE-2 AES128/256, OOXML Standard128/SHA1·Agile128/SHA1·256/SHA512, 검증 후 공개·worker 격리 |

## 확인한 검증

로컬 최종 workspace all-features173 passed/0 failed, all-target/all-feature clippy -D warnings, fmt/Ruff/패키징 단위11/의존성 정책이 통과했다. 첫 전체 실행의 디스크 ENOSPC는 생성 캐시 정리 후 전체 재실행으로 해결했으며 소스를 초기화하지 않았다.

준비 CI의 실제 로그/영수증:

| 플랫폼/작업 | 결과 |
|---|---|
| Linux native147161247718 | Rust173/0(30그룹), Python11, debug/release각976계약, CTest1/1, 패키지 빌드 성공 |
| macOS native147161247771 | Rust173/0(30그룹), debug/release각976계약, CTest1/1, 패키지 빌드 성공 |
| Windows native147161247819 | Rust167/0(30그룹), debug/release각976계약, CTest1/1, 패키지 빌드 성공; 나머지6개는 cfg(unix) symlink/SIGINT 검사 |
| Sanitizer147161247817 | ASan/UBSan native1/1, FFI976, selective7/7, protected8/8, leak/halt 설정, sanitizer 오류 없음 |
| Linux 설치147190932326 | v0.4.1→0.5.0 데이터/프리셋/대기배치 보존·재개, GUI CSV 미리보기/프리셋 재열기/공통 출력 일치, AppImage 추출 후 실행·DEB 설치/업그레이드/삭제 성공 |
| macOS 설치147190932225 | 이전 portable.app→현재.app 상태 보존 업그레이드 및 현재 DMG mount/copy/run/remove 성공. ad-hoc 서명, 공증되지 않음 |
| Windows 설치147190932245 | 이전0.4.1 NSIS 설치 프로그램을 사용한 실제 교차 버전 설치/업그레이드/삭제와 사용자 데이터 보존 성공. unsigned, embedded EXE resources 확인 |

세 OS 설치 패키지에서 보호 입력35표본×정상/오류/미입력=105검사, 세션 범위10검사, 선택 이미지19검사, HEIF/AVIF24사본·12거부, 제조사3개 실제 표본과 메일/CSV/독립 분석을 실행했다. 실제 GUI는 PNG 정제와 CSV preview→저장/재열기 preset→export를 검증했다. HEIF는 설치 CLI/worker 검증이며 HEIF 전용 GUI 실행이라고 보고하지 않는다. 독립 HEIF RGBA 디코드는 Linux libheif1.21.2에서24사본만 검증했다(macOS/Windows decoder=null).

## 대규모 측정

준비 SHA의 clean Linux/debug/Rust1.89.0 측정이며 합성 API 분석과 실제 파일 스캔은 별개다.

- scoped-analysis-scale artifact16128783579: 시작/종료 SHA 모두 준비 SHA, dirty=false,66개 입력 소스 digest `3374e5b260e2ab50089acb7e6408a097168564aa01532304b4ee7d53a911e8cc` 일치.
- 합성 레코드10050, 시각4100, 위치4100.6개 작업 모두Complete.1MiB 작업 예산과 전체 측정 RSS를 구분: 전체 표본/두 스캔/분석/보고서196.588초, 최대RSS65,847,296bytes(62.8MiB).
- 시각1,100,239회 비교(전체쌍8,402,950), 기대3쌍; 위치3회 비교로 기대군집. 마지막 변경1건·타임라인2개·후반부 중복3개 보존. 보고서25,894,010bytes, 작업 임시디스크 최대12,644,352bytes.
- 이전 all-pairs API는 동일4100개 패턴에서 기존500만 비교 한도에 도달함을 별도 회귀로 보존. 실패 종료 시간을 완료 속도와 비교하지 않는다.
- large-scale-acceptance artifact16129826564: 준비 SHA의 실제10022파일 스캔/비교/감시/권한 오류·재시작·일시정지/재개, complete=true,28.015초. GUI 측정 시간이 아니다.
- 대규모 단계는 Windows/macOS에서 skipped다. 위 수치를 해당 OS 측정이라고 보고하지 않는다.

## 초기 지원 범위와 제한

MakerNote는 Canon headerless classic TIFF(PowerShotS70/IXUS400), Sony SONY DSC(DSC-G1/DSLR-A450), Fuji FUJIFILM version0130(Z33WP/6900ZOOM) 캡처로 검증했다. 미확인 코드/렌즈/시간대를 추측하지 않는다. 기존 Nikon/Apple/LibRaw 경로는 유지했다.

이미지 정책v1은 location/identity/dates/all이다. HEIF 정적 hvc1/av01/grid와 local iloc0/1(idat/다중extent), 썸네일·표준alpha/depth·ICC/nclx·방향을 지원한다. 시퀀스/외부·보호 항목/불명 essential 관계/미검증 gain map 등을 거부한다. 지원 표본은 합성 인코딩 그림이며 카메라 실촬영이라고 하지 않는다. 선택 정제는 가시 픽셀이나 미해석 정보까지 익명화한다는 보장이 아니다.

MSG는 IPM.Note와 명시 하위 클래스, Unicode/선언 String8·named/MV/첨부를 지원하며 미지원 코드는 raw로 보존한다. 일반.mbox는 변형 미확정, Content-Length mboxcl/cl2는 미지원이다. 암호는 저장/캐시/중첩 승계하지 않고 다음 작업에 재입력하며 KDF 최대100만 반복이다. ZIP AES192·7z/RAR 암호화·Office RC4/XOR/IRM 등 미지원 조합은 완료로 표시하지 않는다.

## 실제01~35 커밋

01~06은 이전 작업의 커밋을 보존했으며07 이후가 이번 재개 작업이다.

| 번호 | SHA | 제목 |
|---|---|---|
| 01 | [`169569acab3fdb260baa047c7a18b23d4df7b627`](https://github.com/Koreapanda4444/MetaXtract/commit/169569acab3fdb260baa047c7a18b23d4df7b627) | refactor(analysis): add cancellable scoped analysis jobs |
| 02 | [`cd4cfac7733e6561e7b6eb993a6b7724b5f1e3ef`](https://github.com/Koreapanda4444/MetaXtract/commit/cd4cfac7733e6561e7b6eb993a6b7724b5f1e3ef) | perf(analysis): stream core analyses through disk indexes |
| 03 | [`fb406759d31eff3197fa57f735b63a07098d7641`](https://github.com/Koreapanda4444/MetaXtract/commit/fb406759d31eff3197fa57f735b63a07098d7641) | perf(analysis): index exact visual and geographic candidates |
| 04 | [`4e975f6e11611beb5ba473dc0ed660fdd84af9df`](https://github.com/Koreapanda4444/MetaXtract/commit/4e975f6e11611beb5ba473dc0ed660fdd84af9df) | perf(diff): compare scans with paged disk-backed joins |
| 05 | [`86a858b8237893f20e61b77161447dec658e82e8`](https://github.com/Koreapanda4444/MetaXtract/commit/86a858b8237893f20e61b77161447dec658e82e8) | feat(gui): run and inspect analyses independently |
| 06 | [`14b32f160c93eca63f019023a0a431d26c80758b`](https://github.com/Koreapanda4444/MetaXtract/commit/14b32f160c93eca63f019023a0a431d26c80758b) | feat(reporting): stream scoped results with explicit coverage |
| 07 | [`b3d38b11e1eac6f41d3a90281d8c6ef85487f3e1`](https://github.com/Koreapanda4444/MetaXtract/commit/b3d38b11e1eac6f41d3a90281d8c6ef85487f3e1) | feat(images): decode supported Canon MakerNote fields |
| 08 | [`f7a299a987305003e9784d4a2cce13f522ea6ad1`](https://github.com/Koreapanda4444/MetaXtract/commit/f7a299a987305003e9784d4a2cce13f522ea6ad1) | feat(images): decode supported Sony MakerNote fields |
| 09 | [`5355020fb688d7ec4de620a3db9264fc2b93ade0`](https://github.com/Koreapanda4444/MetaXtract/commit/5355020fb688d7ec4de620a3db9264fc2b93ade0) | feat(images): decode supported Fujifilm MakerNote fields |
| 10 | [`0ef4715b5fc80f19ba9f8cdd89dc43d0ca45278d`](https://github.com/Koreapanda4444/MetaXtract/commit/0ef4715b5fc80f19ba9f8cdd89dc43d0ca45278d) | feat(analysis): reconcile vendor metadata with preserved provenance |
| 11 | [`3cc5474a1471d2ca3b1093266af0fdf2589ead76`](https://github.com/Koreapanda4444/MetaXtract/commit/3cc5474a1471d2ca3b1093266af0fdf2589ead76) | feat(export): stream typed CSV columns with explicit value states |
| 12 | [`f80a0f41e6dae4fd5c88a25030283bc077c0fd79`](https://github.com/Koreapanda4444/MetaXtract/commit/f80a0f41e6dae4fd5c88a25030283bc077c0fd79) | feat(gui): configure CSV columns and reusable export presets |
| 13 | [`4e04229ff6c8687839f46071899d2f48b5626754`](https://github.com/Koreapanda4444/MetaXtract/commit/4e04229ff6c8687839f46071899d2f48b5626754) | feat(sanitize): add versioned selective policies for JPEG copies |
| 14 | [`6e30b2bbbb2c123ab1d6ca4409d21338ddbe2d53`](https://github.com/Koreapanda4444/MetaXtract/commit/6e30b2bbbb2c123ab1d6ca4409d21338ddbe2d53) | feat(sanitize): preserve unselected metadata in PNG and WebP copies |
| 15 | [`cea54777b44bb3e31143968537eea5d603e4a8e5`](https://github.com/Koreapanda4444/MetaXtract/commit/cea54777b44bb3e31143968537eea5d603e4a8e5) | feat(heif): model bounded item graphs for metadata rewriting |
| 16 | [`78d36a36f5c8ddc4d4b8d6d412d9d30a18ec2467`](https://github.com/Koreapanda4444/MetaXtract/commit/78d36a36f5c8ddc4d4b8d6d412d9d30a18ec2467) | feat(sanitize): create verified HEIC and AVIF metadata-removal copies |
| 17 | [`69b83fab80f5dec4708a6082d3810f44dd3f23ac`](https://github.com/Koreapanda4444/MetaXtract/commit/69b83fab80f5dec4708a6082d3810f44dd3f23ac) | feat(gui): integrate image policies with previews and batch receipts |
| 18 | [`88497b6adf2d62397ce7b0bbfb5416af40ee625c`](https://github.com/Koreapanda4444/MetaXtract/commit/88497b6adf2d62397ce7b0bbfb5416af40ee625c) | feat(email): parse MSG properties and named metadata |
| 19 | [`d1bd07cca2311cf88096ab58e11eb9ba3370b77d`](https://github.com/Koreapanda4444/MetaXtract/commit/d1bd07cca2311cf88096ab58e11eb9ba3370b77d) | feat(email): extract MSG recipients and nested attachments |
| 20 | [`3e88b38cf36b7b706d6cfe8e4c16ae9edab18fb7`](https://github.com/Koreapanda4444/MetaXtract/commit/3e88b38cf36b7b706d6cfe8e4c16ae9edab18fb7) | feat(email): stream mboxo and mboxrd messages with stable identities |
| 21 | [`2b8d68903593375cf826480116a4320e809ce337`](https://github.com/Koreapanda4444/MetaXtract/commit/2b8d68903593375cf826480116a4320e809ce337) | feat(analysis): integrate MSG and MBOX into metadata workflows |
| 22 | [`237ebf5b3fe59414eeb9c7117eb878a1a3c7f44a`](https://github.com/Koreapanda4444/MetaXtract/commit/237ebf5b3fe59414eeb9c7117eb878a1a3c7f44a) | refactor(worker): scope session secrets for protected inputs |
| 23 | [`f5a14386e15c4edab06c130aab980ee732199c3a`](https://github.com/Koreapanda4444/MetaXtract/commit/f5a14386e15c4edab06c130aab980ee732199c3a) | feat(archive): inspect password-supplied ZipCrypto entries |
| 24 | [`3f124e1516a4ccad711547fe5b1ef347bb4440c5`](https://github.com/Koreapanda4444/MetaXtract/commit/3f124e1516a4ccad711547fe5b1ef347bb4440c5) | feat(archive): verify password-supplied WinZip AES entries |
| 25 | [`bf62a777781518ee87fe2ca46675a967f2439e90`](https://github.com/Koreapanda4444/MetaXtract/commit/bf62a777781518ee87fe2ca46675a967f2439e90) | feat(documents): inspect standard-encrypted OOXML packages |
| 26 | [`c5f4f9df390946374f0d336e8efaf72f7b52844f`](https://github.com/Koreapanda4444/MetaXtract/commit/c5f4f9df390946374f0d336e8efaf72f7b52844f) | feat(documents): verify agile-encrypted OOXML packages |
| 27 | [`d351f046a6d5003433f03717db3308cc299941e4`](https://github.com/Koreapanda4444/MetaXtract/commit/d351f046a6d5003433f03717db3308cc299941e4) | feat(gui): expose scoped passwords for scans and inspections |
| 28 | [`89f40b30bd1fd10b89559d37ea042d6a35a6f275`](https://github.com/Koreapanda4444/MetaXtract/commit/89f40b30bd1fd10b89559d37ea042d6a35a6f275) | test(analysis): verify large-case parity and bounded resource use |
| 29 | [`7540e5d76cc264d603ee9e7a5598f70655c310a7`](https://github.com/Koreapanda4444/MetaXtract/commit/7540e5d76cc264d603ee9e7a5598f70655c310a7) | test(extraction): cover vendor metadata and mail file workflows |
| 30 | [`2881491b9913be893aa3c8299e7c317f3215e076`](https://github.com/Koreapanda4444/MetaXtract/commit/2881491b9913be893aa3c8299e7c317f3215e076) | test(sanitize): verify selective copies and configurable exports |
| 31 | [`a069a87145fdd0960ac5b3e9cd2cadaf4fc4d15a`](https://github.com/Koreapanda4444/MetaXtract/commit/a069a87145fdd0960ac5b3e9cd2cadaf4fc4d15a) | test(worker): verify protected-input isolation and secret handling |
| 32 | [`ab87cacc3cdd4e63634b89857de61e3fddf0e566`](https://github.com/Koreapanda4444/MetaXtract/commit/ab87cacc3cdd4e63634b89857de61e3fddf0e566) | test(packaging): verify new workflows and previous-version upgrades |
| 33 | [`13b0d53135af678ac45d8aa12a1cff08805b5d75`](https://github.com/Koreapanda4444/MetaXtract/commit/13b0d53135af678ac45d8aa12a1cff08805b5d75) | docs: document expanded extraction and metadata workflows |
| 34 | [`f10534078c42a5aa164168b21cac3e4abd39b3aa`](https://github.com/Koreapanda4444/MetaXtract/commit/f10534078c42a5aa164168b21cac3e4abd39b3aa) | chore(release): prepare MetaXtract 0.5.0 |
| 35 | [`0daae318ceec402a76721c3037ba4eecaa48e41d`](https://github.com/Koreapanda4444/MetaXtract/commit/0daae318ceec402a76721c3037ba4eecaa48e41d) | chore(release): publish MetaXtract 0.5.0 |
