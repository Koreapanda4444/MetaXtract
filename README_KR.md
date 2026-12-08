# MetaXtract

[English](README.md) | [한국어](README_KR.md)

MetaXtract는 로컬 파일의 메타데이터를 추출하고 분석 결과의 근거를 보존하는 프로그램입니다.
많은 파일 형식을 지원하면서 메타데이터를 깊게 추출하고 정확하게 해석하는 것이 목표입니다.
성능과 메모리 효율도 중요하지만 분석 범위와 정확도를 희생하지 않습니다.

앱은 Rust + C++로 구현합니다. 언어의 역할은 작업에 따라 나눕니다.
C++는 바이너리 파싱·디코딩·원본 메타데이터 추출을 맡고, Rust는 앱 운영과 결과 분석을 맡습니다.

## 로컬 파일 검사와 분석

파일·폴더를 스캔하고 재개 가능한 케이스에 보관하며, 원본 메타데이터와 바이트·파서·
문자 해석 상태를 함께 확인합니다. 저장한 결과를 검색·비교하고 타임라인·오프라인 위치·
중복·발견 사항을 검토하며, 선택한 검색 범위 전체에서 파일 관계를 탐색합니다.
미지원 형식과 부분 추출도 결과에 명시합니다.

이미지·RAW, 오디오·영상, PDF, Office·OLE, HWP·HWPX, EML·MIME, Outlook MSG,
명시한 mboxo·mboxrd 메일함, 압축 파일과 일부
실행파일·글꼴·DICOM·지리정보 형식을 지원합니다. 한글 이메일·문서 속성은 원본을
보존하면서 전체 CP949와 엄격한 EUC-KR로 해석합니다. 형식·버전별 한계는
[추출 지원 범위](docs/extraction_KR.md)에 있습니다. 일반 JPEG·TIFF에서는 지원하는
Canon·Sony·Fujifilm MakerNote를 해석하며 원문과 표준·제조사 값의 충돌을 함께 보존합니다.
검증한 형식과 카메라군은 [제조사 지원표](docs/vendor-makernote_KR.md)에 있습니다.

타임라인·발견 사항·해시 중복·시각 유사도·위치 분석을 각각 실행·취소합니다. 작업마다
케이스 수정 번호와 선택 범위를 고정하고 완료·한도 상태와 진행 상황을 구분합니다.
스캔 비교와 HTML·JSON 보고서도 디스크 인덱스·페이지 결과를 사용하며 미완료 부분의
확인 범위를 숨기지 않습니다.

PDF 미리보기는 선택한 한 페이지의 지원되는 ToUnicode 매핑을 해석하며 페이지 배치
렌더링·OCR은 제공하지 않습니다. PDF 내부 개정 화면은 지원되는 과거 메타데이터·첨부를
원본 객체 근거와 함께 비교합니다. PDF 서명과 콘텐츠 자격 증명(C2PA)은 무결성·내용 연결·
명시적 인증서 정책을 별도 결과로 제공합니다. 전체 C2PA 규격 적합성이나 내용의 진실을
증명하는 기능은 아닙니다.

검증된 메타데이터 정제 사본을 개별 또는 영속 일괄 작업으로 만듭니다. JPEG·PNG·WebP와
지원 정적 HEIC·HEIF·AVIF에서 위치·식별 정보·날짜를 선택하거나 지원 비표시 메타데이터를
전체 제거합니다. 저장 전 실제 관측 변경을 미리 보고 압축 이미지와 검증한 렌더링 관계를
유지합니다. 기존 파일은 덮어쓰지 않으며 재개 시 완료 사본·저장한 정책·영수증을 재확인합니다. 증분 재스캔과 선택형
폴더 감시는 디스크에 진행 상태를 보존하고 확인하지 못한 범위를 명시합니다.

선택 CSV·JSONL, 개인정보 가리기 파생본, HTML·JSON 조사 보고서와 검증 가능한 케이스
번들을 내보냅니다. CSV 열 프리셋으로 파일 정보·정규화 주장·원시 태그를 고르고
누락·null·충돌·가림 상태와 일치하는 모든 값을 보존합니다. 보고서도 분석 화면과 같은 범위별 서명·C2PA·개정 상태를 사용하고
영어·한국어·병기 라벨을 제공합니다. 비식별화는 저장된 원본 레코드를 바꾸거나 원본 파일에
보이는 정보를 제거하지 않습니다.

지원 PDF·ZipCrypto/WinZip AES ZIP·Standard/Agile 암호화 DOCX·XLSX·PPTX에는 세션 암호를
사용합니다. 다음에 제출하는 루트 선택에 한해 전용 worker의 익명 파이프로 전달하며,
저장하거나 다음 대기 작업·중첩 입력에 자동 승계하지 않습니다. 정확한 조합과 한계는
[암호 제공 분석 안내](docs/protected-inputs_KR.md)에 있습니다.

GUI·CLI는 공통 앱 작업을 사용합니다. 명령·작업 순서는 [앱 안내](docs/application_KR.md),
저장·분석의 근거와 한계는 [케이스](docs/cases_KR.md)·[분석 안내](docs/analysis_KR.md)에
있습니다. 이 안내는 현재 소스 트리를 설명하며 다운로드한 버전의 기능은 해당 버전의
동봉 문서를 확인하세요.

## 현재 앱 실행

[안정 버전 다운로드](https://github.com/Koreapanda4444/MetaXtract/releases): Windows 설치·포터블, macOS DMG, Linux AppImage·DEB를 제공합니다. SHA256SUMS와 대응 소스를 함께 확인하세요.

CI의 독립 패키지는 데스크톱·CLI·전용 파서·네이티브 라이브러리와 고지를 함께 제공합니다.
전체를 풀고 Windows는 `MetaXtract.exe`, Linux는 `MetaXtract`, macOS는
`MetaXtract.app`을 실행하세요. 플랫폼 요구 사항·설치·업데이트·원본 압축 파일은
[패키지 안내](docs/packaging_KR.md)에 있습니다.

아래 빌드 도구를 준비하고 저장소 루트에서 실행합니다.

파일 하나를 확인할 때는 **빠른 분석 → 파일 선택**을 누르거나 창에 파일을 끌어 놓으세요.
케이스를 먼저 만들 필요가 없습니다. **케이스로 저장**하면 임시 결과를 보관합니다.
언어·화면 설정은 상단, 최근 항목·즐겨찾기는 왼쪽에서 사용할 수 있습니다.

```bash
cargo build --workspace --locked
cargo run -p metaxtract-gui --locked
# 케이스를 바로 열기
cargo run -p metaxtract-gui --locked -- investigation.mxcase
# CLI 도움말
cargo run -p metaxtract-cli --locked -- --help
```

케이스를 만들거나 연 뒤 **스캔 대기열**에서 파일·폴더를 선택하고 시작합니다. **레코드**에서
추출 결과를 검사하고, **분석**에서 파생 결과를, **내보내기·도구**에서 보고서·번들 등을 만듭니다.
`metaxtract-worker`와 네이티브 라이브러리는 앱과 같은 빌드를 사용해야 합니다. Cargo로 실행하면
라이브러리 경로를 자동 설정합니다. 독립 배포에는 [의존성 안내](docs/dependencies_KR.md)의
라이브러리·라이선스 고지가 필요합니다. Linux는 X11·Wayland, OpenGL과 X11용 라이브러리를
포함한 libxkbcommon이 필요합니다. Ubuntu/Debian에서는
`sudo apt-get install libxkbcommon-x11-0 libegl1 libgl1-mesa-dri fonts-noto-cjk`로 GUI 실행
의존성을 설치합니다. 한글 표시에는 Noto Sans CJK를 설치하거나 `METAXTRACT_FONT_PATH`로
글꼴을 지정합니다.

앱은 허용된 네이티브 라이브러리를 연결하거나 함께 배포합니다. ExifTool·ffprobe 같은 외부
메타데이터 실행 프로그램을 호출하지 않으며 앱 실행에 Python이 필요하지 않습니다.

## 소스에서 빌드

고정된 Rust 1.89.0 도구 모음, CMake 3.24 이상, C++20 컴파일러를 사용합니다.
Windows에서 Visual Studio 2026을 사용한다면 CMake 4.2 이상이 필요하며 CI는 4.2.3을 사용합니다.

네이티브 빌드에는 Python 3.11 이상, GNU make와 셸도 필요합니다. Windows는 MSVC와
MSYS2 bash·make를 사용하며 다른 설치 경로는 METAXTRACT_MSYS_ROOT로 지정합니다.

Python은 빌드·검증 스크립트에서만 사용하며 Python 앱을 설치하지 않습니다.
저장소 루트에서 실행합니다.

```bash
cargo build --workspace --locked
python conformance/run.py
```

검증은 명시된 계약, 캡처한 기준 입력 8개, 이전 케이스 산출물과 앱의 사용 흐름을 확인합니다.
모든 형식의 완전한 동등성을 보증하지는 않으며 문서에 지원 범위와 한계를 정리합니다.
별도의 루트 테스트 폴더는 사용하지 않습니다.

## 저장소 구조

| 경로 | 역할 |
|---|---|
| [`crates/`](crates/README_KR.md) | Rust 스키마, 네이티브 연결부와 앱 기반 |
| [`native/`](native/README_KR.md) | C++ 원시 파서·네이티브 라이브러리 어댑터·제한된 디코딩 |
| [`conformance/`](conformance/README_KR.md) | 샘플·호환성·회귀 검증 |
| [`packaging/`](docs/packaging_KR.md) | 빌드용 독립 패키지 제작과 의존성 검사 |
| `docs/` | 설계 이유, 의존성 정책과 네이티브 코드의 안전성 규칙 |

## 문서 안내

README는 처음 실행하는 방법을 안내합니다. `docs/`는 추출 엔진을 수정할 때 알아야 할
설계 이유와 제약을 설명합니다. 프로젝트 안내 문서는 영어판과 한국어판을 함께 제공하며,
동작이나 설계가 바뀌면 두 문서를 함께 갱신합니다.

| 안내 문서 | English | 한국어 |
|---|---|---|
| 아키텍처와 역할 분담 | [Architecture](docs/architecture.md) | [아키텍처](docs/architecture_KR.md) |
| 언어 경계와 메모리 소유권 | [Rust/C++ boundary](docs/ffi.md) | [Rust/C++ 경계](docs/ffi_KR.md) |
| 라이브러리와 의존성 정책 | [Dependencies](docs/dependencies.md) | [의존성 정책](docs/dependencies_KR.md) |
| 파서 자원 제한과 한계 | [Resource limits](docs/resource-limits.md) | [파서 자원 제한](docs/resource-limits_KR.md) |
| 네이티브 추출 지원 범위 | [Extraction](docs/extraction.md) | [추출 지원 범위](docs/extraction_KR.md) |
| 케이스 작업 공간 | [Cases](docs/cases.md) | [케이스](docs/cases_KR.md) |
| 분석·검색·보고서 | [Analysis](docs/analysis.md) | [분석·검색·보고서](docs/analysis_KR.md) |
| 호환성 검증 | [Conformance](conformance/README.md) | [전환 검증](conformance/README_KR.md) |
| 현재 GUI·CLI 사용법 | [Rust application](docs/application.md) | [Rust 앱 사용법](docs/application_KR.md) |
| 독립 설치·검증 | [Packages](docs/packaging.md) | [독립 패키지](docs/packaging_KR.md) |
| 한글 문자·코드페이지 | [Korean encodings](docs/korean-encodings.md) | [한글 인코딩](docs/korean-encodings_KR.md) |
| HWP·HWPX 버전과 한계 | [HWP/HWPX](docs/hwp.md) | [HWP/HWPX](docs/hwp_KR.md) |
| PDF 미리보기·내부 개정 | [PDF evidence](docs/pdf-preview-revisions.md) | [PDF 근거](docs/pdf-preview-revisions_KR.md) |
| 대규모 스캔·감시 | [Large scans](docs/large_scans.md) | [대규모 스캔](docs/large_scans_KR.md) |
| 전체 검색 범위의 파일 관계 | [Relationships](docs/relationships.md) | [파일 관계](docs/relationships_KR.md) |
| 명시적 콘텐츠 자격 증명 평가 | [C2PA](docs/c2pa.md) | [C2PA](docs/c2pa_KR.md) |
| 영속 일괄 메타데이터 정제 사본 | [Batch copies](docs/batch_sanitize.md) | [일괄 정제 사본](docs/batch_sanitize_KR.md) |
| 보고서의 범위별 검증 | [Advanced reports](docs/advanced-verification.md) | [고급 검증 보고서](docs/advanced-verification_KR.md) |
| Manufacturer MakerNote fields | [Camera metadata](docs/vendor-makernote.md) | [제조사 메타데이터](docs/vendor-makernote_KR.md) |
| Configurable CSV columns | [CSV exports](docs/csv-exports.md) | [CSV 열 내보내기](docs/csv-exports_KR.md) |
| Selective image policies | [Image copies](docs/image-policies.md) | [이미지 선택 정제](docs/image-policies_KR.md) |
| Static HEIC/HEIF and AVIF copies | [HEIF copies](docs/heif-sanitize.md) | [HEIF 정제 사본](docs/heif-sanitize_KR.md) |
| Outlook MSG and MBOX | [Mail formats](docs/mail-formats.md) | [메일 형식](docs/mail-formats_KR.md) |
| Session passwords for protected inputs | [Protected inputs](docs/protected-inputs.md) | [암호 제공 분석](docs/protected-inputs_KR.md) |
