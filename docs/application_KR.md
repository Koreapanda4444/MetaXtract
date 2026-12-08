# Rust 앱

[English](application.md) | [한국어](application_KR.md)

명령행 앱과 전용 파서를 함께 빌드합니다.

```bash
cargo build -p metaxtract-cli -p metaxtract-worker --locked
cargo run -p metaxtract-cli --locked -- --help
cargo run -p metaxtract-cli --locked -- scan /path/to/evidence --case investigation.mxcase --progress
cargo run -p metaxtract-cli --locked -- case history investigation.mxcase
cargo run -p metaxtract-cli --locked -- verify investigation.mxcase
```

Windows에서는 `.exe`를 붙입니다. Cargo가 빌드한 `metaxtract-worker`와 검토된 네이티브
라이브러리를 앱 옆에 유지합니다. `inspect FILE`은 독립된 임시 케이스를 만들고 `compare CASE
OLD_SCAN NEW_SCAN`은 저장된 스캔을 비교합니다. 케이스 명령으로 생성·정보·이력·노트를
다룹니다. 출력은 JSON이며 스캔 진행은 stderr로 보냅니다. 운영체제 고유 경로 단위를 보존합니다.

결과는 단일 파일 케이스에 점진적으로 저장하고 실행 중 체크포인트는 별도 `.scan.sqlite`
저널에 유지합니다. 일시정지 중에는 저널도 보존해야 합니다. 같은 원본·케이스와
`--resume RUN --scan CASE_SCAN_ID`로 재개하고 저널 경로를 바꿨다면 `--journal PATH`도
지정합니다. 완료 결과와 원자적 영수증을 대조해 중단 구간을 복구하며 중복 저장을 방지합니다.
저널과 케이스는 다른 파일이어야 하며 출력 파일은 탐색에서 제외합니다.

문서 인식은 확장자 대신 컨테이너·실제 문서 루트를 확인합니다. HWP 5.0 기록·요약과
HWPX/OWPML 패키지는 전용 지원 범위를 사용하고 보호 내용·미지원 버전은 평문 성공으로
표시하지 않습니다. [HWP/HWPX 버전 범위](hwp_KR.md)를 참고하세요. 한글 이메일의 헤더·
본문·첨부명과 OLE 속성은 전체 CP949 또는 엄격한 EUC-KR로 해석하고 원본·실패 상태를
보존합니다. [한글 인코딩 정책](korean-encodings_KR.md)에 별칭과 한계를 정리합니다.

지원 PDF·ZIP·암호화 DOCX·XLSX·PPTX에는 `inspect FILE --input-password-stdin` 또는
`scan`의 같은 옵션을 사용합니다. 기존 `--pdf-password-stdin`은 호환 별칭입니다.
표준 입력으로 UTF-8 암호를 받고 마지막 줄바꿈 한 개를 제거하며, 빈 값을 명시하면
빈 암호를 시도합니다. 스캔 대기열의 **PDF / ZIP / Office password (next scan roots only)**
체크박스와 숨김 입력을 사용합니다. 제출한 루트 선택에서만 소비하고 다른 대기 작업·
중첩 입력에는 승계하지 않습니다. 암호는 격리 worker의 익명 파이프로 전달하며 요청
파일·결과·캐시·설정·이력에 저장하지 않습니다. 암호 작업은 캐시를 우회하고 체크포인트·
증분 재사용을 거부하므로 새 작업에 다시 입력해야 합니다. 확인 실패가 잘못된 암호와
손상을 구별하지 못할 수 있으며, 복호화는 작성자 인증·PDF 권한 제거를 뜻하지 않습니다.
정확한 조합·검증 의미는 [암호 제공 분석](protected-inputs_KR.md)에 있습니다.

Outlook 메일은 `.msg`를 일반 검사합니다. MBOX는 `.mboxo`·`.mboxrd` 파일명으로 변형을
명시합니다. 일반 `.mbox`는 quoting 규칙을 추측하지 않고 미확정 변형·임시 경계를 남깁니다.
메시지·첨부는 기존 검색·타임라인·관계 분석을 사용하며 같은 Message-ID만으로 바이트
동일성을 확정하지 않습니다. [메일 형식 안내](mail-formats_KR.md)를 참고하세요.

PDF 검사에서는 분리형 `adbe.pkcs7.detached`·`ETSI.CAdES.detached` 서명의
`cms_integrity`도 표시합니다. 실제 Contents 영역과 정확히 일치하고 순서가 올바른
ByteRange 네 항목을 확인한 뒤 해당 원본 바이트의 CMS 서명 속성·해시·서명을 검증합니다.
`valid_for_signed_revision`은 이후 덧붙인 미서명 영역을 포함하지 않으므로
`unsigned_tail_bytes`·`covered_end_is_current_eof`도 확인해야 합니다. 잘못된 CMS,
지원하지 않는 SubFilter, 자원 제한은 구분합니다. 최대 서명 32개·CMS 2 MiB·서명 대상
64 MiB와 스캔의 더 엄격한 자원 제한을 적용합니다. 명시적인 신뢰 기준 인증서가 없으면
인증서 신뢰는 미확인입니다. 서명이 유효해도 타임스탬프·폐기 여부·문서 내용의 진실을
입증하지 않습니다.

`scan`·`inspect`에 `--pdf-trust-roots roots.pem`을 추가하면 지정한 PEM 인증서 묶음만
신뢰 기준으로 체인을 평가합니다 (최대 16개·128 KiB). 데스크톱 스캔에는 **PDF 신뢰 기준
인증서 선택 (PEM)**·**PDF 신뢰 기준 지우기**가 있습니다. 시스템 루트·발급자 네트워크
탐색·OCSP·CRL은 사용하지 않습니다. 엄격한 X.509 경로·서명·평가 시각의 유효 기간·
체인 제약·서명 키 용도를 확인합니다. 제한된 EKU는 별도 문서 정책이 필요해 미확인으로
남깁니다. `--pdf-verification-time UNIX_SECONDS`로 UTC 평가 시각을 지정할 수 있고,
생략하면 작업 프로세스가 현재 시각을 기록합니다. 신뢰 기준을 지정한 스캔은 캐시를
우회하므로 다음 실행에서 유효 기간을 다시 평가합니다.

`analyze CASE SCAN --view signatures` 또는 **분석 → PDF 서명**에서 무결성·현재 파일
범위·인증서 경로·주체·발급자·유효 기간·지문·체인 오류와 근거 관찰값을 검토합니다.
인증서 경로의 유효성과 CMS 무결성은 별개입니다. 폐기 여부와 신뢰할 수 있는 서명
타임스탬프는 미확인이며 법적 서명 규격·서명자 신원·문서 내용의 진실을 입증하지 않습니다.

콘텐츠 자격 증명은 내장 JPEG·PNG와 지원되는 MP4·MOV·HEIF·HEIC·AVIF 저장소,
또는 명시적으로 고른 독립 `.c2pa` 매니페스트·원본 자산을 평가합니다.
저장한 결과는 `analyze CASE SCAN --view c2pa` 또는 **분석 → 콘텐츠 자격 증명 (C2PA)**에서
검토합니다. 기존 쓰기 가능한 케이스에 새 연결을 평가하려면 다음을 사용합니다.

```sh
cargo run -p metaxtract-cli --locked -- c2pa verify selected.c2pa --case investigation.mxcase --original original.bin
cargo run -p metaxtract-cli --locked -- c2pa verify signed.mp4 --case investigation.mxcase
```

선택한 원본의 비공개 스냅샷을 만들고 저장 직전 다시 해시를 확인한 뒤 새 평가 스캔을
저장합니다. 파일명·폴더만으로 독립 매니페스트와 자산을 자동 연결하지 않습니다. 원본이
없으면 `external_asset_required`입니다. 원시 JUMBF·CBOR·JSON과 근거 관찰값을 보존하고
주장 서명·주장 해시·지원되는 내용 바인딩·로컬 재료 참조·로컬 이력 연결을 별도 상태로
표시합니다. 지원하는 BMFF v2/v3 바인딩은 정해진 필수 제외 범위·위치를 검사하며 추가
제외·머클 정책·원격 자료는 미지원·미검증으로 남깁니다.

C2PA 인증서 신뢰는 기본적으로 미확인입니다. `--trust-roots PEM --policy-id ID
--verification-time UNIX_SECONDS`를 함께 지정해야 해당 기준 인증서와 평가 시각만
사용합니다. 시스템 루트·자동 평가 시각·네트워크 조회는 사용하지 않습니다. 인증서 프로필·
폐기·타임스탬프·서명자 신원·전체 C2PA 규격 적합성·내용의 진실은 이 결과의 범위 밖입니다.
서명이나 인증서 경로 성공을 전체 출처의 단일 판정으로 쓰지 않습니다.
[지원 저장 형식·정책·한도](c2pa_KR.md)를 참고하세요.

## 분석과 결과 전달

**분석별 독립 실행**은 타임라인·발견 사항·정확 중복·시각 유사도·위치·내용 유사도에
각각 실행·취소, 진행률과 결과 페이지를 제공합니다. 취소해도 다른 완료 작업은 유지하며
행에서 근거 레코드를 열고 그룹 구성원·비교 필드·주장 상세를 따로 읽습니다. 유사도 쌍은
승인된 worker 미리보기를 재사용합니다. 지도는 현재 페이지를, GeoJSON/KML은 전체 페이지를
사용합니다. 조건·옵션·선택·케이스 수정 번호가 바뀌면 현재 결과로 표시하지 않습니다.
독립 실행을 끄면 작은 케이스의 한도 있는 상세 보고서 미리보기를 사용할 수 있습니다.

CLI 응답은 `metaxtract.analysis-page.v1` 또는 `metaxtract.comparison-page.v1`입니다.
`summary`는 전체 시도 범위, `page`는 한도 있는 결과와 `next_offset`을 설명합니다.
형식·상태를 확인하고 페이지가 없다는 사실을 검증된 빈 결과로 해석하지 마세요. 기존
케이스·배열 API는 유지합니다. CLI 실행마다 새 범위를 고정하므로 다음 페이지 요청도
현재 케이스에서 같은 조건을 다시 분석합니다.

```sh
metaxtract analyze CASE SCAN --view timeline --offset 0 --limit 64 --progress
metaxtract analyze CASE SCAN --view duplicates --section exact_members --group 'Sha256:DIGEST'
metaxtract analyze CASE SCAN --view similar --threshold 8
metaxtract analyze CASE SCAN --view locations --section clusters --radius 100
metaxtract analyze CASE SCAN --view content --source-root ORIGINAL_FOLDER --threshold 800
metaxtract compare CASE BEFORE_SCAN AFTER_SCAN --section changed --limit 64
metaxtract compare CASE BEFORE_SCAN AFTER_SCAN --detail-before RECORD_ID --detail-after RECORD_ID --detail-section fields
```

내용 분석은 명시적으로 지정한 파일·폴더만 기존 읽기 전용 capability 루트로 열어
SHA-256·크기와 파일 정체성을 확인합니다. 허용된 지문이 없으면 `NotRun`이고 가상 구성원은
미확인으로 남깁니다. Ctrl+C는 작업 취소와 비공개 인덱스 정리를 수행합니다. 종료 코드는
취소 130, 자원 제한 6, 실패 5, 실행 안 함 7입니다. `--max-records`, `--max-input-bytes`,
`--max-working-bytes`, `--max-temp-bytes`, `--max-results`, `--max-result-bytes`,
`--max-comparisons`, `--timeout-ms`로 별도 예산을 설정합니다. 버퍼는 OS RSS 보장값이
아닙니다. 취소·실패 전 실제 원본 읽기도 `evidence_input_bytes`와 전체 입력에 포함합니다.

미디어와 `.xmp` 사이드카를 함께 스캔한 뒤 `analyze CASE SCAN --view relationships`나
데스크톱 관계 그래프를 사용하세요. XMP 필드는 자체 원본 파일·원시 패킷을 보존합니다.
같은 폴더의 파일명 연결은 후보이며 원본이 여러 개면 모호성을 표시합니다. 공통 XMP
DocumentID·OriginalDocumentID 연결은 양쪽 관찰값 식별자를 보존하는 선언된 메타데이터
관계이며 촬영자 인증이 아닙니다. 원본의 필드를 덮어쓰지 않습니다.

Live Photo는 Apple MakerNote와 QuickTime의 공통 콘텐츠 식별자로 사진·동영상을 연결합니다.
파일명만 같으면 후보로 표시하며 양쪽 식별자가 다르면 파일명 연결도 제외합니다.
Google Takeout JSON을 원본과 함께 스캔하면 같은 폴더 안에서 선언된 `title`로 연결하므로
JSON 파일명이 잘렸어도 처리합니다. 촬영 시각은 내보내기 생성 시각 대신 `photoTakenTime`을
사용합니다. 위치는 JSON 출처를 유지하며 위도·경도 0/0은 모호한 값으로 표시합니다.
원시 JSON을 보존하고 잘못된 내보내기에는 진단을 남깁니다. 앨범 정보만 있는 JSON은
연결하지 않습니다. 모든 연결은 확인되지 않은 메타데이터 근거입니다.

`scan` 또는 `case history`가 반환하는 스캔 ID를 사용합니다.

```bash
cargo run -p metaxtract-cli -- search investigation.mxcase SCAN_ID --query 'mime:png' --limit 128
cargo run -p metaxtract-cli -- export investigation.mxcase SCAN_ID selected.csv --format csv
cargo run -p metaxtract-cli -- redact investigation.mxcase SCAN_ID private.jsonl
cargo run -p metaxtract-cli -- report investigation.mxcase SCAN_ID report.html --analyst Analyst
cargo run -p metaxtract-cli -- analyze investigation.mxcase SCAN_ID --view timeline
cargo run -p metaxtract-cli -- bundle export investigation.mxcase snapshot.zip
cargo run -p metaxtract-cli -- bundle open snapshot.zip reopened.mxcase
```

검색 문법은 [분석 안내](analysis_KR.md)를 참고하세요. `--cursor`에는 이전 페이지의 `next` JSON을
넣습니다. `--save NAME`은 구조화된 필터를 저장하고 `--order path|size|insertion`은 검색·내보내기
정렬을 지정합니다. `redact --preview RECORD_ID`는 파일을 쓰지 않고 변경 내용을 보여 줍니다.
`--profile FILE`로 기존 비식별화 JSON 프로필을 적용할 수 있으며 원본은 바꾸지 않습니다.
`import CASE INPUT --kind jsonl|python|python-bundle`로 이전 스캔과 Python 케이스를 가져옵니다.

`keygen PRIVATE PUBLIC --name NAME --password-stdin`은 암호화된 Ed25519 개인키를 만듭니다.
비밀번호는 표준 입력으로 전달하며 명령 인수로는 받지 않습니다. 자동화에서는
`METAXTRACT_KEY_PASSWORD`도 사용할 수 있습니다. 공개키 PEM은 독립적으로 신뢰할 수 있게 보관하세요.
`sign INPUT SIGNATURE --key PRIVATE --password-stdin`은 정확한 원본 바이트를 서명하고
`verify-signature INPUT SIGNATURE PUBLIC`은 이를 검증합니다. 번들 내보내기와 보고서에도 같은 키
옵션을 사용합니다. 서명한 보고서는 `--receipt FILE`이 필수이며 다이제스트 목록과 서명을 별도
보관합니다. 기존 출력 파일은 덮어쓰지 않습니다. 번들의 내부 무결성과 서명자 신뢰는 구분하며,
독립적으로 신뢰하는 키로 인증하려면 `--public-key PUBLIC`을 지정합니다.

## 명령 출력 규약

성공하면 표준 출력에 `{"ok":true,"command":"search","result":...}` JSON 객체 하나를 씁니다.
`--pretty`는 공백만 바꿉니다. 도움말은 사람이 읽는 텍스트입니다. 오류는 표준 오류에
`ok:false`, `error.kind`, `error.message`, `error.exit_code`가 있는 JSON 객체로 출력하며
표준 출력은 비웁니다. `--progress`는 명령별 JSON을 표준 오류에 한 줄씩 출력합니다. 스캔은
`{"event":"scan","data":...}`, 일괄 사본은 `{"event":"batch_sanitize","data":...}`,
감시는 `monitor_progress`와 범위 필드를 사용합니다. 알 수 없는 옵션·중복 옵션·초과 인수는 케이스를 수정하기 전에 거부합니다.
파일 경로는 운영체제 원래 표현을 지원하며 검색 문구는 UTF-8이어야 합니다.

종료 코드: **0** 완료, **2** 잘못된 인수, **3** 입출력·애플리케이션 오류, **4** 데이터·무결성
검증 오류, **5** 실패·불안정 파일이 있는 파일 작업 종료, **6** 안전하게 일시 정지, **130** 취소입니다.
부분 완료·정지도 성공 결과 객체에 집계와 체크포인트 ID를 남깁니다. 출력 파이프가 닫히면
정상 종료합니다. `case history`와 `search`는 `items`와 `next`를 반환하며 케이스가 변경되면
페이지 탐색을 처음부터 다시 시작해야 합니다. `--pause-after N`은 최소 N개 파일 완료 후
협력적으로 정지하므로 이미 처리 중이던 파일은 추가로 완료될 수 있습니다. 저널을 보관하고
반환된 run·scan ID로 재개하세요. 운영체제에서 강제 중단되어도 저널로 복구할 수 있습니다.

## Rust 데스크톱

```bash
cargo build -p metaxtract-worker --locked
cargo run -p metaxtract-gui --locked
cargo run -p metaxtract-gui --locked -- investigation.mxcase
```

네이티브 데스크톱에서 케이스 생성·열기, 최근 케이스, 읽기 전용 열기, 스캔 기록, 제목·노트를
사용합니다. 수정은 로컬 케이스에 저장됩니다. 복사 저장은 일관된 휴대용 스냅샷을 만들고
검증한 뒤 복사본을 열며 원래 케이스를 보존합니다. 제한된 경로 선택기는 다른 프로그램을
실행하지 않고 직접 입력과 운영체제 원래 경로 표현의 항목 선택을 지원합니다. 최근 경로는
운영체제 MetaXtract 설정 디렉터리에 저장합니다.

한국어 표시는 Windows의 맑은 고딕, macOS의 Apple Gothic·Apple SD Gothic Neo, Linux의 Noto Sans CJK·
나눔고딕을 사용합니다. 글꼴은 파일당 128 MiB로 제한하며 32 MiB를 넘는 시스템 TTC 모음도
읽습니다. 손상되거나 한글이 없는 지정 글꼴은 사용 가능한 시스템 글꼴로 대체합니다.
설치 GUI 검사에서 비례·고정폭 글꼴의 실제 한글 글리프 제공 여부를 확인합니다.
필요하면 설치된 TrueType/OpenType 폰트 경로를 `METAXTRACT_FONT_PATH`로
지정하세요. Linux는 데스크톱 디스플레이, OpenGL과 libxkbcommon의 X11 실행 라이브러리
(Ubuntu/Debian의 `libxkbcommon-x11-0`)가 필요합니다. `--smoke`는 실제 창을 띄워
여러 프레임을 렌더링한 후 종료하는 설치 확인용 옵션입니다. 케이스 작업은 백그라운드에서
수행해 화면 응답을 유지하며 기존 앱 아이콘을 보존합니다.

개발 시 `cargo run`은 네이티브 라이브러리 검색 경로를 자동 설정합니다. 독립 실행 파일을
배포할 때는 `metaxtract-worker`와 [의존성 안내](dependencies_KR.md)의 공유 라이브러리·고지를
함께 구성해야 합니다.

### 빠른 분석과 데스크톱 설정

**빠른 분석 → 파일 선택**에서 파일을 여러 개 고르거나 **폴더 선택**을 누르면 케이스를
직접 만들지 않고 바로 분석합니다. 파일·폴더를 창으로 끌어 놓아도 새 분석을 시작하거나
현재 쓰기 가능한 대기열에 추가합니다. 결과는 **레코드**에 표시하며 첫 파일을 자동 선택합니다.

빠른 분석은 임시 작업 공간을 사용합니다. **케이스로 저장**하면 선택한 위치에 케이스와
스캔 저널을 보존합니다. 저장하지 않은 세션을 닫거나 교체할 때 저장·버리기·계속 작업을
선택합니다. 정상적으로 버린 임시 데이터는 정리하며 비정상 종료 후 남은 미시작 대기열은
**미시작 대기열 복구**에서 엽니다. 복구한 대기열은 **대기열 계속**을 눌러야 실행합니다.

상단에서 한국어·영어, 시스템·다크·라이트 테마, 75–200% 화면 배율을 선택합니다. 창 위치·크기,
탐색 메뉴 너비, 정렬과 스캔 표시 설정을 저장합니다. 왼쪽 최근 파일·폴더·케이스에서 빠르게
열고 별표로 즐겨찾기를 추가·해제합니다. **알림**에서 오류 상세를 확인·복사할 수 있습니다.
파일 선택은 OS 기본 창을 사용하며 Linux 데스크톱에는 XDG 포털 제공자가 필요합니다.

### 실시간 스캔 대기열

쓰기 가능한 케이스를 열고 **스캔 대기열**에서 파일·폴더를 찾아 추가합니다. 최대 64개
원본을 대기시키며 스캔마다 1–32개 작업자를 사용합니다. 파일 완료마다 결과를 저장하면서
진행률과 집계를 갱신합니다. **일시 정지**는 재개 가능한 체크포인트를 보존하고 나머지
대기열도 정지합니다. **스캔 취소**는 현재 스캔을 취소 상태로 마칩니다. 대기열 제거는
아직 시작하지 않은 원본에만 적용합니다. 케이스를 다시 열고 **체크포인트 재개**로
정지·중단된 스캔을 이어갈 수 있으며, 영수증의 운영체제 원래 경로로 원본·저널을 찾아
해당 세션과 일치하는지 검증합니다. 창을 닫으면 먼저 스캔을 정지하고 체크포인트 저장을
기다립니다. 미시작 대기열은 케이스별로 저장하며 다시 열면 정지 상태로 복구합니다. 비정상 종료된 임시
분석의 대기열은 시작 화면에서 복구할 수 있습니다. 진행 중인 스캔의 체크포인트는 별도
저널에 보존합니다. 선택 항목 순서 변경·제거는 대기 중인 항목에만 적용하며 최근 256개
파일 이벤트, 건너뜀 정보와 처음 64개 실패 상세를 표시합니다.

### 페이지 결과와 다중 선택

**레코드**는 페이지마다 가벼운 헤더 64개를 읽으며 경로·크기·발견 순 정렬과 이전·다음 이동을
지원합니다. 케이스가 바뀌어 기존 커서를 사용할 수 없으면 첫 페이지로 돌아갔다고 알립니다.
스캔 중에는 첫 페이지를 갱신하며 행을 열 때 해당 레코드 하나의 전체 데이터만 읽습니다.
체크박스 또는 Ctrl/Cmd+클릭으로 페이지에 걸쳐 최대 64개 ID를 선택하고 선택 개수를 표시합니다.
선택 CSV·JSONL은 같은 경로가 중복되어도 선택한 스캔 안의 정확한 ID만 내보냅니다.
**선택 주석 교체**는 선택한 레코드 전체의 노트·태그를 입력 내용으로 교체하며 하나의
감사 트랜잭션으로 저장합니다. 다른 묶음을 처리하려면 선택을 해제하세요. 구조화 CLI 검색도
`id=NUMBER`로 정확한 레코드를 선택할 수 있습니다.

### 원본 검증 미리보기

네이티브 레코드를 열면 이 컴퓨터에서 허용한 원본 경로의 파일을 자동으로 다시 연결합니다.
그 밖의 케이스는 원본을 한 번 선택해야 하며 중첩 멤버는 별도로 추출한 파일을 선택합니다.
파일 크기와 SHA-256이 기록과 일치해야 디코딩합니다. 스트리밍으로 불변 임시 스냅샷을
검증하고 전용 파서 프로세스를 사용합니다. PDF 원본은 최대 1 GiB, 그 밖의 미리보기는
64 MiB이며 16진수 64 KiB·텍스트 32 KiB까지 표시합니다. 가져온 케이스의 경로만으로
자동 미리보기를 허용하지 않습니다.

JPEG·PNG·BMP·GIF·TIFF·WebP와 지원되는 미디어 코덱은 C++에서 첫 RGB 프레임을
디코딩합니다(긴 변 최대 256픽셀). 오디오는 첫 프레임 정보를 표시하고 미지원 코덱·
적용하지 못한 표시 변환을 명시합니다. OOXML·ODF는 제한된 본문 텍스트를 표시합니다.

PDF는 1부터 시작하는 페이지를 선택하고 **페이지 불러오기**를 누르거나
`preview CASE RECORD_ID FILE --page N`을 사용합니다. 선택한 페이지의 내용·사용 매핑만
해석하며 전체 페이지 수는 문서의 선언값입니다. 내장 ToUnicode CMap에서 검증한
1~4바이트 코드·UTF-16BE 목적지·서로게이트·문자열 매핑을 지원하고 수정하지 않은
Standard-14 ASCII 대체 경로도 유지합니다. 미지원·모호한 매핑은 원본 코드와 이유를
남기며 글리프 모양으로 문자를 추측하지 않습니다. 내용 순서 텍스트이며 페이지 배치·OCR은
제공하지 않습니다. **미리보기 취소**는 검증과 파서 작업을 중단합니다. 전체 메타데이터는
케이스에 남습니다. [PDF 미리보기·내부 개정](pdf-preview-revisions_KR.md)을 참고하세요.

`analyze CASE SCAN --view revisions`와 PDF 개정 화면은 검증된 xref/Prev 상태의 완전한
Info·XMP·첨부 스냅샷을 비교합니다. 부분·가려진 스냅샷으로 삭제를 확정하지 않으며
내부 메타데이터 변경을 실제 편집 연대기로 단정하지 않습니다. 엔진 지문이 달라진
체크포인트는 재개하지 않고 새 스캔을 시작합니다.

스캔 결과의 `result.errors`에는 처음 64개 파일 오류 요약을 넣습니다. 전체 실패 수는
`summary.failed`에, 파일별 전체 영수증은 케이스에 보존합니다. 진행 이벤트도 `data.error`를
포함합니다. 전용 파서의 지문이 다르면 앱과 파서 실행 파일을 함께 다시 빌드해야 한다고
안내합니다.

### 레코드 검사

선택한 레코드에 미리보기와 함께 **원본·정규화·출처·충돌·진단** 탭을 제공합니다. 원본 관측에는
원래 값·인코딩 바이트, 파서 식별자, 패킷·스트림·바이트 범위를 보존하고 해석 값을 별도로
표시합니다. 정규화 해석에는 신뢰도·해결 상태·지지 및 반대 관측 ID를 보여 줍니다. 가져온
레코드는 메모리 복사본에서 분석하며 실패해도 원본을 볼 수 있습니다. 필드 출처를 정확한
관측에 연결하고 충돌의 대안을 누르면 해당 해석으로 이동합니다. 큰 목록은 보이는 행만
그립니다. 상세 JSON은 화면마다 16 KiB, 바이너리는 128바이트까지 표시하며 전체 값은 케이스와
내보내기에 유지합니다.

### 검색과 비교

**검색·비교**에서 선택한 스캔에 구조화 검색을 적용합니다. 공백 AND, 따옴표 값, `-` 부정을
지원하며 선택 사항인 구조화 JSON 편집기에서 제한된 AND·OR·NOT 트리를 사용할 수 있습니다.
MIME·상태·정규화 키·태그별 집계는 더 있는 그룹을 명시합니다. 이름으로 저장한 필터는
전체 구조화 조건을 케이스에 보존하며 불러올 때 선택한 스캔에 적용합니다. 이전 필터의
원문도 보존하고 알 수 없는 상태나 문법은 직접 검토해야 한다고 안내합니다.

비교 탭에서 설명이 붙은 이전·이후 스캔 선택기와 두 스캔에 공통 적용할 조건을 사용합니다. 실제 비교한 ID·조건·
케이스 리비전을 보존하며 추가·삭제·변경·이동을 구분합니다. 변경 레코드를 열고 필드를
선택하면 이전·이후 값과 의미 단위 해석 변경을 볼 수 있습니다. 바이너리 변경은 긴 바이트
배열 대신 길이·SHA-256으로 표시합니다. 일관된 비교를 위해 진행 중인 스캔을 정지해야 하며
작업 중 리비전이 바뀌면 비교를 중단합니다.

### 분석 화면

**분석**에는 케이스 전체 통계, 리비전 기준 요약, 근거와 연결된 타임라인, 오프라인 경도·위도
도표, 정확한 해시 중복 그룹, 시각적 유사성, 심각도별 발견 사항이 있습니다. 현재 레코드 필터나
선택 ID가 분석 범위를 정합니다. 파일 완료·실패 통계는 스캔 상태와 한 트랜잭션으로 저장하므로
다시 열어도 유지됩니다. 이전·가져온 스캔에는 통계가 없을 수 있습니다. GeoJSON/KML은 유효한
전체 위치를 내보냅니다. 도표는 처음 5,000개를 그리며 목록에서는 전체 위치를 확인할 수 있습니다.
잘못된 좌표는 진단에 남깁니다. 경로 연결에는 사용자가 지정한 경로별 그룹과 확정된 시간대가
필요하며 임의로 이동 경로를 추정하지 않습니다.

새 스캔에서 **미리보기 디코딩**을 켜면 네이티브 디코더의 제한된 이미지 지문을 저장해 시각적으로
비교할 수 있습니다. 지문이 없는 항목은 분석 누락으로 표시합니다. 유사성·이상 표시는 검토 단서이며
같은 작성자이거나 변조되었다는 증거로 단정하지 않습니다.

## 내보내기·도구

사용자 지정 CSV는 파일 정보·주장·원시 태그 열, 이름·순서, 타입과 값 상태, 5행 미리보기,
JSON·저장 프리셋을 제공합니다. CLI `export`·`redact`도 같은 `--columns CONFIG.json`을
사용합니다. 미리보기의 표시 제한이 내보낼 검색 범위를 줄이지 않습니다.
[CSV 열 설정 안내](csv-exports_KR.md)를 참고하세요.

데스크톱 **내보내기·도구**에서 현재 필터·선택 ID의 CSV·JSONL, 사용자 비식별화 프로필의
미리보기·저장, 영어·한국어·병기 HTML·JSON 보고서와 비교 기준 스캔을 사용할 수 있습니다. 비식별화는
파생본을 만들며 저장된 원본은 보존합니다. 보고서를 서명하려면 별도의 새 영수증 경로가
필요합니다. **보고서 영수증 검증**은 별도로 신뢰하는 공개 PEM을 사용해 보고서 바이트와
서명을 확인합니다. CLI 명령은 `verify-report REPORT RECEIPT PUBLIC_PEM`입니다.

보고서는 선택한 전체 범위를 페이지로 읽어 HTML 또는 버전이 명시된
`metaxtract-investigation-report-v2` JSON을 순차 작성합니다. 분석마다 범위와 완료 상태를
기록하며 선택 분석의 한도 도달은 완료한 절을 유지한 부분 보고서로 표시합니다.
메타데이터 처리나 케이스 무결성 검증이 실패하면 게시하지 않습니다. 내용 유사도에는
명시적인 체크박스와 원본 루트(CLI: `--source-root ROOT`)가 필요하며 보고서 요청만으로
근거 파일을 열지 않습니다. 진행·취소에는 전체 보고서 기한을 적용하고 취소 시 부분 파일을
게시하지 않습니다. CLI 예산 옵션과 측정 범위는 [보고서 자원 제한](analysis_KR.md)을 참고하세요.

보고서의 `advanced_verification`은 GUI·`analyze`와 같은 PDF 서명·C2PA·내부 개정 평가를
사용합니다. `--language en|ko|bilingual`은 기계 상태 코드를 바꾸지 않고 라벨을 바꿉니다.
프로필은 요약 계산 전에 적용하므로 숨긴 인증서 신원·지문·과거 Info/XMP·인코딩된 자료가
검증 절에 다시 나타나지 않습니다. 가려진 부분 이력으로 삭제를 확정하지 않으며 원본이
없는 보고서 생성에서 암호학적 검증을 다시 실행하지 않습니다.
[고급 보고서 범위·개인정보 정책](advanced-verification_KR.md)을 참고하세요.

암호화 Ed25519 키, 파일 바이트 서명·검증을 지원하며 암호 입력은 가리고 작업 시작 시 지웁니다.
암호는 설정에 저장하지 않습니다. 공개 키에 이름을 붙여 쓰기 가능한 케이스에 등록할 수 있습니다.
전체 이동식 번들은 레코드 필터·비식별화 설정과 관계없이 원본 메타데이터·노트·주석을 포함하며
원본 근거 파일은 포함하지 않습니다. 번들을 다시 열 때는 새 케이스 경로를 지정합니다. JSONL,
Python 케이스·번들을 기존 쓰기 가능한 케이스로 가져올 수 있습니다.

감사 검증은 별도로 보관한 앵커를 선택적으로 사용하고, 현재 앵커 저장과 순서 번호 기준 활동
조회(요청당 128개)를 제공합니다. 파서 진단에는 현재 빌드 지문, 파서·라이브러리 버전, 워커 유무와
저장된 스캔 엔진 정보를 표시합니다. 엔진이 바뀌면 다른 파서로 체크포인트를 재개하지 않고
새로 스캔해야 합니다.

작업은 백그라운드에서 실행합니다. 출력은 새 경로를 사용하고 기존 파일은 덮어쓰지 않습니다.
보고서·번들·가져오기·케이스 전환을 실행하려면 진행 중인 스캔을 일시정지하세요.

## 조사 작업 순서

1. 네이티브 패키지 전체를 풀고 데스크톱을 실행해 앱 폴더 밖에 케이스를 만듭니다.
   원본 근거는 별도 디렉터리에 보관하고 사용한 패키지의 빌드 커밋을 기록합니다.
2. **스캔 대기열**에 원본을 추가합니다. 시각 유사도가 필요하면 **미리보기 디코딩**을
   켭니다. 스캔 진행·일시정지 중에는 케이스와 `.scan.sqlite` 저널을 함께 보존합니다.
3. 정규화된 주장을 쓰기 전에 레코드 상태·진단·Raw·Provenance를 확인하고 **분석**에서
   충돌과 추출 범위 누락을 검토합니다. 필터·선택은 작업 대상을 정하며 다른 기록을 지우지 않습니다.
4. 보고서·스냅샷 제작 전 스캔을 일시정지합니다. 내부 검토용 원본 레코드 내보내기를 보존하고
   필요하면 별도의 비식별화 파생본을 미리 봅니다. 메타데이터 비식별화는 원본 파일 내부의
   정보를 제거하는 파일 정화 기능이 아닙니다.
5. 케이스 스냅샷·원본 근거·별도로 신뢰한 공개 키/보고서 영수증을 보존합니다. 스냅샷을 새
   케이스로 다시 열어 검증한 뒤 작업 사본을 정리합니다. 이동식 케이스 스냅샷에는 데이터베이스가
   들어가며 원본 근거는 별도로 관리합니다.

아래 예시는 소스 체크아웃에서 Cargo로 실행합니다. 배포 패키지는 Linux의
`./MetaXtract --cli` 또는 Windows PowerShell의 `.\MetaXtract.exe --cli` 뒤에 같은 인수를
사용하며 macOS 경로는 [패키지 안내](packaging_KR.md)에 있습니다. 반환한 ID를 다음 작업에
사용합니다.

```text
cargo run -p metaxtract-cli --locked -- scan evidence --case investigation.mxcase --progress
cargo run -p metaxtract-cli --locked -- case history investigation.mxcase
cargo run -p metaxtract-cli --locked -- search investigation.mxcase SCAN_ID --limit 64
cargo run -p metaxtract-cli --locked -- verify investigation.mxcase
cargo run -p metaxtract-cli --locked -- report investigation.mxcase SCAN_ID report.html --analyst Analyst
cargo run -p metaxtract-cli --locked -- bundle export investigation.mxcase snapshot.zip
cargo run -p metaxtract-cli --locked -- bundle verify snapshot.zip
cargo run -p metaxtract-cli --locked -- bundle open snapshot.zip reopened.mxcase
```

**이전 케이스 가져오기:** 쓰기 가능한 Rust 케이스를 만들고 **케이스로 가져오기**에서
Python 케이스·JSONL·Python 번들 중 입력에 맞는 종류를 선택합니다. CLI는
`case create new.mxcase` 뒤에 `import new.mxcase old.mxc --kind python`을 실행합니다.
반환한 스캔 ID를 확인하고 대상 케이스를 `verify`로 검사합니다. 원본 케이스는 유지하며
가져온 원본 행과 지원하지 않는 필터 문법도 검토할 수 있습니다. 서명된 Python 번들에는
별도로 신뢰한 공개 키가 필요합니다.

**중단된 스캔 복구:** 원래 케이스·저널·원본 루트를 유지한 뒤 **체크포인트 재개**를
선택합니다. CLI는 원래 `--resume RUN --scan SCAN_ID`와 사용자 지정 `--journal PATH`를
사용합니다. 엔진이 다르면 새 스캔이 필요합니다. 저널을 잃어도 저장된 케이스 기록은
읽을 수 있지만 사라진 체크포인트를 복원할 수는 없습니다.

## 원본 검증, 증거 전달과 캐시

```bash
cargo run -p metaxtract-cli --locked -- scan evidence --case investigation.mxcase --include-hidden --decode-previews --cache on
cargo run -p metaxtract-cli --locked -- verify-originals investigation.mxcase SCAN_ID evidence
cargo run -p metaxtract-cli --locked -- export-evidence investigation.mxcase SCAN_ID evidence selected.zip --query 'path=evidence.txt'
cargo run -p metaxtract-cli --locked -- verify-evidence selected.zip
cargo run -p metaxtract-cli --locked -- analyze investigation.mxcase SCAN_ID --view locations --format geojson --output locations.geojson
cargo run -p metaxtract-cli --locked -- analyze investigation.mxcase SCAN_ID --view similar --threshold 8
cargo run -p metaxtract-cli --locked -- doctor --case investigation.mxcase
cargo run -p metaxtract-cli --locked -- cache purge investigation.mxcase.cache.sqlite
```

데스크톱 Workflows 메뉴에서도 원본 검증, 선택 증거 내보내기, 증거 ZIP 무결성 검증과 캐시
비우기를 실행할 수 있습니다. 스캔 대기열은 숨김 파일 포함, 파일 개수 제한과 캐시 사용을
설정합니다. 스캔 중 미리보기 디코딩은 선택 사항이며 저장한 디코딩 프레임으로 시각적 유사성을
분석합니다. 미리보기 부재와 방향 충돌은 명시적인 분석 범위 누락으로 표시합니다.

사용자가 원본 루트를 지정해야 하며 케이스에 기록된 경로만으로 임의의 디스크 접근을 허용하지
않습니다. 원본 검증은 지정 루트 안의 일반 파일을 다시 열고 심볼릭 링크를 거부하며 기록된 크기와
SHA-256을 비교합니다. 중첩된 가상 레코드는 별도로 집계하고 OS 경로로 열지 않습니다. 원본 검증을
완료했지만 불일치가 있으면 stdout 결과의 `verified`가 false이고 종료 코드는 4입니다.
선택 증거 내보내기는 실제 루트 파일만 받으므로 중첩 레코드는 먼저 필터로 제외하세요.

증거 ZIP에는 형식화된 메타데이터와 수정하지 않은 원본 바이트가 들어갑니다. 원본에 내장된 개인
정보도 그대로 포함됩니다. 메타데이터 가리기 내보내기 및 케이스 스냅샷과 구분됩니다.
`verify-evidence`는 파일을 풀지 않고 정해진 전체 목록과 해시를 검증합니다. 이는 내부 무결성
검증이며 출처 인증에는 `sign`과 별도로 신뢰한 공개 키를 사용하세요.

변경하지 않은 케이스를 반복 내보내면 고정 ZIP 시각을 사용합니다. 스냅샷 `created_ms`는 내보낸
현재 시각이 아니라 케이스 내용의 마지막 수정 시각입니다. 별도 용량 제한 캐시는 파일 내용·엔진·
정책에 따라 원본 추출 결과를 보관합니다. `--cache off`로 우회할 수 있습니다. 캐시 비우기는
기존 전용 캐시 DB만 허용하며 케이스 레코드와 스캔 체크포인트는 보존합니다.

### 파일 작업 공간과 시각적 분석

**파일** 작업 공간에서 크기 조절이 가능한 원본 탐색기·파일 표·상세 패널을 함께 사용합니다.
전체 결과에 대해 경로·크기 오름차순/내림차순, MIME·상태별 정렬과 수정 UTC 날짜를 표시합니다.
그룹 접기·펼치기는 현재 페이지에 적용되며 정렬·필터 변경 시 페이지 탐색을 처음부터 시작합니다.
파일명 우클릭으로 경로 복사·상세 확인·선택 내보내기·승인된 원본 재분석을 실행합니다.
재분석은 새 스캔을 만들고 이전 증거를 보존합니다.

상세 패널은 요약과 EXIF·GPS·XMP·문서·미디어 범주별 필드를 먼저 표시합니다. 필드명과 값으로
검색하고 우클릭으로 이름·전체 값·JSON을 1 MiB까지 복사합니다. 더 큰 값은 내보내기를 사용합니다.
**고급 근거·진단**에는 Raw·Normalized·Provenance·Conflicts·Diagnostics가 유지됩니다. 출처 연결도는
파서·원본 태그·정규화 해석을 연결하고, 원본 노드를 누르면 기록된 필드로 이동합니다.
확대는 제한된 미리보기에 적용되며 디코딩 해상도를 높이지 않습니다. 이전·다음 파일은 페이지를 넘어 이동합니다.

파일 검색창은 짧은 지연 후 적용되고 **조건**에서 JSON 없이 AND·OR·NOT 그룹을 구성합니다.
빈 AND는 전체, 빈 OR는 결과 없음입니다. 사용자 정의 해석 키는 **필드 키 적용**으로 확정합니다.
저장 필터의 기본 제한과 전체 쿼리는 고급 JSON 전환 시에도 보존됩니다. **필터 초기화**는 기본 제한과
조건식을 모두 지웁니다. 스캔 비교는 설명이 붙은 선택기와 공통 검색 조건을 사용하고 변경 전후 값을 강조합니다.
분석 항목에서 관련 파일로 바로 이동할 수 있습니다.

대시보드는 파일 유형 분포·분석 범위·추출 상태·발견 사항을 보여 줍니다. 타임라인 날짜 필터에는 UTC 날짜나
시간대를 명시한 ISO 일시를 사용하며 미확정 시간은 별도로 유지합니다. 오프라인 좌표 화면은 이동·군집·명시적
그룹의 경로를 표시합니다. 중복 검토는 로컬에서 승인된 원본의 크기·SHA-256을 확인한 뒤 미리보기를 나란히
표시합니다. 발견 사항은 추출 상태·이상 징후 심각도·충돌·파서 진단을 구분합니다.

**파일 관계**는 현재 검색·선택 범위 전체를 임시 디스크 인덱스에 넣습니다. 200개 노드·
4,000개 연결은 분석 입력이 아닌 표시 주변 범위의 한도입니다. 전체 인덱스에서 검색하고
그룹을 펼치거나 중심 파일을 바꾸어 다른 구성원을 페이지로 탐색합니다. 해시·크기 일치와
공통 메타데이터를 구분하며 작성자를 확정하지 않습니다. 역할별 기준점·별 모양 연결로
모든 쌍을 만들지 않습니다. [관계 분석 범위](relationships_KR.md)를 참고하세요.
**스캔 간 변경**은 2~16개 스캔에서 하나의 증거 경로를 추적하고 시작 시각순으로 필드·해석 변경을 표시합니다.
레코드 누락은 삭제 증거가 아니며 같은 경로가 동일 파일을 보증하지도 않습니다. 관계도와 변경 이력은 스캔 ID와
케이스 수정 번호를 보존하므로 범위나 증거가 바뀌면 다시 생성하세요. 이 화면은 원본 레코드를 변경하지 않습니다.

### 명령·결과 전달·작업 이력

| 단축키 (Windows/Linux Ctrl, macOS Cmd) | 동작 |
|---|---|
| O / Shift+O / N | 케이스 열기 / 빠른 분석 / 새 케이스 |
| F / E / Shift+A | 파일 검색 입력 / 내보내기 / 분석 |
| K 또는 Shift+P | 명령 검색, Enter로 첫 결과 실행, Escape로 닫기 |

**내보내기 및 도구**는 기존 작업을 내보내기·개인정보 및 보안·케이스 관리·진단으로 묶습니다. CSV·JSONL·HTML·JSON, 전체 스캔·현재 필터·선택 레코드, 새 출력 경로 순서로 고릅니다. 기존 파일은 덮어쓰지 않습니다. 보고서 기준 스캔은 목록에서 선택하며 주요 전달·검증은 실행 전 케이스·스캔·경로·서명·신뢰 범위를 검토합니다.

비식별화 폼은 개인정보·전체 메타데이터 프리셋, 규칙 추가·삭제, 제거·마스킹, 현재 상세 레코드 미리 보기를 지원하며 고급 JSON도 편집할 수 있습니다. 내보내기 수정은 원본 파일·케이스의 원래 메타데이터를 보존합니다. 전체 케이스 번들은 원래 메타데이터를 포함하며 내보내기 필터·비식별화를 자동 적용하지 않습니다.

**저장한 프리셋**은 검색·분석 반경·내보내기·비식별화 설정을 최대 32개 보관하며 비밀번호·개인키·파일 경로는 제외합니다. ID 조건은 원래 케이스·스캔에서만 적용하고 필드 조건은 현재 스캔에 연결할 수 있습니다. 적용 시 현재 선택과 탭은 유지합니다.

**알림 → 작업 및 오류 이력**은 최대 512개 항목을 재시작 후에도 보관하며 검색·오류만 보기·상세 복사를 지원합니다. 이전 세션에서 끝나지 않은 작업은 중단으로 표시합니다. `desktop.json` 옆 로컬 `history.json`에 경로·오류가 포함될 수 있으므로 조사 설정과 같이 관리하세요.

케이스 버전 패널의 **업데이트 확인**을 클릭했을 때만 제한 시간·응답 크기를 적용해 공식 GitHub 최신 릴리스를 확인하며 증거는 업로드하지 않습니다. 공식 다운로드·체크섬 페이지를 검토하고 직접 다운로드·설치합니다. 스캔을 닫고 케이스를 백업한 뒤 [설치 안내](packaging_KR.md)를 따르세요.

메타데이터 제거 사본
--------------------
`cargo run -p metaxtract-cli --locked -- sanitize 원본 새파일` 또는 GUI의 Export and tools → Create sanitized copy에서
JPEG·PNG·WebP와 지원 정적 HEIC·HEIF·AVIF 사본을 만듭니다. 기본값은 지원 비표시
메타데이터 전체 제거입니다. `--image-remove location`·`identity`·`dates` 또는 쉼표 조합으로
그룹을 고르고 `all`은 단독 사용합니다. 위치 정제는 지원 기종·날짜·노출·저작권을 유지하며
알려진 EXIF·XMP·IPTC 위치 중복 표현을 제거합니다. `--preview`는 변경 후보를 검증하고
요청 출력 파일을 게시하지 않은 채 영수증을 반환합니다. GUI도 같은 정책·미리보기를 제공합니다.

압축 이미지·방향·해상도·색상 프로필·지원 애니메이션 또는 HEIF 렌더링 관계를 보호합니다.
HEIF는 재인코딩 없이 필요한 항목만 새로 배치하므로 제거한 데이터가 원래 데이터 박스에
남지 않습니다. 미지원·모호한 구조는 거부합니다. 원본 식별자·해시, 일반 파서 독립 재추출과
보호 렌더링 해시를 검증한 뒤 기존 파일을 덮어쓰지 않고 원자적으로 게시합니다. 서명 무효화는
명시적 동의가 필요합니다. 표시 내용·보존 프로필·미해석 정보까지 익명성을 보장하지 않습니다.
[이미지 정책·정확한 한계](image-policies_KR.md)와
[HEIC·HEIF·AVIF 지원 범위](heif-sanitize_KR.md)를 참고하세요.

문서 속성 제거 사본
--------------------
같은 명령과 GUI로 암호화되지 않은 PDF·OOXML·ODF를 처리합니다.
`--remove author,title,description,dates,custom,application`에서 제거할 속성을 고릅니다.
기본값은 전체 그룹입니다. PDF Info·카탈로그 XMP와 패키지 속성 XML을 다시 작성하며,
과거 PDF 개정의 참조되지 않는 객체, ZIP 주석·확장 필드는 복사하지 않습니다.
PDF의 보호 대상 객체 그래프·인코딩된 스트림과 문서 패키지의 속성 외 항목 바이트를
처리 전후 대조합니다. 암호화된 PDF·ODF, 모호한 항목, 속성 DTD, 미지원 구조와 한도
초과는 저장하지 않습니다. 문서 서명 무효화는 명시적으로 허용해야 하며, 남은 서명 필드를
유효한 서명으로 해석하면 안 됩니다. 본문·주석·수정 이력·매크로·첨부·중첩 메타데이터와
화면에 표시되는 내용은 제거 범위 밖입니다.

출력 검증과 저장
-----------------
사본은 최종 경로와 같은 디렉터리의 비공개 임시 파일에 먼저 씁니다. 원본과 사본을
일반 파서로 다시 추출하고, 판별 형식·사본 SHA-256과 완전하고 안정적인 루트 결과를
확인합니다. 영수증에는 제거·변경된 필드, 남은 필드, 새로 관측한 필드를 목록별 최대
256개까지 기록하고 생략 여부를 표시합니다. 원본 값을 영수증에 복사하지 않습니다.
원본의 식별자와 전체 해시를 다시 확인한 뒤 기존 파일을 덮어쓰지 않는 원자적 저장으로
게시합니다. 실패·취소 시 임시 파일을 정리합니다. 이 결과는 수행한 검사에 대한 근거이며,
모든 종류의 식별 정보를 찾아 제거했다는 보장은 아닙니다.

일괄 메타데이터 정제 사본
-------------------------
`sanitize-batch create JOB OUTPUT [INPUT...]`에 `--folder ROOT` 또는
`--case CASE --scan SCAN --source-root ROOT --query TEXT`를 더해 작업을 만들고
`sanitize-batch run JOB`으로 실행합니다. GUI도 파일·폴더·검색 선택, 출력 폴더, 접미사,
충돌 정책과 명시적 서명 동의를 제공합니다. `status`·`resume`·`--retry-failed`·
`--stop-after-files N`은 고정된 검토 가능 선택을 유지합니다.

파일별 상태와 불변 영수증을 보존합니다. 취소하면 미시도 파일은 대기로 남고 미지원·손상
파일이 다른 성공을 숨기지 않습니다. 재개 시 원본·사본 해시와 영수증을 다시 확인하고 기존
파일을 덮어쓰지 않습니다. 영수증 완료 기록 없는 사본은 검토용으로 보존합니다. 작업 파일에는
경로·해시가 포함됩니다. [일괄 작업의 한도·복구](batch_sanitize_KR.md)를 참고하세요.

증분 재스캔
------------
`cargo run -p metaxtract-cli --locked -- rescan ROOT --case CASE --baseline SCAN_ID` 또는 **선택 스캔 재스캔**은
기준 스캔을 보존하고 새 스캔을 만듭니다. 원본을 다시 열어 전체 해시를 계산하고 캐시는
엔진·옵션·OS 원본 이름·내용을 독립 검사합니다. 수정 시각을 복원해도 오래된 결과를
재사용하지 않습니다.

목록은 `<case>.inventory.sqlite`에 보관하고 128개 행·보관 데이터 4 MiB 이내의 페이지로
비교합니다. 버전 2 영수증은 임의 nonce·루트·엔진·옵션·개수와 전체 SHA-256 봉인 해시를
케이스에 연결하며 이전의 10,000파일·4 MiB 인라인 목록을 채우지 않습니다. 버전 1 영수증은
계속 읽을 수 있습니다. 사라지거나 손상·미봉인·정책 불일치인 기준은 미검증으로 남깁니다.
완전하고 호환되는 범위에서만 추가·삭제를 확정합니다. 이후 재스캔에 기준을 사용하려면
sidecar를 보존하세요. 없어져도 케이스의 저장된 메타데이터는 읽을 수 있습니다.
[목록 무결성과 대규모 스캔 한도](large_scans_KR.md)를 참고하세요.

선택형 폴더 감시
-----------------
기본값은 꺼짐입니다. **선택 디렉터리 감시** 또는
`cargo run -p metaxtract-cli --locked -- watch ROOT --case CASE [--interval-ms 5000 --polls N --progress]`를 사용합니다.
CLI는 양의 반복 횟수가 없으면 중단할 때까지 실행하며 GUI는 일시정지·재개·종료를
제공합니다. 케이스·창을 닫으면 감시를 종료합니다. 통지는 권한이 확인된 재스캔을 요청하며
실제 분석은 일반 스캐너에서 원본을 다시 열고 전체 해시를 확인합니다.

`<case>.monitor.sqlite`에 탐색·비교 커서, 현재 파일 위치와 고정 크기의 내용 체크포인트를
보관합니다. 기본 회차당 원본 64 MiB·512단계·10초 안에서 최대 1 MiB 청크로 진행합니다.
이전의 파일당 32 MiB 감시 상한은 적용하지 않습니다. 순서·위치·길이를 포함한 청크 체인은
감시용 식별자이며 표준 파일 전체 SHA-256이나 추출 캐시 키가 아닙니다. Unix ctime과
사용 가능한 Windows ChangeTime을 검사하고 변경 토큰이 없으면 여러 회차에 걸친
파일 안정성을 확정하지 않습니다.

재시작·정지 공백, 권한·내용 변경·자원 한도·대기열 초과를 진행·범위 사유와 재스캔 요청으로
명시합니다. 불완전한 회차는 삭제를 증명하지 않습니다. 재시작으로 디렉터리 핸들을 유지할
수 없으면 탐색을 다시 시작하고 중단한 파일의 앞부분도 재검증합니다. 케이스·저널·목록·
감시·캐시와 SQLite 보조 파일은 탐색에서 제외합니다.
[영속 감시와 확인 공백](large_scans_KR.md)을 참고하세요.
