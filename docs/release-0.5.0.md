# MetaXtract 0.5.0

MetaXtract expands metadata interpretation, independent analysis and verified output
workflows while preserving source evidence and the bundled worker boundary.

* Independent timeline, findings, hash duplicates, visual similarity, geography and
  supplied-content jobs pin the selected case revision and scope. Private disk
  indexes and bounded pages replace whole-case result vectors; scan comparisons and
  HTML/JSON reports retain exact evidence links and explicit completion/limit states.
* Ordinary JPEG/TIFF extraction interprets supported Canon, Sony and Fujifilm
  MakerNotes with original tag/byte provenance and preserved alternatives. The
  support table names verified layouts and camera families rather than claiming
  every manufacturer model.
* CSV column presets choose ordered file fields, normalized claims and exact raw
  tags. GUI preview and saved/JSON presets share the CLI configuration. Cells retain
  all values and explicit missing, null, conflict, unresolved and redacted states;
  redaction precedes raw-column selection. Existing fixed CSV and JSONL remain usable.
* Versioned image policies select location, identity and date groups or full removal.
  JPEG/PNG/WebP copies retain unrelated metadata and checked rendering data. Supported
  static HEIC/HEIF/AVIF images, grids, multiple extents, `idat`, thumbnails and standard
  alpha/depth auxiliaries use a lossless item-graph repacker. Removed metadata payloads
  are physically excluded; coded images are not recompressed. Preview, batch resume
  and receipts use the same policies and source/output verification.
* Outlook MSG exposes supported mail properties, declared text encodings, recipients,
  named/multivalue fields, file attachments and embedded messages. Explicit mboxo/mboxrd
  inputs stream through the existing MIME and recursive evidence paths, retaining
  original mailbox ranges and distinct virtual identities.
* Session passwords extend existing PDF input to ZipCrypto and WinZip AE-1/AE-2
  AES-128/256 ZIP members, Standard AES-128 and Agile AES-CBC AES-128/SHA-1 or
  AES-256/SHA-512 encrypted DOCX/XLSX/PPTX. Native verification, decryption and parsing
  run in the worker under shared limits. Passwords are never serialized or cached;
  another operation requires re-entry.

Existing cases remain readable. Old presets retain fixed-column CSV, saved image
jobs without the new fields retain full removal, and report v1 APIs/receipts remain
compatible with the streamed v2 workflow. Existing PDF signature, revision, C2PA,
HWP/HWPX, incremental-scan and monitoring semantics are retained.

Support remains bounded:

* Dense analysis may reach an explicit comparison/output/disk limit; incomplete
  sections never imply full coverage. Resource accounting is distinct from measured RSS.
* MakerNote codes and unknown blocks are not guessed into model names or units.
  Selective image policies refuse layouts whose removal/preservation cannot be
  checked. Unknown metadata and visible pixels remain outside an anonymity guarantee.
  HEIF sequences, external/protected items, unknown essential relationships and
  unverified gain-map/tone-map representations are refused.
* Generic MBOX variants remain unconfirmed unless declared by `.mboxo`/`.mboxrd`;
  Content-Length mboxcl/mboxcl2 is unsupported. Mail extraction does not verify
  sender identity, DKIM/SPF/ARC or the truth of message content.
* ZipCrypto and Office Standard verifier/CRC/package checks are not authenticated
  authorship claims. Wrong passwords and damaged verifiers may be indistinguishable.
  Other protected formats/algorithms, nested credential inheritance and password
  recovery are outside the supported contract. KDF work has its own explicit ceiling.

Distribution formats remain Windows x64 Setup/portable ZIP, macOS ARM64 DMG and
Linux x64 AppImage/DEB plus portable and corresponding-source archives. Install the
complete matching application/worker bundle and verify `SHA256SUMS`. Exact-commit
CI, package/install receipts and signing reports identify the tested platform/build
and actual signing/notarization state; a feature test does not establish those states.
Independent libheif decoding and Python fixture generators are verification-only;
the product requires neither them nor ExifTool, ffprobe, 7z or Office executables.

[Application](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/application.md) · [Analysis](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/analysis.md) · [Camera support](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/vendor-makernote.md)
· [CSV](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/csv-exports.md) · [Image policies](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/image-policies.md) · [HEIF/AVIF](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/heif-sanitize.md)
· [Mail](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/mail-formats.md) · [Protected inputs](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/protected-inputs.md) · [Packages](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/packaging.md)

## 한국어

메타데이터 해석, 독립 분석과 검증된 출력 작업을 확장하며 원본 근거와 전용 worker
격리를 유지합니다.

* 타임라인·발견 사항·해시 중복·시각 유사도·위치·제공 내용 지문을 독립 작업으로
  실행합니다. 선택 케이스의 수정 번호·범위를 고정하고 비공개 디스크 인덱스·페이지로
  처리합니다. 스캔 비교와 HTML·JSON 보고서도 근거 연결과 완료·한도 상태를 보존합니다.
* 일반 JPEG·TIFF의 지원 Canon·Sony·Fujifilm MakerNote를 원본 태그·바이트 출처와
  함께 해석합니다. 대안 값을 유지하고 지원표에 검증한 형식·카메라군을 명시합니다.
* CSV 열 프리셋으로 파일 정보·정규화 주장·정확한 원시 태그와 열 순서를 선택합니다.
  GUI 미리보기·저장/JSON 프리셋과 CLI가 같은 설정을 사용합니다. 복수 값과 누락·null·
  충돌·미해결·가림 상태를 유지하며 원시 열 선택 전 비식별화합니다. 기존 CSV·JSONL도 유지합니다.
* 버전이 있는 이미지 정책으로 위치·식별·날짜 그룹 또는 전체 제거를 선택합니다.
  JPEG·PNG·WebP의 비선택 정보와 렌더링 데이터를 보호합니다. 지원 정적 HEIC·HEIF·AVIF,
  그리드·다중 extent·idat·썸네일·표준 alpha/depth는 항목 그래프를 손실 없이 재배치합니다.
  삭제 메타데이터를 실제 출력에서 제외하고 이미지를 재인코딩하지 않습니다. 미리보기·
  일괄 재개·영수증도 같은 정책과 원본·출력 검증을 사용합니다.
* Outlook MSG의 지원 메일 속성·문자셋 선언·수신자·named/다중값·파일 첨부·중첩 메일을
  추출합니다. 명시한 mboxo·mboxrd는 기존 MIME·재귀 경로를 사용하고 원본 메일함 범위와
  서로 다른 가상 출처를 유지합니다.
* 기존 PDF 세션 암호를 ZipCrypto·WinZip AE-1/AE-2 AES-128/256 ZIP과 Standard AES-128,
  Agile AES-CBC AES-128/SHA-1·AES-256/SHA-512 암호화 DOCX·XLSX·PPTX로 확장합니다.
  검증·복호화·파싱을 worker의 공통 자원 한도 안에서 처리하며 암호를 저장·캐시하지 않고
  다른 작업에는 다시 입력합니다.

기존 케이스는 계속 읽을 수 있습니다. 이전 프리셋은 고정 CSV를 유지하고 새 이미지
필드가 없는 기존 작업은 전체 제거를 사용합니다. 보고서 v1 API·영수증은 스트리밍 v2와
호환합니다. PDF 서명·개정·C2PA·HWP/HWPX·증분 스캔·감시의 의미를 유지합니다.

조밀한 분석은 비교·결과·디스크 한도에 도달할 수 있으며 미완료를 전체 확인으로 표시하지
않습니다. 자원 예산과 RSS 측정은 구분합니다. 미지 MakerNote 코드·블록의 이름·단위를
추측하지 않으며 제거·보존을 검증하지 못하는 이미지 선택 정책은 거부합니다. 픽셀·미해석
정보까지 익명화하지 않습니다. HEIF 시퀀스·외부/보호 항목·미지 essential 관계·검증하지 못한
gain map/tone map은 거부합니다.

일반 MBOX는 `.mboxo`·`.mboxrd`로 명시하지 않으면 미확정이며 mboxcl·mboxcl2는
미지원입니다. 메일 추출은 발신자·DKIM/SPF/ARC·내용의 진실을 검증하지 않습니다.
ZipCrypto·Office Standard의 확인값·CRC·패키지 검사는 작성자 인증이 아닙니다.
잘못된 암호와 손상된 확인값을 구분하지 못할 수 있습니다. 그 밖의 보호 방식·알고리즘,
중첩 암호 승계·암호 복구는 지원 계약 밖이며 KDF에는 별도 작업 한도를 적용합니다.

배포 형식은 Windows x64 설치·포터블 ZIP, macOS ARM64 DMG, Linux x64 AppImage·DEB와
압축 배포본·대응 소스를 유지합니다. 같은 버전의 앱·worker 전체를 설치하고
`SHA256SUMS`를 확인하세요. 정확한 커밋의 CI·패키지/설치 영수증·서명 보고서에서
검증 플랫폼·빌드와 실제 서명·공증 상태를 확인합니다. 기능 검사만으로 해당 상태를
인증하지 않습니다. 독립 libheif·Python 표본 생성기는 검증 전용이며 제품 실행에
해당 도구나 ExifTool·ffprobe·7z·Office 프로그램은 필요하지 않습니다.

[앱](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/application_KR.md) · [분석](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/analysis_KR.md) · [제조사](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/vendor-makernote_KR.md)
· [CSV](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/csv-exports_KR.md) · [이미지 정책](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/image-policies_KR.md) · [HEIF/AVIF](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/heif-sanitize_KR.md)
· [메일](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/mail-formats_KR.md) · [암호 제공](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/protected-inputs_KR.md) · [패키지](https://github.com/Koreapanda4444/MetaXtract/blob/v0.5.0/docs/packaging_KR.md)
