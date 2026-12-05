# MetaXtract 0.4.0

MetaXtract expands Korean document reading, evidence-linked verification and repeated work across large collections. The existing Rust desktop/CLI and C++ parsers remain in process with the bundled worker; ExifTool, ffprobe and Python are not runtime requirements. Original files remain read-only.

* Complete reviewed CP949 and strict EUC-KR decoding for MIME headers, bodies, attachment filenames and OLE properties, with original bytes, declarations and explicit decoding failures.
* Selected-page PDF text previews using supported ToUnicode CMaps, including Hangul, mixed text and embedded-font mappings. Retained PDF revisions expose earlier Info/XMP, attachments, object changes and signature-range evidence.
* Dedicated HWP 5.0 and HWPX structure/property interpretation, with protected, malformed and unsupported versions distinguished from successful extraction.
* Disk-backed incremental inventories, durable chunked monitoring and whole-query relationship indexing. Display pages remain bounded while records beyond the first 200 participate in analysis.
* Explicit standalone C2PA/original association, supported MP4/MOV/HEIF BMFF bindings, local ingredient references and certificate assessment with user-selected anchors, policy and evaluation time.
* Resumable batch sanitized copies with per-file outcomes, verified receipts, collision policies, cancellation and immutable signature-invalidation consent.
* Shared PDF-signature, C2PA and revision summaries in the desktop, CLI and English/Korean HTML/JSON reports, including redacted evidence projections.

Windows x64 Setup/portable ZIP, macOS ARM64 DMG and Linux x64 AppImage/DEB are accompanied by portable archives, matching corresponding sources, dependency notices, signing reports and SHA-256 checksums. Verify `SHA256SUMS` before installation. Updates are requested manually and preserve existing case data; keep the matching source archive and relevant inventory/monitor or batch-job sidecars.

The linked release CI retains exact-commit tests, large-collection metrics and installed-package receipts. Automated desktop checks use shared application handlers, actual case/job/report files, painted labels and captured native frames. These are distinct from manual usability, accessibility, glyph-shape assessment and interactive SmartScreen/Gatekeeper checks, which remain unverified.

Supported scope and limits:

* PDF previews require supported explicit character mappings; there is no OCR or complete page-layout renderer. Corrupt or unsupported mappings retain original codes. Revision analysis describes retained structural order, without recovering absent history or inferring an editor or editing time.
* HWP 5.0 and the documented HWPX structures are supported; HWP 5.1, encrypted content and other unsupported structures remain explicit limitations.
* C2PA verification is scoped to the documented algorithms, carrier ranges and local references. Merkle bindings, arbitrary BMFF exclusion policies, remote resources, full profile conformance, revocation and trusted timestamp evaluation are not claimed. Cryptographic integrity and a selected certificate policy do not establish content truth or authorship.
* Monitoring records incomplete coverage, source changes and restart/pause gaps. It does not reconstruct events that occurred entirely while offline. A missing or incomplete inventory cannot prove deletion.
* Batch jobs have a 10,000-entry selection ceiling and retain per-transform limits. Sanitization preserves the checked content and selected metadata policy; it does not promise removal of visible text, every embedded object or all sensitive information.
* Platform support is limited to the architectures and hosted environments recorded by the package receipts. Other OS/GPU combinations are unverified. Linux requires the measured C/C++ ABI and desktop graphics/fonts.

Without signing credentials, Windows remains unsigned and macOS ad-hoc signed and unnotarized. Actual signing/notarization states appear below and in the checksummed reports. The dependency review retains five transitive maintenance notices separately from resolved security findings.

[Usage](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.0/docs/application.md) · [Support and limits](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.0/docs/resource-limits.md) · [Dependency review](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.0/docs/security-review.md)

## 한국어

한글 문서 해석, 근거가 연결된 검증, 대규모 자료의 반복 작업을 확장했습니다. 기존 Rust 데스크톱·CLI와 C++ 파서·전용 파서 프로세스를 유지하며 ExifTool·ffprobe·Python을 실행 시 요구하지 않습니다. 원본 파일은 읽기 전용으로 취급합니다.

* MIME 헤더·본문·첨부명과 OLE 속성에서 전체 검토 매핑에 따른 CP949·엄격한 EUC-KR을 해석하고 원시 바이트·선언·명확한 변환 오류를 보존합니다.
* 지원하는 ToUnicode CMap을 사용해 한글·혼합 텍스트·내장 글꼴 매핑을 해석하고 PDF 페이지를 선택해 불러옵니다. 파일에 남은 PDF 리비전의 이전 Info·XMP·첨부·객체 변화·서명 범위 근거를 분석합니다.
* HWP 5.0·HWPX의 전용 구조와 속성을 해석하며 보호·손상·미지원 버전을 정상 추출과 구분합니다.
* 디스크 기반 증분 목록, 영속 청크 감시, 전체 검색 결과의 관계 색인을 제공합니다. 표시 페이지를 제한하면서 첫 200개 이후의 레코드도 분석에 포함합니다.
* 분리된 C2PA와 원본을 명시적으로 연결하고 지원하는 MP4·MOV·HEIF BMFF 결합, 로컬 ingredient 참조, 사용자가 지정한 앵커·정책·평가 시각에 따른 인증서 평가를 제공합니다.
* 파일별 결과·검증 영수증·충돌 정책·취소·재개가 있는 일괄 정제 사본을 생성합니다. 서명 무효화 동의는 작업 생성 시 고정합니다.
* GUI·CLI·영어/한국어 HTML·JSON 보고서에서 PDF 서명·C2PA·리비전 상태를 같은 평가 결과로 요약하며 비식별화한 근거 투영을 지원합니다.

Windows x64 설치·포터블 ZIP, macOS ARM64 DMG, Linux x64 AppImage·DEB와 함께 압축 배포본·일치하는 대응 소스·의존성 고지·서명 상태·SHA-256 체크섬을 제공합니다. 설치 전 `SHA256SUMS`를 확인하세요. 업데이트는 수동 요청이며 기존 케이스를 보존합니다. 대응 소스와 관련 증분 목록·감시·일괄 작업 보조 파일도 함께 보관하세요.

연결된 릴리스 CI에 정확한 커밋의 테스트·대규모 자료 측정·설치 패키지 영수증을 보관합니다. 자동 GUI 검사는 공통 앱 처리 경로, 실제 케이스·작업·보고서, 그려진 라벨과 네이티브 화면 캡처를 사용합니다. 사람에 의한 사용성·접근성·글리프 모양 평가, 대화형 SmartScreen·Gatekeeper 검사는 미검증으로 구분합니다.

지원 범위와 제한:

* PDF는 지원하는 명시적 문자 매핑을 요구하며 OCR·완전한 페이지 레이아웃 렌더러를 제공하지 않습니다. 손상·미지원 매핑의 원본 코드를 보존합니다. 리비전은 남아 있는 구조 순서를 나타내며 없는 이력을 복구하거나 편집자·편집 시각을 추론하지 않습니다.
* HWP 5.0과 문서에 명시한 HWPX 구조를 지원합니다. HWP 5.1·암호화 콘텐츠·그 밖의 미지원 구조는 명확한 제한으로 남습니다.
* C2PA는 문서의 알고리즘·저장 범위·로컬 참조에 한정합니다. Merkle 결합·임의 BMFF 제외 정책·원격 자료·전체 규격 적합성·인증서 폐기·신뢰 타임스탬프 평가는 보장하지 않습니다. 암호학적 무결성·선택한 인증서 정책은 내용의 진실·작성자 신원을 증명하지 않습니다.
* 감시는 불완전한 검사, 원본 변경, 재시작·일시 중지 공백을 기록하며 오프라인 동안만 발생한 사건을 복원하지 않습니다. 없거나 불완전한 목록으로 삭제를 확정하지 않습니다.
* 일괄 작업은 선택 10,000개와 기존 파일별 변환 한도를 적용합니다. 정제는 검증한 콘텐츠와 선택한 메타데이터 정책을 보존하며 표시 텍스트·모든 삽입 개체·모든 민감정보의 제거를 보장하지 않습니다.
* 패키지 영수증에 기록한 아키텍처·호스팅 환경을 지원합니다. 다른 OS·GPU 조합은 미검증이며 Linux는 측정한 C·C++ ABI와 그래픽·글꼴이 필요합니다.

서명 자격 정보가 없으면 Windows는 미서명, macOS는 임시 서명·미공증입니다. 실제 상태는 아래와 체크섬이 있는 보고서에 기록합니다. 의존성 검토에는 해결한 보안 탐지와 구분한 전이 의존성 유지보수 경고 5건이 남습니다.

[사용법](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.0/docs/application_KR.md) · [지원 한도](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.0/docs/resource-limits_KR.md) · [의존성 검토](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.0/docs/security-review.md)
