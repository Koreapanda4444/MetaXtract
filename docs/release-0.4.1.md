# MetaXtract 0.4.1

Explicit C2PA association now evaluates private manifest/original/anchor captures
inside the bundled `metaxtract-worker`, using the same process supervision and
platform memory limits as ordinary scans. Carrier parsing, certificate PEM decoding
and cryptographic assessment no longer run in the GUI or CLI process.

The parent can terminate and reap an active evaluator on cancellation or timeout.
One deadline covers preparation, process startup, evaluation and final original
rechecks. Invalid, truncated, oversized or unrelated responses and worker startup
failures cannot produce a completed case assessment. Source files remain read-only;
case publication and final identity/hash checks remain in the application.

C2PA signature, assertion, content-binding, certificate and local-reference meanings
are unchanged. This patch adds no format, algorithm, trust-profile, revocation or
timestamp support. Existing GUI/CLI selections, reports and case formats are retained.
Install the complete matching application/worker bundle; there is no direct fallback
for a missing or incompatible worker.

Windows x64 Setup/ZIP, macOS ARM64 DMG, Linux x64 AppImage/DEB and portable archives
include matching corresponding sources, dependency notices, signing reports and
SHA-256 checksums. Without signing credentials Windows is unsigned and macOS is
ad-hoc signed and unnotarized. Actual states are recorded below and in the reports.
Platform runtime floors remain those measured in each package manifest. Installed
GUI tests are automated; manual usability/accessibility, SmartScreen/Gatekeeper and
AppImage FUSE operation remain unverified. The five existing transitive dependency
maintenance notices remain separate from actionable security findings.

[C2PA scope and execution](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.1/docs/c2pa.md)
· [Application guide](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.1/docs/application.md)

## 한국어

명시적 C2PA 연결 평가는 매니페스트·원본·앵커의 비공개 사본을 bundled
`metaxtract-worker` 안에서 처리하며 일반 스캔과 같은 프로세스 감시·플랫폼 메모리 제한을
사용합니다. 저장 구조 파싱·인증서 PEM 해석·암호학적 평가를 GUI·CLI 프로세스에서 실행하지
않습니다.

부모는 취소·시간 초과 시 실행 중인 평가 프로세스를 종료·회수합니다. 하나의 기한에
준비·worker 생성·평가·최종 원본 재확인을 포함합니다. 손상·잘림·상한 초과·다른 요청의
응답이나 worker 시작 실패는 완료 평가로 저장되지 않습니다. 원본은 읽기 전용이며
마지막 식별값·해시 확인과 케이스 저장은 계속 앱이 담당합니다.

서명·주장·내용 결합·인증서·로컬 참조의 판정 의미는 유지합니다. 형식·알고리즘·인증서
프로필·폐기·타임스탬프 지원을 확대하지 않았습니다. 기존 GUI·CLI 선택 흐름, 보고서와
케이스 저장 형식도 유지합니다. 앱과 worker는 같은 배포 묶음을 설치해야 하며 누락·버전
불일치 시 직접 실행으로 우회하지 않습니다.

Windows x64 설치·ZIP, macOS ARM64 DMG, Linux x64 AppImage·DEB와 압축 배포본에 대응 소스,
의존성 고지, 서명 보고서, SHA-256 체크섬을 제공합니다. 서명 자격 정보가 없으면 Windows는
미서명, macOS는 임시 서명·미공증이며 실제 상태를 아래와 보고서에 기록합니다. 실행 가능한
OS 최소 버전은 각 패키지의 측정값을 따릅니다. 설치 GUI 검사는 자동 검사이며 수동 사용성·
접근성, SmartScreen·Gatekeeper와 AppImage FUSE 실행은 미검증입니다. 기존 전이 의존성
유지보수 경고 5건은 조치 대상 보안 항목과 구분해 유지합니다.

[C2PA 지원 범위와 실행 경로](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.1/docs/c2pa_KR.md)
· [앱 사용 안내](https://github.com/Koreapanda4444/MetaXtract/blob/v0.4.1/docs/application_KR.md)
