# MetaXtract 0.3.0

Windows x64 Setup and portable ZIP, macOS ARM64 DMG, and Linux x64 AppImage/DEB are accompanied by portable archives, matching corresponding sources, original dependency notices, signing reports and SHA-256 checksums. Verify `SHA256SUMS` before installation and retain the matching source archive. English/Korean installation guides are included.

This release completes the existing development plan and Phase 9 final acceptance. It retains the native desktop/CLI and advanced workflows: Extended XMP and sidecar associations, bounded C2PA/PDF cryptographic verification, password-protected PDF sessions, verified metadata-sanitized copies, full-hash incremental rescans and optional directory monitoring. No new extraction family or feature redesign is introduced in Phase 9.

Acceptance covers valid/damaged/boundary metadata inputs, native GUI scanning/search/inspection/analysis/exports, rendered-frame evidence, sanitized copies, rescans and monitor controls. Native packages exercise installation, upgrade/reinstall, rollback, case compatibility, source preservation and owned-file removal. Windows checks use a disposable profile and a CI-only software graphics driver. Exact results and build provenance are linked in the release CI; installation artifacts distinguish earlier-package upgrades from reinstallation.

Support limits: Windows x64, macOS ARM64 and Linux x64 on the hosted environments tested. Other architectures, all OS/GPU combinations, manual usability/accessibility and interactive SmartScreen/Gatekeeper behavior are unverified. Linux requires the measured glibc/C++ ABI and working desktop graphics/fonts. Updates are requested manually and do not install automatically. C2PA profile conformance, content truth, certificate identity/revocation and trusted timestamps are outside the documented verification scope. Sanitization does not remove visible or nested content outside selected metadata groups; monitoring does not guarantee uninterrupted event coverage.

Without credentials Windows is unsigned and macOS is ad-hoc signed/unnotarized. Actual per-platform signing and notarization states appear below and in the checksummed signing reports. These limitations do not block distribution.

## 한국어

Windows x64 설치·포터블 ZIP, macOS ARM64 DMG, Linux x64 AppImage·DEB와 함께 압축 배포본·일치하는 대응 소스·원문 의존성 고지·서명 상태·SHA-256 체크섬을 제공합니다. 설치 전 `SHA256SUMS`를 확인하고 대응 소스를 보관하세요. 한국어·영어 설치 안내를 동봉합니다.

기존 개발 계획과 Phase 9 최종 검증을 마감합니다. 네이티브 GUI·CLI, 확장 XMP·사이드카 연결, 범위가 제한된 C2PA·PDF 암호학적 검증, 암호화 PDF 세션, 검증된 메타데이터 정화 사본, 전체 해시 증분 재스캔·선택형 폴더 감시를 유지합니다. Phase 9에서 새 추출 형식이나 기능 재설계는 추가하지 않습니다.

정상·손상·경계 입력, 실제 GUI 스캔·검색·상세·분석·내보내기·렌더링 화면·정화 사본·재스캔·감시 제어를 검사합니다. 실제 패키지의 설치·업데이트/재설치·롤백·케이스 호환성·원본 보존·소유 파일 제거도 검사합니다. Windows는 일회용 프로필과 CI 전용 소프트웨어 그래픽 드라이버를 사용합니다. 정확한 결과·출처는 연결된 CI에 있으며 설치 산출물에 이전 패키지 업데이트와 재설치를 구분합니다.

지원 제한: 검사한 호스팅 환경의 Windows x64·macOS ARM64·Linux x64입니다. 다른 아키텍처, 모든 OS·GPU 조합, 사람에 의한 사용성·접근성 평가, 대화형 SmartScreen·Gatekeeper 동작은 미검증입니다. Linux는 기록한 glibc·C++ ABI와 그래픽·글꼴이 필요합니다. 업데이트는 수동 요청이며 자동 설치하지 않습니다. 전체 C2PA 규격 적합성·내용의 진실·인증서 신원/폐기·신뢰 타임스탬프는 문서의 검증 범위 밖입니다. 정화는 선택한 메타데이터 밖의 표시·중첩 내용을 제거하지 않으며 감시는 중단 없는 이벤트 수집을 보증하지 않습니다.

자격 정보가 없으면 Windows는 미서명, macOS는 임시 서명·미공증입니다. 실제 플랫폼별 상태는 아래와 체크섬이 있는 서명 보고서에 기록합니다. 이 제한만으로 배포를 막지 않습니다.

Dependency security fixes and remaining transitive maintenance notices / 의존성 보안 수정·전이 의존성 유지보수 경고: [review / 검토](security-review.md). The release CI retains the full dependency-audit report. / 릴리스 CI에 전체 검사 보고서를 보존합니다.
