# 설치된 데스크톱 고급 수락 검사

`metaxtract-gui --validate-workflows DIRECTORY`는 기존 네이티브 데스크톱의 스캔·검색·
상세·분석·내보내기·정제 사본·재스캔·감시 검사를 유지하고 다음 검사를 이어서 실행합니다.
디렉터리에는 패키지 검증기의 `validation.png`가 있어야 합니다. 일반 시작 경로가 아닌
명시적 수락 검사 모드입니다.

실제 데스크톱 제어가 사용하는 선택·시작·백그라운드 작업·내보내기·일괄 dispatcher를
공유하고, 저장된 레코드·매니페스트·영수증·보고서를 다시 읽습니다. 네이티브 스크린샷을
요청하기 전에 egui의 현재 paint list에서 선택 페이지·결합·일괄 중단/완료·전체 색인
요약 라벨이 그려졌는지도 확인합니다. 출력 누락, 상태 불일치, 라벨 미표시, 빈 프레임은
성공으로 처리하지 않습니다.

| 영수증 검사 | 실행 범위 |
| --- | --- |
| `pdf_page_preview` | 독립적으로 선언한 ToUnicode 한글 매핑을 가진 2쪽 PDF 생성·데스크톱 스캔·2쪽 요청 후 `한글`·쪽 식별·원시 코드 연결 근거를 확인합니다. 1쪽 요청 취소 후 제어 정리와 기존 2쪽 유지도 확인합니다. |
| `c2pa_association` | 공유 선택 handler로 작은 분리 서명 저장소와 명시적 원본을 선택하고 실제 평가·저장 작업을 실행합니다. GUI와 다시 읽은 정규 분석 결과 및 연결 영수증을 비교합니다. |
| `advanced_reports` | 공유 workflow로 `hide_paths`를 적용한 HTML·JSON을 내보내고 C2PA 분리 상태·근거 관찰값 ID·비식별화·합성 비밀 파일명 미노출을 확인합니다. |
| `batch_copies` | 공유 dispatcher로 10개 파일 작업을 생성하고 실제 처리 이벤트 후 안전 지점에서 취소합니다. 재개 상태를 확인한 뒤 같은 작업을 재개·다시 열어 완료 출력·영수증 전체와 원본 바이트를 확인합니다. |
| `relationship_index` | 내용이 같은 합성 파일 256개를 생성·해시하고 정규 레코드를 저장한 뒤 공유 관계 색인 handler를 실행합니다. 전체 256건 색인과 다음 페이지가 있는 200노드 표시를 구분해 확인합니다. |

관계 테스트 준비는 공개 읽기 전용 해시 함수와 저장소 API를 사용하며 파서 스캔 성공으로
표시하지 않습니다. 10k 관계 규모 측정은 별도 증빙입니다. HTML 보고서는 파일 구조와
상태를 검사하며 브라우저 레이아웃 검사로 주장하지 않습니다. PDF의 텍스트·코드·ToUnicode
검사는 글리프 모양이나 전체 페이지 배치의 시각적 정확성과 별개입니다. 네이티브 파일 선택
대화상자 조작, 픽셀 클릭, 접근성·수동 사용성 검사는 수행했다고 주장하지 않습니다.

PDF는 Rust에서 자체 생성하며 재배포 폰트를 넣지 않습니다.
`conformance/corpus/gui-c2pa-standalone.json`은 독립 확장 생성기에서 만든 프로젝트 합성
회귀 데이터입니다. 서명 키는 메모리에만 있었고 신뢰 정책을 선택하지 않으므로 인증서
신뢰는 `unknown_no_C2PA_trust_policy`여야 합니다. PNG는 기존 패키지 검증기의 합성
이미지 사본입니다. 고객 자료, 원격 다운로드, 실행 시 외부 PDF·이미지 도구가 필요하지
않습니다.

`desktop-workflows.json.advanced_acceptance`와 `desktop-advanced.json`에는 같은
최종 영수증 스냅샷을 저장합니다. 다섯 검사와 여섯 프레임을 모두 확인한 뒤에만
`complete`가 true입니다. 완료된 각 검사는 `status: "passed"`와 관측값·범위를 기록하고,
실패하면 이미 끝난 검사만 남습니다. 패키지 검증기는 영수증·HTML/JSON과 다음 프레임의
정확한 RGB PPM 바이트 수를 요구합니다.

* `desktop-advanced-pdf-page2.ppm`
* `desktop-advanced-c2pa.ppm`
* `desktop-advanced-report.ppm`
* `desktop-advanced-batch-cancelled.ppm`
* `desktop-advanced-batch-complete.ppm`
* `desktop-advanced-relationships.ppm`

영수증은 실제로 실행한 OS와 프로세스의 증빙입니다. 코드를 구현하거나 로컬 단위 검사를
통과한 것만으로 다른 OS의 설치 패키지 검사까지 완료한 것은 아닙니다. 최종 Windows·
macOS·Linux 패키지 검증 작업마다 각각 성공한 영수증과 렌더링 증빙이 필요합니다.
