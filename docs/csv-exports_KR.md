# 사용자 지정 CSV 내보내기

[English](csv-exports.md) | [한국어](csv-exports_KR.md)

**내보내기·도구 → 내보내기 → CSV**에서 **CSV 열 직접 선택**을 켭니다.
파일 정보, 정규화 키, 정확한 namespace/name의 원시 태그를 추가할 수 있습니다.
열 이름과 순서를 바꾸고 자료형 JSON 또는 문자열 배열 표현을 선택합니다.
**5행 미리보기**에는 현재 범위와 비식별화 설정이 적용됩니다. 미리보기의
표시 생략과 관계없이 내보내기는 일치하는 전체 레코드를 페이지로 읽고
레코드당 한 행을 작성합니다.

**열 저장/열 불러오기**로 CLI와 같은 버전 관리 JSON을 주고받습니다.
저장할 때는 새 파일 경로를 사용합니다. **저장한 프리셋**에도 열 설정과
필터·범위·비식별화 설정이 함께 보관됩니다. 열 설정이 없는 기존 프리셋은
기존 고정 열 CSV 동작을 유지합니다.

```sh
metaxtract export CASE SCAN photo.csv --format csv --columns docs/examples/csv-photo-columns.json
metaxtract export CASE SCAN document.csv --format csv --columns docs/examples/csv-document-columns.json
metaxtract redact CASE SCAN private.csv --format csv --columns columns.json --profile privacy.json
```

[사진용](examples/csv-photo-columns.json)과 [문서용](examples/csv-document-columns.json)
예시에서 필요한 키를 수정할 수 있습니다. 원시 태그는 대소문자를 구분하므로
필드 상세 화면의 namespace와 name을 그대로 사용합니다. 없는 필드는 `missing`이므로
서로 다른 형식에도 같은 열 구성을 사용할 수 있습니다. 열 이름은 중복할 수 없고,
알 수 없는 버전·잘못된 키·256개를 초과한 열은 작성 전에 거부합니다.

사용자 지정 셀은 `state`와 `values`를 가진 JSON입니다. 상태는 `present`(존재),
`missing`(누락), `null`(명시적 null), `conflict`(충돌), `unresolved`(미해결),
`redacted`(가림)로 구분합니다. 일치하는 모든 claim과 observation을 ID 순으로
저장합니다. 자료형 JSON은 자료형·claim 결정 상태·원시/해석 값·단위·출처 ID를
보존합니다. 날짜는 원문·정밀도·소수초·명시된 UTC 오프셋을 유지합니다.
문자열 배열도 같은 상태를 유지하고 개별 전체 값을 문자열로 바꾸며, 첫 값만
축약하지 않습니다. 파일 크기와 파일시스템 시각은 십진 문자열로 감싸고,
스키마 정수는 부동소수점으로 바꾸지 않고 정확한 십진 숫자로 직렬화합니다.

원시 열을 포함한 모든 열은 비식별화된 파생 레코드에서 값을 선택합니다.
영향받은 필드는 `redacted`로 표시하고 안전한 마스크나 경로 별칭은 남을 수 있습니다.
원래 없는 필드는 `missing`으로 유지합니다. 원본 레코드와 파일은 수정하지 않습니다.

CSV 인용부호·따옴표 이중화와 수식형 열 이름 방어를 적용하고, 메타데이터 수식은
셀 내부 JSON 문자열로 보존합니다. CSV 인용만으로 스프레드시트의 자동 형변환을
막는 것은 아니므로 정수 자릿수가 중요하면 셀을 텍스트로 가져옵니다.
`--columns` 없는 기존 CSV와 JSONL 형식은 유지됩니다.

기존 무결성 확인·케이스 변경 감지·원자적 게시·덮어쓰기 방지·출력 예산·SHA-256
영수증을 그대로 사용합니다. 공통 앱 요청은 케이스 수정 번호를 고정하고
게시 직전에 다시 확인합니다. 범위 오류·케이스 변경·한도·기존 출력 때문에 실패하면
부분 CSV를 새로 게시하지 않습니다.
