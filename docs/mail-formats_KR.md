# Outlook MSG와 MBOX

[English](mail-formats.md) | [한국어](mail-formats_KR.md)

`metaxtract inspect message.msg`와 일반 스캔은 bundled worker의 제한된 CFB
읽기 계층으로 MSG를 처리한다. 추출 레코드는 검색·필드 비교·CSV/JSONL·타임라인·
관계·보고서에 연결된다. Outlook이나 외부 메일 클라이언트를 실행하지 않으며
본문·첨부 실행과 외부 링크 접근도 하지 않는다.

## Outlook MSG

메일 지원 대상은 `IPM.Note`와 명시적인 하위 클래스다. 일정·연락처 등 다른 MSG
객체는 원시 속성을 유지하고 미지원 객체로 표시하며 메일로 분류하지 않는다.

CFB의 원본 스트림 조각·가상 스트림 식별자와 16바이트 MAPI 속성 레코드·플래그·
형식·알 수 없는 스트림을 보존한다. Unicode, 선언된 메시지/인터넷 코드페이지의
String8, 고정값, 고정·가변 다중값, named property의 GUID/LID/문자열 매핑을 읽는다.
제목·발신자·수신자·메시지 ID·전송 헤더·전송/배달 FILETIME·본문 선언·첨부 정보를
추출한다. 모르는 String8 코드페이지와 압축 RTF는 원시 상태로 유지하며 평문을
추측하지 않는다. HTML은 선언과 원문 바이트를 구분한다.

구형 작성기가 문자열 스트림 안에 NUL 종료자를 넣은 경우에는 실제 길이와 종료자가
정확히 맞을 때만 받아들이고 `legacy_terminated_stream`으로 기록한다. 다른 길이
불일치·스트림 누락·잘못된 문자 인코딩·길이 0 문자열은 부분 오류로 남긴다.
앞서 읽은 정상 필드와 반복·다중값·충돌 대안은 유지한다.

파일 첨부는 재귀 첨부 소스로 연결한다. embedded MSG는 원래 storage 안에서도
해석하고, 하위 스트림과 named map을 유지한 가상 독립 CFB로 만들어 재귀 분석한다.
embedded 속성 헤더를 최상위 헤더로 바꾸고 FAT·miniFAT·디렉터리 연결을 다시 쓴다.
재작성 바이트에는 가상 식별자를 사용하며 원본의 연속 위치를 꾸며 붙이지 않는다.
같은 첨부 이름도 storage 식별자로 구분한다. 이 제한된 writer는 ASCII CFB 이름과
최대 109개 FAT 섹터를 지원한다. 그 밖의 구조는 기존 관측값을 유지하고 구체적인
미지원 사유를 남긴다. 기존 항목·깊이·개별 크기·해제량·메모리·시간 한도를 따른다.

## MBOX 변형

| 입력 이름 | 해석 |
|---|---|
| `archive.mboxrd` | 명시적 mboxrd. 본문의 `>+From ` 행에서 `>` 하나 제거 |
| `archive.mboxo` | 명시적 mboxo. `>From `에서 하나 제거하고 `>>From `은 유지 |
| `archive.mbox` 또는 변형을 선언하지 않은 `From ` envelope | 변형 미확정. quoting을 보존하고 명시적 선택이 필요함을 표시 |

`metaxtract inspect archive.mboxrd`처럼 명시한 확장자를 쓰거나 같은 이름의 파일을
스캔한다. 원본이 일반 `.mbox`이면 그대로 보존하고 바이트가 같은 작업 사본에 `.mboxo` 또는
`.mboxrd` 이름을 붙여 검사하며 원본 해시를 기록한다. 공개 네이티브 파서 ID는 `email.mboxrd`와 `email.mboxo`이며 `email.mime`은
EML과 미확정 mailbox를 처리한다. 확장자는 사용자의 해석 선택이고 원래 작성기의
형식을 증명하는 근거가 아니다.

스캐너는 제한된 블록을 읽고 한 메시지 버퍼씩 처리한다. ctime 형태의 발신자
구분행과 메시지 경계를 검사한 뒤 기존 MIME 파서에 연결한다. 구분행이 아닌 본문의
`From ` 행은 그대로 유지한다. envelope/메시지의 실제 원본 범위·순번·안정적인
가상 소스 ID를 보존하고 quoting 해제 바이트는 가상 소스로 기록한다. 마지막 행
미종결·뒤쪽 메시지 손상·자원 한도가 생겨도 이전 결과와 미완료 범위를 구분한다.
`Content-Length`가 있는 mboxcl/mboxcl2 가능성은 식별해 거부하며 확정된 mboxo/rd로
오인하지 않는다.

제목·발신자·수신자·메시지 ID는 `email.*` claim key로 검색할 수 있다. 숫자 시간대의
RFC 5322 날짜와 MSG FILETIME은 타임라인에 연결하고 `-0000`은 미확인 시간대로
남긴다. 같은 Message-ID는 공유 메타데이터 관계이며 같은 파일·작성자를 확정하지
않는다.

## 검증 자료

`conformance/corpus/native-msg-mbox.json`은 독립적으로 직렬화한 CFB/MAPI·mboxo/rd
경계 자료와 Apache POI의 실제 MSG, Apache James Mime4j의 5개 메시지 RLUG mailbox를
포함한다. 원본 URL·고정 revision·Git blob·SHA-256·Apache 라이선스와 고지를 함께
보존한다. POI 자체 테스트의 제목·본문·embedded MSG 기대값과 독립적인 Python
mailbox 읽기로 대표 기대값을 확인한다. 모든 Outlook 작성기·mailbox 변형을
지원한다는 의미는 아니다. 실제 자료의 잘못된 길이 0 문자열이나 미지원 본문
코드페이지는 부분 상태를 유지한다.

형식 근거와 정확한 revision은 [영문 문서](mail-formats.md)의 링크와 표본 기록을
참고한다.
