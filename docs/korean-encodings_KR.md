# 한글 문자 인코딩 해석

C++ 공통 문자 디코더는 기존 UTF-8·UTF-16·ASCII·ISO-8859-1·Windows-1252와
함께 검토한 Microsoft CP949 전체 매핑 및 엄격한 EUC-KR을 지원합니다.
RFC2047 이메일 헤더, MIME 텍스트 본문, RFC2231 확장 첨부파일명과 OLE
속성집합 문자열·사전 이름이 같은 디코더를 사용합니다. 상수 매핑을 프로그램에
포함하므로 Windows·macOS·Linux에서 로캘, iconv, OS 코드페이지와 외부 실행
프로그램에 의존하지 않습니다.

## 별칭과 범위

ASCII 대소문자를 구분하지 않고 앞뒤 ASCII 공백을 제거하며 밑줄은 하이픈으로
정규화합니다. 실제 선언값은 별도 증거로 보존합니다.

| 해석 방식 | 한글 인코딩 별칭 |
| --- | --- |
| CP949 / 통합형 한글 코드 | `949`, `cp949`, `windows-949`, `windows949`, `x-windows-949`, `ms949`, `ms_949`, `uhc`, `ks_c_5601-1987`, `ks_c_5601-1989`, `ks_c_5601`, `ksc_5601`, `ksc5601`, `ksc5601-1987`, `csKSC56011987`, `iso-ir-149`, `korean` |
| 엄격한 EUC-KR | `EUC-KR`, `euc_kr`, `euckr`, `csEUCKR`, `51949`, `cp51949` |

Microsoft가 숫자 코드페이지 949에 붙인 `ks_c_5601-1987` 명칭은 이메일에서도
동일하게 CP949로 처리합니다. 명시적인 EUC-KR 선언에는 ASCII와 두 바이트가
모두 A1–FE 범위인 할당된 문자만 허용하며 CP949 확장은 오류로 처리합니다.
이는 EUC-KR 명칭에 UHC 확장까지 허용하는 WHATWG 웹 디코더와 의도적으로
다릅니다. 다른 인코딩으로 재시도하거나 대체문자를 삽입하거나 유니코드를
정규화하거나 문자셋을 추측하지 않습니다. IBM-949·조합형 Johab·ISO-2022-KR,
검토한 표에 없는 사용자 정의 문자와 8바이트 한글 조합 확장은 지원하지 않습니다.
A4D4는 원본 표에 따라 U+3164로 직접 해석합니다.

## 증거와 실패 상태

이메일 원본 헤더·전송 인코딩 본문·전송 해제 바이트와 OLE 원본 속성을 보존합니다.
인코딩 단어는 `encoded_word_charset`·`encoded_word_payload`·
`encoded_word_encoding`·`encoded_word_decode_status`, RFC2231 이름은 같은
역할의 `parameter_*` 필드를 추가합니다. 본문은 `body_charset`·`body_payload`·
`body_encoding`·`body_decode_status`를 보존하고 성공한 문자열을 `body_text`로
제공합니다. OLE는 종결 NUL을 포함한 `<속성>_bytes`, `<속성>_code_page`,
`<속성>_encoding`, `<속성>_decode_status`를 `declared_code_page`·
`raw_property`와 함께 보존합니다. 성공한 `title`·`author` 등의 기존 이름은
그대로 유지됩니다.

상태는 `complete`(성공), `invalid`(잘못된/미할당 바이트), `truncated`(끝에서
끊긴 문자), `unsupported`(미지원 문자셋)를 구분합니다. 지원 인코딩 해석이
실패하면 `<접두사>_error_offset`이 해제된 텍스트 바이트에서 첫 실패 문자의
시작 위치를 나타냅니다. 마지막 선행 바이트만 있으면 `truncated`, 잘못된
선행/후행 바이트나 미할당 쌍이면 `invalid`입니다. OLE 문자열의 종결 NUL은
해석 전에 분리하여 끝에서 끊긴 이중바이트 문자를 숨기지 않습니다. 오류가 난
문자열의 일부를 정상 결과로 내보내지 않습니다. `invalid`·`truncated`는 기존
`MalformedData`, 미지원 문자셋은 `UnsupportedParser` 결과를 사용합니다.
원본과 독립적으로 정상 해석한 다른 필드는 유지하며 공개 파서 상태 코드는
추가하지 않습니다. Base64·퍼센트 이스케이프 등 전송 문법 오류는 기존 MIME
진단과 원본 헤더/본문을 유지합니다.

## 출처·재배포 조건·검증

[Unicode/Microsoft CP949 표 2.01](https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WINDOWS/CP949.TXT)
전체를 SHA-256으로 고정하여 `native/metaxtract-extract/data`에 보관합니다.
[Unicode License V3](../native/metaxtract-extract/data/UNICODE-LICENSE.txt)는
저작권·허가 고지 동봉을 조건으로 재배포를 허용합니다. 원본·생성 표와 설치
배포의 고지를 함께 보존해야 합니다. 자세한 내용은
[출처 기록](../native/metaxtract-extract/data/README.md)을 참조하세요.
매핑 생성은 개발 중 오프라인 작업이며 빌드는 저장소에 포함된 표를 사용합니다.

[영문 문서의 명령](korean-encodings.md#source-license-and-checks)으로 작은
독립 검증 드라이버를 빌드하고 `conformance/korean.py --driver 경로`를
실행합니다. 각 한글 모드의 65,536개 두 바이트 조합 전체, 단일 바이트 전체,
빈 입력, 별칭, UTF·서유럽 문자 보존과 오류 구분을 포함한 131,618개 벡터를
검증합니다. 독립적으로 구성한 MIME/OLEPS 사례 34개는 한글 작성자·제목·본문·
첨부명, CP949 확장 한글, 한자·유로, Q/B 단어, RFC2231 연속 구간을 가로지르는
이중바이트 문자, 잘못된/미할당/끊긴/미지원 자료와 다른 정상 속성의 보존을
검증합니다. `native-korean.json`의 CFB 래퍼는 기존 통합 네이티브 검증기에도
자동 포함됩니다. 독립 검증은 속성집합 패킷을, 통합 검증은 CFB 컨테이너까지
검사합니다. 릴리스 및 3개 OS 검증은 이 검사와 별도입니다.

근거: [Microsoft 코드페이지](https://learn.microsoft.com/en-us/windows/win32/intl/code-page-identifiers),
[IANA 문자셋](https://www.iana.org/assignments/character-sets/character-sets.xhtml),
[Oracle 한글 코드셋](https://docs.oracle.com/cd/E88353_01/html/E37853/iconv-ko-7.html),
[WHATWG 한글 디코더](https://encoding.spec.whatwg.org/#euc-kr-decoder).
