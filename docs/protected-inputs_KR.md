# 사용자 암호를 사용한 입력 분석

[English](protected-inputs.md) | [한국어](protected-inputs_KR.md)

세션 암호는 지원하는 보호 파일의 메타데이터 분석에 사용합니다. 암호 복구·원본 변경·
권한 제거·작성자 인증 기능은 아닙니다. 기존 PDF 동작을 유지하며 다음 ZIP·Office
조합을 지원합니다.

| 입력 | 지원 암호화 조합 | 내부 결과를 내보내기 전 확인 |
|---|---|---|
| ZIP | 전통 ZipCrypto, stored·deflate | 암호 헤더·선언 크기·CRC32 확인; 암호학적 진위 인증은 아님 |
| ZIP | WinZip AE-1·AE-2, AES-128·AES-256, stored·deflate | 암호 확인값·HMAC-SHA1-80 확인; AE-1은 선언 CRC32도 확인하고 AE-2는 해당 버전의 CRC 규칙 적용 |
| 암호화 CFB 안의 DOCX·XLSX·PPTX | ECMA-376 Standard AES-128/SHA-1 | 암호 확인값·일반 복호화 패키지 검사; 패키지 암호학적 인증을 주장하지 않음 |
| 암호화 CFB 안의 DOCX·XLSX·PPTX | Agile AES-CBC AES-128/SHA-1·AES-256/SHA-512 | 암호 확인값·패키지 HMAC을 확인한 뒤 복호화 항목 게시 |
| PDF | 기존 qpdf 기반 세션 암호 지원 범위 | 기존 암호화·권한과 별도 서명 검증 의미 유지 |

공통 CLI 작업을 사용합니다.

```sh
metaxtract inspect protected.zip --input-password-stdin
metaxtract inspect protected.docx --input-password-stdin
metaxtract scan protected-folder --case investigation.mxcase --input-password-stdin
```

표준 입력으로 UTF-8 암호를 전달하며 마지막 줄바꿈 한 개를 제거합니다. 암호 인자나
환경 변수는 제공하지 않습니다. 파이프를 사용할 때는 안전한 표준 입력 제공 경로를
사용하세요. `--pdf-password-stdin`은 호환 별칭이며 두 별칭을 함께 지정하지 않습니다.
빈 값을 명시하면 빈 암호를 시도하므로 옵션 생략과 다릅니다. NUL이 있거나 16,384바이트를
넘는 암호는 거부합니다.

**스캔 대기열**에서 **PDF / ZIP / Office password (next scan roots only)**에 해당하는
체크박스를 켜고 숨김 입력란에 암호를 넣습니다. 체크박스로 빈 암호도 명시할 수 있습니다.
제출 시 암호를 소비하며, 적용 범위는 제출한 루트 입력 선택입니다. 중첩 입력이나 다음
대기 작업에 자동으로 넘기지 않습니다. 다른 보호 입력 작업에는 다시 입력하세요.

공통 `SessionSecret` API는 기존 `PdfPassword` 이름도 호환합니다. Rust 버퍼를 지울 수
있는 형식으로 관리하고 디버그 출력에는 값을 표시하지 않습니다. 암호는 일치하는 전용
worker의 익명 파이프에 길이와 함께 전달하며 JSON·제어 파일과 분리합니다. 인자·환경·
설정·케이스·캐시 키·보고서·영수증·작업 이력에 저장하지 않습니다. 암호를 사용한 작업은
메타데이터 캐시를 우회하고 체크포인트 재개·증분 재사용을 거부합니다. 새 스캔을 시작해
다시 입력해야 합니다. 사용자가 저장하도록 요청한 추출 메타데이터는 일반 케이스 데이터로
남으며 문서의 민감한 내용을 포함할 수 있습니다.

구조 파싱·KDF·복호화·무결성 검사·압축 해제는 격리 worker에서 처리합니다. 단계마다
시간을 새로 주지 않고 같은 작업 기한·재귀 누적 예산을 적용합니다. 복호화 패키지는
제한된 메모리에 있으며 원본 옆이나 영속 캐시에 평문 파일을 만들지 않습니다. KDF는
최대 1,000,000회로 제한하고 과대한 선언은 `CryptoWorkLimitExceeded`로 구분합니다.
읽기·할당·항목·해독 출력·시간 한도도 계속 적용합니다. 취소·시간 초과 시 실행 중인
worker를 종료·회수하며, worker가 없을 때 앱 내부에서 직접 실행하지 않습니다.

복호화 뒤에도 ZIP 경로·로컬/중앙 헤더·항목 크기·확장·CRC를 검사합니다. Office 평문은
기존 콘텐츠 유형·관계·패키지 파서로 분석합니다. 암호 없음, 미지원 방식, 구조 손상,
확인값·무결성 실패와 자원 한도를 근거가 허용하는 범위에서 구분합니다. 잘못된 암호와
손상된 확인값을 구별할 수 없다면 원인을 단정하지 않으며 검증되지 않은 내부 데이터를
정상 완료 결과로 게시하지 않습니다.

ZIP·Office 어댑터는 자체 C++ 형식 코드와 검토한 bundled qpdf native AES·SHA 제공자,
자체 SHA-1·HMAC·KDF를 사용합니다. 암묵적인 운영체제·libarchive 암호화 백엔드를 켜거나
Office·7z·Python·암호 서비스를 실행하지 않습니다. [의존성 정책](dependencies_KR.md)을
참고하세요. ZIP AES-192·기타 강한 암호화, 암호화 7z·RAR, 구형 Office RC4·XOR,
그 밖의 Office 알고리즘·인증서·IRM·암호 복구는 지원하지 않습니다. ODF·HWP 보호
지원 범위는 유지합니다.

[검증 자료](../conformance/corpus/protected-input-samples.json)는 생성한 ZIP 방식·키 길이·
버전 조합과 암호화 DOCX·XLSX·PPTX, 출처가 명시된 원본 Office 표본을 포함합니다.
생성 자료·상위 프로젝트 원본을 구분하며 정상·빈·미입력 암호, 잘못된 암호 또는 손상,
인증값 변조, 과대 KDF와 파서 예산을 검사합니다. Python 암호 라이브러리·Office 생성기는
검증 전용이며 제품의 실행 의존성이 아닙니다. 형식 근거는
[MS-OFFCRYPTO](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-offcrypto/)와
[WinZip AES](https://www.winzip.com/en/support/aes-encryption/)입니다.
