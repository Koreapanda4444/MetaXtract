# 조사 보고서의 고급 검증

[English](advanced-verification.md) | [한국어](advanced-verification_KR.md)

명령 예시는 소스 체크아웃에서 실행합니다. 배포 앱의 플랫폼별 CLI 실행 경로는
[패키지 안내](packaging_KR.md)를 참고하세요.

조사 보고서는 PDF 서명, C2PA, PDF 내부 리비전을 전용 요약으로 제공합니다. 데스크톱 화면·`analyze` 명령·HTML·JSON 보고서는 같은 분석 함수와 검증 상태 코드를 사용합니다. 보관된 근거를 요약하며, 원본이 없는 상태에서 보고서를 만든다고 암호학적 검증을 다시 수행하지는 않습니다.

```text
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view signatures
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view revisions
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view c2pa
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view verification
cargo run -p metaxtract-cli --locked -- report CASE SCAN report.html --format html --language en
cargo run -p metaxtract-cli --locked -- report CASE SCAN report.json --format json --language ko --profile privacy.json
```

`--query`·`--order`로 현재 검색 범위를 지정합니다. 데스크톱에서는 선택한 레코드도 사용할 수 있습니다. 보고서는 선택 범위·케이스 리비전·감사 기준점을 기록하며, 수집 도중 케이스가 바뀌면 생성을 거부합니다. `--language en|ko|bilingual`은 표시 언어를 바꾸고 검증 상태 코드는 유지합니다. 데스크톱 보고서 양식도 같은 세 언어 선택을 제공합니다.

| 근거 | 구분해서 제공하는 결과 |
|---|---|
| PDF 서명 | CMS 무결성, 선언된 서명 범위, 확인 가능한 정확한 리비전 경계, 서명 범위 밖 바이트, 명시적 인증서 경로 평가·시점, 폐기·타임스탬프 검증 범위 |
| C2PA | 서명·assertion 해시·원본 내용 결합·명시적 인증서 정책·재료·출처 참조, 정책 ID·평가 시점과 프로필·폐기·타임스탬프의 미검증 범위 |
| PDF 리비전 | 검증한 xref/Prev 상태, 현재·과거 메타데이터와 지원 첨부, 객체 식별자·오프셋·근거 관찰값, 일부만 확인하거나 확인하지 못한 스냅샷 |

서명이 유효해도 인증서 신뢰나 문서 내용의 진실성을 뜻하지 않습니다. 인증서 경로가 유효하다는 결과는 지정한 신뢰 앵커와 평가 시점에 한정됩니다. 서명 범위 뒤 바이트는 선언 범위 밖의 데이터를 뜻하며 편집자나 편집 시각을 확정하지 않습니다. 정확히 파싱한 유일한 경계가 일치할 때만 적용 리비전을 연결하며, 가까운 경계나 확인하지 못한 경계는 미검증으로 남습니다.

HTML은 상태 표와 구조화한 상세 내용을 제공하고 레코드의 원시 메타데이터·관찰값 ID로 연결합니다. JSON도 같은 `advanced_verification` 결과를 담습니다. 알 수 없음·충돌·미지원·실패·비식별화로 감춘 근거를 검증 성공으로 바꾸지 않습니다.

## 비식별화한 보고서

보고서는 프로필을 먼저 적용한 다음 고급 요약을 만듭니다. 경로 별칭, 제거한 네임스페이스·필드, 인코딩 원문 제거, 인증서 신원 제거, 암호학적 지문 생략을 새 섹션에도 적용합니다. PDF 과거 Info 필드에는 논리적인 `pdf.info` 네임스페이스와 필드명 규칙을 적용하며, 개인정보가 섞일 수 있는 과거 XMP 패킷도 개인정보 제거 시 감춥니다. 비식별화한 과거 스냅샷은 일부 상태이므로 이를 근거로 메타데이터 삭제나 감춘 변경을 확정하지 않습니다. 원래 케이스와 원본 파일은 변경하지 않습니다.

공유 전 프로필과 남은 메타데이터를 확인하세요. 문서에 보이는 내용, 선택하지 않은 메타데이터, 사용자가 작성한 보고서 문구에는 개인정보가 있을 수 있습니다. 필터·비식별화 보고서는 파생 자료이며 원본 증거를 자동으로 내보내지 않습니다.
