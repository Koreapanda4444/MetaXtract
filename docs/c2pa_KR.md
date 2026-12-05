# 오프라인 콘텐츠 자격 증명 평가

명령 예시는 소스 체크아웃에서 실행합니다. 배포 앱의 플랫폼별 CLI 실행 경로는
[패키지 안내](packaging_KR.md)를 참고하세요.

MetaXtract는 C2PA 원본 패킷을 추출하고 서명·주장 해시·자산 결합·인증서·이력 연결을
각각 평가합니다. 전체 C2PA 적합성, 작성자 신원, 이미지나 진술의 사실성을 입증하지
않습니다. 서명이 일치하더라도 인증서를 자동으로 신뢰하지 않습니다.

지원 범위는 [C2PA 2.3 공식 규격](https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html)의
§8.4 JUMBF 참조/해시, §§13–15 COSE/X.509, §15.11/§18.16 재료 참조,
§18.6 BMFF 해시, 부록 A.5 BMFF 저장 방식에 근거합니다. 2.3 전체 또는 후속 버전
전체를 구현했다는 의미는 아닙니다.

## 명시적 매니페스트·원본 선택

GUI의 콘텐츠 자격 증명 화면에서 `.c2pa` 파일과 원본 자산을 각각 선택할 수 있습니다.
지원 매니페스트가 내장된 JPEG, PNG, MP4, MOV, HEIF/HEIC, AVIF도 선택할 수 있습니다.
파일명·폴더·원격 주소를 이용해 원본을 자동 연결하지 않습니다.

기존의 쓰기 가능한 케이스에서는 다음 명령을 사용합니다.

```sh
cargo run -p metaxtract-cli --locked -- c2pa verify selected.c2pa --case investigation.mxcase --original original.bin
cargo run -p metaxtract-cli --locked -- c2pa verify signed.mp4 --case investigation.mxcase
```

원본을 선택하지 않은 분리 매니페스트는 서명과 주장 해시를 평가할 수 있어도 자산 결합은
`external_asset_required`입니다. 다른 원본을 선택하면 결합 실패를 별도로 표시하며,
일치하는 주장 서명을 결합 실패와 혼동하지 않습니다.

요청의 `max_wall_time_ms`는 스냅샷·해시·정책 읽기·네이티브 평가·마지막 원본 재확인이
공유하는 협력적 시간 예산입니다. 네이티브 단계에는 남은 시간만 전달하며 예산이 끝나면
평가 저장 전에 중단합니다. 시간 예산이 0이면 선택한 원본에 접근하기 전에 거부합니다.

선택한 파일은 읽기 전용으로 열고 비공개 임시 스냅샷을 만듭니다. SHA-256과 파일 식별값을
기록하고 저장 직전에 선택 경로를 다시 열어 해시·식별값을 재확인합니다. 파일이 바뀌거나
취소되면 평가 결과를 게시하지 않습니다. 스트리밍 복사·해시와 저장 전에 취소를 확인하며,
진행 중인 제한된 네이티브 파싱·암호 연산 단계는 먼저 끝날 수 있습니다. 원본에는 쓰지
않습니다. 완료된 평가는 새 케이스 스캔의 정규 관찰값·원본 설명자·연결 영수증으로 보존되며
GUI·CLI·보고서가 같은 `analysis::c2pa::extract` 결과를 사용합니다.

## 분리된 상태

| 필드 | 성공 상태가 뜻하는 범위 |
| --- | --- |
| `signature_integrity` | 지원 COSE 알고리즘/키로 원래 주장 바이트의 서명이 일치함 |
| `assertion_integrity` | 선언된 지원 주장 참조가 로컬에서 해소되고 원래 JUMBF 페이로드 해시가 일치함 |
| `content_binding` | 명시적으로 선택한 자산이 지원 하드 바인딩·제외 정책과 일치함 |
| `ingredient_integrity` | 지원하는 로컬 재료 매니페스트/서명 참조의 대상·해시가 일치함 |
| `provenance_integrity` | 지원하는 이전 로컬 매니페스트 연결과 참조 대상의 서명·주장·연결 검사가 일치함 |
| `certificate_trust` | 사용자가 지정한 앵커와 평가 시각으로 제한한 X.509 체인 평가 |
| `certificate_validity` | 체인 평가가 허용하는 범위에서 지정 시각의 인증서 유효기간 평가 |

`certificate_profile`, `certificate_revocation`, `timestamp_integrity`는 명시적으로
미검증입니다. 서명자가 기록한 재료 검증 결과는 선언으로 보존할 뿐 현재 검증 결과로
채택하지 않습니다. 원본 패킷, 알 수 없는 JUMBF 내용, 원본 범위, 근거 관찰값 ID도 유지합니다.
각 매니페스트에 활성/과거 구분, 상세 상태·사유, `validation_scope`를 저장합니다.
`asset_source`는 경로가 아닌 상태 코드이며 실제 선택 경로는 원본 설명자와 영수증에서
다룹니다. 어느 한 성공 상태도 전체 이력·서명자 신뢰를 뜻하지 않습니다.

## 명시적 인증서 정책

기본 C2PA 앵커, OS 신뢰 저장소 자동 사용, 내장 인증서의 앵커 승격, 평가 시각 자동 지정은
없습니다. 아래 세 옵션은 함께 지정해야 합니다.

```sh
cargo run -p metaxtract-cli --locked -- c2pa verify selected.c2pa --case investigation.mxcase --original original.bin \
  --trust-roots selected-anchors.pem --policy-id organization-review-v1 \
  --verification-time 1800000000
```

평가 시각은 사용자가 지정한 음이 아닌 Unix 초입니다. 서명 시각이나 신뢰된 타임스탬프가
아닙니다. PEM에는 인증서 블록만 허용하며 최대 64개 앵커, PEM 파일 4 MiB, DER 인증서당
64 KiB 한도를 적용합니다. 빈 OpenSSL 저장소에 선택한 앵커만 추가하고 엄격한 체인 검사와
루트 자체 서명 검사를 수행합니다. 정책 ID, 시각, 앵커 파일 해시, 서명 인증서 해시를
보존합니다. 내장 인증서는 자체 서명 여부와 무관하게 신뢰되지 않은 체인 후보입니다.

정책이 없으면 `unknown_no_C2PA_trust_policy`, 제한된 체인 검사가 성공하면
`chain_valid_for_explicit_anchors_at_evaluation_time`입니다. 후자는 전체 C2PA 인증서
프로파일·폐기·타임스탬프·신원·사실성 검증 성공을 뜻하지 않습니다. AIA·OCSP·원격
매니페스트·재료·주장을 자동 다운로드하지 않습니다.

## 저장 형식과 결합 지원 범위

| 형식 | 구현 범위 |
| --- | --- |
| JPEG | 연속·순서가 맞는 APP11 JUMBF 재조립과 정확한 저장 구간 제외 데이터 해시 |
| PNG | CRC를 확인한 `caBX` 패킷과 정확한 저장 구간 제외 데이터 해시 |
| 분리 `.c2pa` | JUMBF 추출과 명시적 원본 해시. 제외 구간은 없거나 원본에서 인식한 C2PA 저장 구간과 정확히 일치해야 함 |
| MP4/MOV/HEIF/HEIC/AVIF | 루트 C2PA UUID FullBox의 버전·플래그 0, `manifest` 목적, 보조 위치 필드, 제한된 JUMBF, 0 패딩 |
| BMFF 하드 바인딩 | `c2pa.hash.bmff.v2`/`.v3`의 단일 비-Merkle 해시, 루트 절대 위치, 필수 `/ftyp`·`/mfra`·UUID 바이트 조건이 있는 C2PA 제외만 지원 |

BMFF 결합은 규격의 `ftyp`·`mfra` 제외를 포함하므로 파일 전체 바이트의 단순 해시와
다릅니다. 포함한 루트 박스의 절대 위치를 해시하여 이동을 감지합니다. UUID 제외의 오프셋은
실제 32/64비트 박스 헤더에 맞춰 판단합니다. 다른 UUID 박스는 해시합니다. 미디어·임의
메타데이터 추가 제외, 중첩 XPath/FullBox/subset 정책, Merkle, 보조/update/original
저장 박스, 복수 저장소와 미지원 알고리즘은 미검증입니다. 구형 `c2pa.hash.bmff`는
지원 하드 바인딩으로 채택하지 않습니다.

지원 COSE 알고리즘은 ES256/384/512, PS256/384/512, Ed25519이며 키 종류·크기를
제한합니다. §14.5에 따라 정수 `33`과 구형 문자열 `x5chain`을 허용하고 정수 `33`에
우선권을 줍니다. 중복 헤더·CBOR 키, 미지원 critical 헤더, 후행 바이트, 과도한 깊이·크기,
모호한 참조는 성공으로 처리하지 않습니다.

재료 주장 v1/v2/v3의 로컬 `c2pa_manifest`, `activeManifest`, `claimSignature` 해시
참조를 이전 지원 매니페스트까지 검사합니다. 순환·앞쪽 참조·다른 매니페스트의 서명 연결·
누락 대상·후속 재료 버전·외부 URL에는 구체적 미지원/실패 사유를 남깁니다. 삭제/redaction,
압축/update/timestamp 매니페스트, 전체 action 의미, 원격 리소스는 지원 범위 밖입니다.
매니페스트가 복사되었다는 이유만으로 재료 자산 자체를 검증할 수 있는 것은 아닙니다.

## 회귀와 샘플 출처

기존 `native-c2pa.json`의 공식 C.jpg/CA.jpg 및 주장·서명·자산 변조 검사를 유지합니다.
`native-c2pa-expanded.json`에는 올바른/잘못된/미선택 원본, 정책 부재, 정상/만료/
손상/잘못된 앵커, 깨진 로컬 재료 참조, 합성 MP4/MOV/HEIF v3 정상·변조 결합을 추가했습니다.
네이티브 테스트는 예상 상태를 각각 검사하고 앱 테스트는 저장 후 동일 분석 결과, 원본 해시,
취소와 파일 변경 시 저장 방지를 확인합니다.

세 실제 미디어 캡처를 수정하지 않고 독립적으로 서명한 분리 v3 매니페스트로 연결하는
성공 회귀도 포함합니다. 원래 미디어에 새 서명을 삽입하거나 바이트를 변경하지 않습니다.

확장 코퍼스의 `video1.mp4`, `c.mov`, `sample1.heif`는
[c2pa-rs 6b5b653 리비전](https://github.com/contentauth/c2pa-rs/tree/6b5b65343232de3cc50a1ca4254c4a27bfcafb26/sdk/tests/fixtures)의
수정하지 않은 샘플이며 SHA-256과 Git blob ID를 기록합니다. 과거 MP4의 서명·주장·지원
재료 연결은 일치하지만 넓은 제외 정책은 미지원으로 표시합니다. MOV/HEIF에는 자격 증명이
없으므로 허위 검출을 막는 회귀입니다. Apache-2.0 라이선스·고지를
`conformance/licenses`에 보존합니다. 독립 합성 샘플은 업스트림 미디어·구현을 복사하지 않은 프로젝트 생성 회귀 데이터이며
서명 키는 메모리에서만 생성합니다. 합성 BMFF는 구조·해시 검사이며 재생 가능한 미디어가
아닙니다.

코퍼스 재생성에만 Python `cryptography`가 필요합니다. 일반 테스트와 실행 시 추출에는
필요하지 않습니다. 멤버·읽기·할당·항목·관찰값·깊이·시간 예산을 적용하며 자원 한도를
성공 판정으로 바꾸지 않습니다.
