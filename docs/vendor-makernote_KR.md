# MakerNote 해석 지원 범위

[English](vendor-makernote.md) | [한국어](vendor-makernote_KR.md)

일반 JPEG/TIFF 메타데이터 경로에서 확인된 제조사 필드를 해석한다. MakerNote 원문,
알 수 없는 태그와 지원 밖 값 형식을 보존한다. 해석값은 부모 태그 번호와 실제 원본
바이트/위치 또는 디코딩된 패킷 식별자를 유지한다.

| 제조사·구조 | 검증한 실제 자료 | 해석 범위 |
|---|---|---|
| Canon 헤더 없는 classic TIFF IFD, 외부 TIFF의 바이트 순서·오프셋 기준 | PowerShot S70, DIGITAL IXUS 400의 little-endian 기록 | 이미지 종류·펌웨어·파일 번호·소유자·모델 ID, 설정 배열의 화질·플래시·연사·초점·대비·채도·선명도·ISO 설정·측광·노출·렌즈 코드, 명시된 단위의 렌즈 초점거리 범위, 촬영 기록의 화이트밸런스 코드 |

| Sony `SONY DSC` 12바이트 헤더, TIFF 바이트 순서·오프셋 기준 | DSC-G1·DSLR-A450의 실제 APP1 캡처 | 화질·화이트밸런스·플래시 EV 유리수·초점·노출·매크로·흔들림 방지 코드, 색상 모드·색온도·렌즈 코드·손떨림 보정·다이내믹레인지 설정. 모델별 압축/암호화 블록은 원시 보존 |

| Fujifilm `FUJIFILM` 헤더, little-endian·노트 상대 오프셋, 버전 `0130` | FinePix Z33WP·FinePix6900ZOOM | 버전·일련번호(존재 시)·화질 문자열, 선명도·화이트밸런스·채도·플래시·매크로·초점·촬영·브래케팅·경고 코드와 플래시 EV 유리수. 미확인 버전은 전체 원시 보존 |

렌즈/모델 코드를 이름으로 추측하지 않는다. 일련번호와 렌즈명은 지원 태그의 값 형식과
개수가 일치하는 경우만 해석하며 모든 표본에 해당 선택 필드가 존재하는 것은 아니다.
모델별 CameraInfo·사용자 설정 등 미확인 블록은 원시 상태로 남긴다. Nikon·Apple과
LibRaw 경로는 유지한다. 제조사로 시간대를 추정하지 않는다.

설정 배열의 선언 바이트 수를 먼저 검증한다. 범위 밖 오프셋·잘린 테이블은 앞서 얻은
관측값을 남기고 손상 결과로 표시한다. 미지원 형식·배열은 원시 바이트와 진단을 남기며
정규화 값을 추정하지 않는다. Make는 태그 순서와 무관하게 확인하고, 중복 선언으로
제조사가 모호하면 분기를 선택하지 않는다. 미확인 중첩 포인터를 순회하지 않는다.

실제 JPEG·메타데이터 캡처와 합성 경계 자료는
`conformance/corpus/native-vendor-canon.json`·`native-vendor-sony.json`·`native-vendor-fujifilm.json`에 별도로 표시했다. 기존 conformance는
제품 FFI를 통해 재생하고 원본 위치와 바이트가 일치하는지 확인한다.
[표본 고지](../conformance/licenses/vendor-samples-NOTICE.md)에 출처·재배포 조건·형식
근거를 기록했다. 촬영 메타데이터 자체가 카메라 진위를 인증하지는 않는다.

## 정규화 키와 기존 기능 연결

기존 필드·검색·비교·보고서에서 `metadata.device_serial`, `metadata.lens_serial`,
`metadata.lens_model`, `metadata.owner`, `metadata.firmware`를 사용한다. 숫자형
Canon 일련번호도 정수 문자열을 손실 없이 유지한다. 표준 EXIF·MakerNote·LibRaw의
불일치는 근거가 연결된 별도 대안으로 남기며 임의로 덮어쓰지 않는다. 같은 파서 계열의
일치를 독립 검증으로 세지 않는다. LibRaw의 전체 이미지 정보는 직접 TIFF 관측값과
같은 의미 범위에서 비교하되 원래 `raw` 패킷 식별자는 관측값에 보존한다.

제조사별 설정은 `camera.canon.*`, `camera.sony.*`, `camera.fujifilm.*` 키로 제공한다.
미확인 코드는 정확한 정수로 남고 렌즈명으로 추측하지 않는다. 유리수는 정규화 키에서
분자/분모 문자열로 보존하며 원래 유리수 값·바이트에 연결한다. 확인된 Canon 고정 ISO
코드는 `camera.iso`에도 연결하지만 자동·표준 EXIF 참조 코드는 ISO를 만들지 않는다.
화이트밸런스 코드 0은 `camera.white_balance = auto`에도 연결한다. 다른 코드는
제조사별 코드로 남긴다. EXIF 촬영 시각의 원문·정밀도·미확정 시간대를 유지한다.

비식별화 사본은 소유자·일련번호와 원시 중복 태그·MakerNote 패킷의 인코딩 바이트를
제거한다. 원본 이미지 자체를 바꾸지 않는다. `vendor_metadata.rs`에서 저장 후 검색,
충돌 대안, 파서 계열 판정, 타임라인의 미확정 시간대, LibRaw 패킷 근거와 비식별화
후 재노출 방지를 확인한다.
