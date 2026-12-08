# 정적 HEIC·HEIF·AVIF 정제 사본

이미지 정제 명령은 로컬 `hvc1` HEVC·`av01` AV1 이미지와 로컬 타일을 참조하는
`grid` 이미지를 지원합니다. JPEG·PNG·WebP와 같은 버전 1 정책을 사용하며
위치·식별 정보·날짜·전체 정제를 선택할 수 있습니다. EXIF와 XMP를 함께
처리하므로 EXIF GPS를 제거하면서 지원하는 XMP GPS를 남기지 않습니다.
선택하지 않은 메타데이터는 유지합니다. 전체 정제는 렌더링에 필요한
지원 EXIF 필드만 유지하고 XMP 항목을 제거합니다.

```sh
metaxtract sanitize photo.heic photo-location-removed.heic --image-remove location
metaxtract sanitize picture.avif picture-clean.avif --image-remove all
metaxtract sanitize photo.heic unused.heic --image-remove location --preview
```

미리보기는 동일한 격리 변환과 일반 파서 재검증을 실행하고 출력 파일을
게시하지 않은 채 영수증을 반환합니다. 출력 경로에는 기존 파일이 없어야
합니다. 영수증에는 정책 버전, 관측한 제거·유지 필드, 원본·출력 해시,
보호 렌더링 데이터 해시와 검증 범위가 포함됩니다.

변환 모델은 항목 정보, 위치, 순서가 있는 속성 연결과 essential 비트,
주 이미지, 지원하는 전체 참조 목록을 유지합니다. 명시적 크기를 가진
로컬 `iloc` construction method 0·1, `idat`, 다중 extent를 지원합니다.
출력은 새 `mdat` 안의 64비트 명시적 extent를 사용합니다. 유지할 항목의
데이터만 새로 배치하므로 기존 `mdat`·`idat`에 삭제한 데이터가 잔존하지
않습니다. 이미지의 extent 순서와 압축 바이트를 유지하며 재인코딩하지 않습니다.

그리드 `dimg`, 썸네일 `thmb`, 표준 HEIF·AVIF alpha/depth 보조 이미지의
`auxl`, `prem` 관계를 지원합니다. 삭제한 메타데이터의 `cdsc` 참조는
함께 제거합니다. 코덱 설정, `ispe`, `pixi`, ICC/nclx `colr`, `irot`,
`imir`, `clap`, `pasp` 및 지원 HDR 색상 속성은 원문·인덱스·연결 순서·
essential 비트를 유지합니다. 주 이미지 외 썸네일과 보조 이미지의 압축
데이터도 보호합니다. 출력 재파싱 후 보호 그래프·데이터 해시를 대조하고,
정제 정책을 다시 적용했을 때 변화가 없는지 확인합니다. 앱은 일반 파서로
후보를 독립 재추출하고 원본을 다시 확인한 뒤 원자적으로 게시합니다.

암호화·외부 참조, method 2, 길이 미지정 extent, 다른 항목과 겹치는
메타데이터, 미지원 파생 이미지·essential 속성·참조, 이미지 시퀀스와
오프셋 안전성을 확인할 수 없는 박스는 거부합니다. 전체 렌더링 의미를
검증하지 못하는 gain map·tone map은 삭제하거나 평탄화하지 않고 입력을
거부합니다. HEIF의 인증 UUID/JUMBF 컨테이너는 현재 정제 대상에서 거부합니다.
알려진 메타데이터의 제거가 픽셀 내용, 압축 이미지 내부 설명, ICC 원문,
항목 이름 또는 미해석 비필수 속성까지 익명화한다는 의미는 아닙니다.

보존된 [검증 자료](../conformance/corpus/heif-sanitize-samples.json)는 직접
생성한 실제 압축 HEIC·AVIF 12개입니다. 단일 이미지, 그리드, 다중 extent,
`idat`, 반투명 alpha, depth, 썸네일, 회전, ICC/nclx를 포함합니다.
카메라 실촬영 자료와는 구분합니다. [독립 검사기](../conformance/heif_sanitize.py)는
보호 그래프·압축 데이터의 정확한 일치, 실제 제거와 비선택 필드 유지를
검사하며, 검증 전용 libheif를 사용하면 전후 RGBA 픽셀도 비교합니다.

```sh
python conformance/heif_sanitize.py --metaxtract target/debug/metaxtract --decode
```

libheif는 검증 전용이며 제품의 실행 의존성이 아닙니다. 기본 네이티브
적합성 검사에는 정상 복사와 손상·미지원 입력 거부 자료도 포함됩니다.
구조 모델은 [AVIF 규격](https://aomediacodec.github.io/av1-avif/v1.2.0.html)과
그 HEIF·ISOBMFF 참조를 따릅니다. 지원 범위는 위 구조로 한정하며 모든
HEIF·AVIF·HDR 구조에 대한 완전한 적합성을 주장하지 않습니다.
