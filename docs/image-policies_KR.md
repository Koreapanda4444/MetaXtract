# 이미지 메타데이터 정제 사본

원본은 보존하고 이미 존재하는 출력 파일은 덮어쓰지 않습니다. 격리된 bundled worker가 변환한 뒤 일반 추출기로 원본과 후보 사본을 다시 분석합니다. 보호할 렌더링 정보, 원본 신원·해시를 확인한 후보만 게시합니다.

이미지 정책 버전 1은 문서 속성 선택과 별개입니다. 새 이미지 정책 필드가 없는 기존 배치 작업은 이전의 렌더링 외 메타데이터 전체 제거 의미를 유지합니다. 새 작업은 정책 버전·선택 비트·서명 무효화 동의를 저장하므로 일시정지, 재열기, 재시도에도 선택이 유지됩니다.

| 그룹 | 비트 | 제거를 검증하는 범위 |
|---|---:|---|
| `location` | 1 | EXIF GPS 디렉터리·실제 값, 지원하는 GPS XMP 속성, IPTC 도시·상세 위치·주/도·국가/코드 및 대응 XMP |
| `identity` | 2 | 지원하는 EXIF 작성자·저작권·소유자·장치/렌즈 일련번호, XMP 작성자·연락처·일련번호, IPTC 작성자·연락처 |
| `dates` | 4 | 지원하는 EXIF 생성·수정·촬영·디지털화 날짜, 오프셋·소수초·GPS 날짜/시간, XMP·IPTC 날짜/시간, PNG 시각·표준 날짜 키워드 |
| `all` | 8 | 기존 전체 정제와 동일하게 지원하는 렌더링 정보 외 메타데이터 제거 |

선택 그룹은 쉼표로 조합하며 `all`은 단독 사용합니다. 미해석 메타데이터는 선택 제거 검증 범위 밖입니다. 화면에 보이는 내용, 비선택 필드, 색상 프로필과 미해석 패킷에는 정보가 남을 수 있습니다.

```sh
metaxtract sanitize original.jpg location-removed.jpg --image-remove location --preview
metaxtract sanitize original.jpg location-removed.jpg --image-remove location
metaxtract sanitize original.png identity-date-removed.png --image-remove identity,dates
metaxtract sanitize original.webp clean.webp --image-remove all
metaxtract sanitize-batch create image-job copies photo1.jpg photo2.png --image-remove location
metaxtract sanitize-batch run image-job
metaxtract sanitize-batch resume image-job
```

`--preview`는 별도의 임시 디렉터리에서 실제 변환과 일반 추출기 재검증을 수행해 변경·유지 필드, 정책, 원본 해시와 경고를 반환합니다. 지정한 출력 파일은 만들지 않습니다. GUI의 정제 사본 화면에서 이미지 그룹과 메타데이터 변경 미리보기를 선택할 수 있습니다. 배치 화면에도 같은 그룹이 있습니다.

JPEG·PNG·WebP의 압축 영상 데이터, 방향, 색상/ICC, 해상도와 지원하는 애니메이션·프레임 지연을 보존합니다. TIFF 디렉터리를 제자리에서 정리하고 비선택 외부 값의 오프셋을 유지하며 삭제 대상 바이트는 덮어씁니다. 위치 제거에서는 지원하는 MakerNote 오프셋이 유지됩니다. MakerNote가 있는 식별 정보/날짜 제거는 내부 값을 검증할 수 없어 거부합니다. 삭제·유지 범위가 겹치는 TIFF, 미지원 TIFF 형식, TIFF 내부 XMP/IPTC/Photoshop, JPEG 확장 XMP와 미확인 APP13 형식도 안전한 보존·제거를 확인할 수 없으면 구체적 이유로 거부합니다. 선택 정제 중 무관한 미해석 패킷을 몰래 삭제하지 않습니다.

영수증에는 정책 버전·비트, 원본/출력 해시, 보호 렌더링 다이제스트, 일반 추출기의 전후 변경·유지 필드, 미확인 범위와 서명 경고가 들어갑니다. 서명이 무효화되는 사본에는 `--allow-signature-invalidation`을 명시해야 하며 배치 작업은 이 동의를 보존합니다. 렌더링 다이제스트 일치는 보호할 압축 데이터와 렌더링 선언의 보존 근거입니다. 사진의 진위나 화면 내용의 익명성을 뜻하지 않습니다.

HEIC/HEIF·AVIF는 별도의 제한된 아이템 그래프 재배치기를 사용합니다. 지원하지 않는 렌더링 관계는 재인코딩·평탄화로 넘기지 않고 거부합니다.

문서의 `--remove author,title,description,dates,custom,application` 의미는 이전과 같습니다. 이미지 그룹은 `--image-remove`로 지정합니다.
