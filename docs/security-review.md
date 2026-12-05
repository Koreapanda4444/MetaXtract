# Distribution dependency review / 배포 의존성 검토

Review snapshot / 검토 기준: RustSec `7720381ba9643c278c87f0a39c94c5e129d1522d`, cargo-audit 0.23.0.
The CI audit tool archive is SHA-256 pinned. The original advisory database is not modified.
CI의 검사 도구 압축본은 SHA-256으로 고정하며 원본 보안 권고 DB는 수정하지 않습니다.

| Advisory / 권고 | Distribution action / 배포 조치 |
|---|---|
| RUSTSEC-2026-0459 | rusqlite 0.41.0 / libsqlite3-sys 0.39.1 bundles fixed SQLite 3.54.1; Rust 1.89.0 is required. / 수정 SQLite 3.54.1을 동봉하며 Rust 1.89.0을 사용합니다. |
| RUSTSEC-2026-0367, 0368, 0369, 0429, 0545, 0548 | zip 9.0.5 includes the extraction/authentication fixes. Manual bounded entry handling remains in place. / 추출·인증 수정 버전으로 갱신하고 기존 제한적 항목 처리를 유지합니다. |
| RUSTSEC-2026-0592 | url 2.5.9 fixes nested blob origin recursion. / 중첩 blob origin 재귀 수정 버전을 사용합니다. |
| RUSTSEC-2026-0486 | rustix 1.1.6 fixes zero-length extended-attribute buffers. / 길이 0 확장 속성 버퍼 수정을 적용합니다. |
| RUSTSEC-2026-0620 | Not affected in supported builds: the configured curve25519 **serial** backend excludes the affected AVX-512 implementation. / 지원 빌드는 **serial** 백엔드를 강제해 해당 AVX-512 구현을 제외합니다. |

The curve25519 exception is scoped to the checked build configuration; it is not a general declaration that
curve25519-dalek 4.1.3 is fixed. CI refuses a missing serial-backend configuration, any other vulnerability,
or an unresolved unsoundness warning. Retain the configuration when rebuilding corresponding sources.
The report retains every original finding and records the reviewed exception separately.

curve25519 예외는 검사한 빌드 설정에만 적용하며 4.1.3 자체가 수정되었다는 의미가 아닙니다.
CI는 serial 설정 누락·그 밖의 취약점·해결하지 않은 비건전성 경고를 거부합니다.
대응 소스를 재빌드할 때도 이 설정을 유지하세요. 보고서는 원본 탐지 내용을 보존하고 검토 예외를 별도로 기록합니다.

Maintenance warnings remain for transitive rustls-pemfile 2.2.0, ttf-parser 0.25.1, zbus_names 4.3.5,
zvariant 5.15.1 and zvariant_derive 5.15.1. These are maintenance notices, not the fixed vulnerability
findings above. Replacing their GUI/portal dependency families is deferred to avoid a feature redesign in
this finalization release. Previously yanked async-executor, clipboard-win and pin-project-lite versions
are replaced by available compatible releases. CI retains the exact audit report as `dependency-audit`.

전이 의존성 rustls-pemfile 2.2.0·ttf-parser 0.25.1·zbus_names 4.3.5·zvariant 5.15.1·zvariant_derive 5.15.1의
유지보수 중단 경고는 남아 있습니다. 위에서 수정한 취약점과 구분하며, 최종 마감에서 GUI·포털 의존성군
전체를 재설계하지 않도록 대체는 후속 작업으로 남깁니다. 철회된 async-executor·clipboard-win·pin-project-lite
버전은 사용 가능한 호환 버전으로 교체했습니다. CI의 `dependency-audit` 산출물에 정확한 보고서를 보존합니다.
