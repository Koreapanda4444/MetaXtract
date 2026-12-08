# 독립 실행 패키지

[English](packaging.md) | [한국어](packaging_KR.md)

Rust 데스크톱·CLI·내부 파서 프로세스와 LibRaw·TagLib·검토한 FFmpeg 공유 라이브러리
5개를 함께 제공합니다. 나머지 추출 라이브러리는 실행 파일에 연결합니다. 실행할 때
Python·Rust·CMake·ExifTool·ffprobe나 시스템에 별도로 설치한 메타데이터 라이브러리가
필요하지 않습니다. 압축을 푼 폴더 전체를 함께 유지하세요.

## 실행

| 플랫폼 | 데스크톱 | CLI |
|---|---|---|
| Windows x64 | `MetaXtract.exe` | `.\MetaXtract.exe --cli --help` |
| Linux x64 | `./MetaXtract` | `./MetaXtract --cli --help` |
| macOS, 패키지의 아키텍처 | `MetaXtract.app` | `MetaXtract.app/Contents/MacOS/metaxtract --help` |

새 사용자 소유 폴더에 압축을 푼 뒤 데스크톱을 실행하세요. Windows 10 이상용 패키지는 MSVC의
앱 로컬 릴리스 런타임도 포함합니다. 데스크톱에는 OpenGL 2.0 이상을 지원하는 그래픽
드라이버도 필요합니다. Linux는 운영체제의 glibc·C++ 런타임과 데스크톱
그래픽 기능을 사용합니다. `package.json`에 필요한 최소 glibc와 연결한 OS 라이브러리를
기록하고 C++ ABI 요구 사항도 포함합니다. 이전 배포판이나 다른 CPU에서의 호환성을
보장하지는 않습니다. macOS 번들도 필요한 최소 OS 버전을 기록합니다. Linux에는
정상적인 X11·Wayland 그래픽 환경과 한국어 표시용 글꼴이 필요합니다. macOS는 시스템
프레임워크를 사용합니다. 자격 정보가 없으면 macOS 패키지는 임시 서명을 사용하며 공증하지 않습니다.
릴리스의 실제 서명 상태 보고서를 확인하세요. Gatekeeper가 차단하면 운영체제의 명시적인 열기 기능을 사용하세요.

전용 파서는 CLI·GUI 실행 파일 옆에 있어야 합니다. Unix는 상대 실행 경로로 포함한
라이브러리를 찾고 Windows는 실행 파일 옆의 DLL을 사용합니다. 분석 엔진을 위한
환경 변수나 전역 라이브러리 설치는 필요하지 않습니다.

케이스·스캔/목록/감시/캐시 sidecar·일괄 작업 폴더·내보내기 결과·증거 파일은 앱 폴더 밖에
저장하세요.
패키지를 교체하기 전에는 앱과 스캔을 모두 종료합니다. 새 패키지는 별도 폴더에 풀어
체크섬을 확인하고 기존 케이스의 사본을 열어 검증한 뒤 교체하세요. 확인이 끝날 때까지
이전 폴더를 유지합니다. 이 포터블 패키지는 애플리케이션 폴더를 지우면 제거되며,
외부에 저장한 케이스나 사용자 설정은 삭제하지 않습니다. 중단한 스캔은 원래 엔진의
지문에 연결되어 있으므로 엔진이 바뀐 뒤에는 새로 스캔해야 할 수 있습니다.
목록·감시 작업을 유지하려면 sidecar와 SQLite 보조 상태도 보존하세요. 케이스 스냅샷에
이 외부 파일이나 일괄 작업 폴더는 들어 있지 않습니다. 업그레이드 후 일괄 사본은 작업을
다시 열어 원본·사본 해시와 영수증부터 재확인합니다. [케이스 상태](cases_KR.md)·
[대규모 스캔 복구](large_scans_KR.md)·[일괄 복구](batch_sanitize_KR.md)를 참고하세요.

## 기능 호환성

기존 케이스·고정 CSV 프리셋·전체 이미지 정제 작업을 계속 읽을 수 있습니다. 사용자 지정
CSV JSON과 이미지 정책 버전·mask는 각각의 프리셋·작업에 보존하며, 업그레이드가 문서
속성 그룹의 의미를 바꾸지 않습니다. 일괄 영수증·보조 파일은 앱 폴더 밖에 보관하고 재개
전 작업을 다시 여세요. 암호 작업은 암호·재개 체크포인트를 저장하지 않으므로 업그레이드
후 새 작업에서 다시 입력합니다.

패키지 기능 검사기는 자식 환경에서 빌드 도구를 제외하고 설치된 CLI·worker의 사용자
CSV·선택/HEIF 정제·MSG/MBOX·암호 ZIP/Office 표본을 실행합니다. 보고서는 해당 패키지·
커밋에 대한 결과이며 검사기의 존재만으로 모든 플랫폼·설치 성공을 뜻하지 않습니다.
독립 libheif 픽셀 비교·Python 표본 생성기는 별도 검증 도구이며 분석 엔진의 실행 의존성은
아닙니다.

## 구성과 원본

압축 파일에는 `.sha256` 파일이 함께 제공됩니다. `package.json`에는 Git 커밋·대상 환경,
파일 크기·SHA-256·실행 파일 경로·네이티브 원본 리비전·실행 의존성을 기록합니다.
이 검사는 손상 검출용이며 배포자에 대한 신뢰 서명은 아닙니다. `licenses/`에는 네이티브·Rust
의존성 고지, 검토한 FFmpeg 구성과 의존성 잠금 파일을 포함합니다. Windows 런타임은
빌드 도구의 라이선스가 적용되는 REDIST 폴더에서 수정 없이 복사합니다. Microsoft의
[재배포 목록](https://learn.microsoft.com/visualstudio/releases/2026/redistribution)과
[앱 로컬 배포](https://learn.microsoft.com/cpp/windows/choosing-a-deployment-method)를 참고하세요.
앱 로컬 런타임의 갱신은 패키지 업데이트로 전달합니다.

프로그램에 포함한 한글 매핑은 출처·해시가 고정되어 있고 별도 런타임 코덱이 필요하지
않습니다. `licenses/native/Unicode-CP949.txt`에 Unicode License V3 고지를 포함하고 대응
소스에는 원본 표·해시 검사 생성기·생성 표를 보존합니다. HWP·HWPX는 동봉 XML·압축
라이브러리를 사용하며 한컴 앱이 필요하지 않습니다. 원본 명세 조건과 실제 지원 버전은
[HWP/HWPX 안내](hwp_KR.md)에 있습니다. 저장소의 소스 라이선스만으로 다운로드한 실제
시험 문서까지 재배포하지 않습니다. [한글 매핑 출처](korean-encodings_KR.md)도 참고하세요.

대응하는 `MetaXtract-sources-<version>-<target>.tar.gz`에는 애플리케이션·빌드 원본과 실제로 사용한
정확한 네이티브 라이브러리 원본 트리를 넣습니다. 애플리케이션 원본에는 libarchive 필터
검사·할당 처리, qpdf 수정과 FFmpeg 빌드 방법이 포함되며, 상위 프로젝트 원본은 그대로
유지합니다. 공유 라이브러리는 교체할 수 있고 메타데이터용 외부 실행 프로그램은 포함하지
않습니다. 동봉한 네이티브 원본으로 다시 빌드하려면 `CMAKE_TOOLCHAIN_FILE`을
`upstream-sources.cmake`의 절대 경로로 설정하고 `application/`에서
`cargo build --workspace --release --locked`를 실행하세요. Cargo의 고정한 Rust 의존성을
받는 데 네트워크가 필요할 수 있습니다. 재빌드에는 일반 빌드 도구가 필요하지만 완성한
패키지의 실행에는 필요하지 않습니다.

## 패키지 제작

문서의 Rust·C++ 빌드 도구와 Python 3.11 이상을 준비한 깨끗한 Git 작업 폴더에서 실행합니다.

```bash
python packaging/build.py --check-source-archives
python packaging/build.py
```

제작기는 제품용 워크스페이스를 빌드하고 정확한 Cargo·네이티브 산출물을 찾아 OS 이외의
연결 의존성을 검사한 뒤 `dist/`에 실행 패키지와 대응하는 원본 압축 파일을 만듭니다.
Windows에는 Visual Studio의 x64 C++ 도구와 REDIST 파일이 필요하고 Unix에는
`readelf` 또는 `otool`이 필요합니다. `--allow-dirty`는 로컬 검증용이며 미커밋 상태를
구성 목록에 표시합니다. CI 배포 산출물에는 사용하지 않습니다. 교차 컴파일은 지원하지 않습니다. Windows는 NSIS, Linux는 dpkg-deb와 SHA-256으로 고정한 AppImageTool 1.9.1·type2 런타임 20251108을 사용합니다. macOS 선택 서명 설정은 아래를 참고하세요.

## 설치 검증

```bash
python packaging/verify.py --dist dist
python packaging/verify.py --dist dist --previous path/to/previous-artifact --gui-smoke
```

Python 검증기는 빌드·CI 도구이며 설치한 앱에 포함하지 않습니다. 공백·한국어가 있는
전용 폴더에서 도구가 없는 PATH를 사용하고 Cargo·Python·라이브러리 경로 환경 변수를
제외합니다. 압축 파일과 대응하는 원본을 검증하여 설치한 뒤 실제 PNG 메타데이터와
정해진 디코딩 픽셀을 확인하고, 교체 전후의 케이스 원본 내보내기·식별자·메모를 보존합니다.
실행 확인 실패 시 이전 앱을 복구하고, 알 수 없는 파일·폴더가 있으면 자동 교체·제거를
거부합니다. 생성한 감사 도입 이전 스키마 5 케이스를 이관하고, 미래 스키마는 쓰지 않고
거부하며, 제거 뒤에도 외부 증거·케이스·설정이 남는지 검사합니다. GUI 모드는 저장한
케이스를 실제로 열고 데스크톱의 최근 케이스 설정도 보존하는지 확인합니다.

별도의 새 CI 실행기에서 빌드한 패키지와 보관된 같은 OS·아키텍처의 이전 성공 패키지를
내려받습니다. 네이티브 빌드 폴더를 재사용하거나 Python 앱을 설치하지 않습니다.
`installation-verification.json`에 두 커밋을 기록하고 이전 패키지에서의 업그레이드와
같은 패키지의 재설치를 구분합니다. 검증 보고서는 `Rust-installation-<OS>-<arch>` 산출물에, 실행 패키지는
`Rust-MetaXtract-<OS>-<arch>` 산출물에 제공합니다.
세 플랫폼 모두 패키지의 GUI를 실행하며 Linux는 Xvfb와 소프트웨어 렌더링을 사용합니다.
Windows CI는 SHA-256으로 고정한 [Mesa llvmpipe](https://github.com/pal1000/mesa-dist-win/releases/tag/26.2.4)를
그래픽 드라이버로 사용합니다. 검증기는 외부 드라이버 폴더를 GUI 자식 프로세스에만
전달합니다. 앱의 구성 목록을 유지하며 CLI·전용 파서는 격리된 라이브러리 검색 환경에서
검사합니다. 보고서의 `desktop_graphics`에 사용한 그래픽 환경을 기록합니다.

main의 변경이 설치 검증기·해당 CI 작업·프로젝트 Markdown 안내에 한정되면 이전에
검증한 패키지를 내려받아 사용할 수 있습니다. 커밋의 선후 관계, 전체 변경 파일 목록,
빌드·메모리 검사 작업 설정의 동일성, 이전 작업의 성공과 세 네이티브 패키지
보관 여부를 확인합니다. 그 밖의 변경에는 전체 빌드를 실행합니다. 별도의 설치 검증기는
항상 현재 코드를 사용합니다. 재사용한 패키지의 구성 목록과 대응하는 원본 압축 파일에는
원래 빌드 커밋을 유지하며, CI 로그에 산출물을 가져온 실행과 커밋을 표시합니다.
호스팅 실행기의 격리된 환경을 검증하는 것이며
모든 OS 이미지·GPU 드라이버·배포판을 검사했다는 의미는 아닙니다. Python 앱 wheel·
PyInstaller 작업은 제거했으며 네이티브 인수 검증에서 캡처한 호환성 산출물을 계속 검사합니다.

네이티브 빌드 실행에서 `Rust-MetaXtract-<OS>-<arch>` 산출물을 받습니다. 검증만 수행한
실행은 **Build or reuse verified packages** 로그에 원본 실행을 표시하고 새 설치 영수증을
제공합니다. 실행 압축 파일·체크섬·대응하는 원본 압축 파일을 함께 보관하세요. 이전
`MetaXtract-Windows`는 제거한 Python 앱의 과거 산출물입니다. 현재 CI는 네이티브 제품
패키지와 검증 영수증만 배포합니다.

## 데스크톱 설치·업데이트·제거

안정 버전은 [GitHub Releases](https://github.com/Koreapanda4444/MetaXtract/releases)에서 받습니다. 전체 CI 성공 후 게시하며 대응 소스·고지도 함께 보관합니다. `SHA256SUMS`와 실제 다운로드를 `sha256sum`, `shasum -a 256`, PowerShell `Get-FileHash -Algorithm SHA256`으로 대조하세요. 체크섬은 손상을 검출하며 배포자 인증 서명은 아닙니다.

| 플랫폼 | 설치·실행 | 업데이트·제거 |
|---|---|---|
| Windows x64 | `MetaXtract-<version>-Windows-Setup.exe`에서 사용자 설치 폴더를 선택합니다. 시작 메뉴는 내장 아이콘을 사용하고 바탕화면 바로가기는 선택 사항입니다. | 앱·스캔 종료 후 같은 경로에 설치합니다. 설정 → 앱에서 제거하면 앱 소유 파일·바로가기를 정리하며 사용자 데이터는 보존합니다. |
| Windows 포터블 | 릴리스 ZIP을 풀고 `MetaXtract.exe`를 실행합니다. CI `MetaXtract-Windows-Portable`도 한 번 풀면 같은 구조입니다. | 새 폴더에 풀어 케이스 사본을 확인한 뒤 이전 폴더를 정리합니다. |
| macOS ARM64 | DMG를 열어 `MetaXtract.app`을 응용 프로그램에 복사합니다. | 앱을 닫고 번들을 교체하며 번들을 지우면 제거됩니다. 다운로드한 소스·고지도 보관하세요. |
| Linux x64 AppImage | `chmod +x MetaXtract-<version>-x86_64.AppImage` 후 실행합니다. FUSE가 없으면 `--appimage-extract-and-run`을 붙입니다. | 앱 종료 후 파일을 교체하며 지우면 제거됩니다. |
| Linux amd64 DEB | `sudo apt install ./MetaXtract-<version>-amd64.deb` 후 앱 메뉴에서 실행합니다. | 새 DEB를 설치하고 `sudo apt remove metaxtract`로 앱 소유 파일·메뉴를 제거합니다. |

Linux 압축 배포는 `./desktop-integration.sh`로 현재 경로·아이콘을 사용자 메뉴에 등록합니다. 폴더를 옮기면 다시 실행하며 `./desktop-integration.sh --uninstall`로 등록한 두 파일을 제거합니다. 데스크톱 파일의 이스케이프 문자가 든 경로는 단순한 경로로 옮기세요.

Windows·Linux의 내부 GUI·CLI·파서는 `runtime/bin/`, Linux 라이브러리는 `runtime/lib/`에 있습니다. 루트 실행기는 `--cli`로 내부 CLI를 실행합니다. 구성을 통째로 유지하세요. macOS 앱 번들에는 의존성 고지 사본도 포함합니다. AppImage도 호환되는 OS 그래픽·글꼴과 `package.json`의 glibc·C++ ABI가 필요하며 DEB는 실제 빌드의 ABI에서 의존성 하한을 계산합니다.

Windows 선택 서명은 `METAXTRACT_WINDOWS_PFX_BASE64`·`METAXTRACT_WINDOWS_PFX_PASSWORD`, macOS Developer ID Application 서명은 `METAXTRACT_MACOS_P12_BASE64`·`METAXTRACT_MACOS_P12_PASSWORD`를 사용합니다. CI는 신뢰하는 main Push의 패키지 단계에서만 저장소 비밀 값을 읽습니다. 가져온 인증서는 임시 Windows 인증서 저장소 또는 macOS 키체인에 두고 패키징 후 제거합니다. Microsoft REDIST 파일은 수정하지 않습니다. 앱 실행 파일·라이브러리와 Setup EXE 서명 후 Authenticode를 검증합니다.

공증은 `METAXTRACT_NOTARY_KEY_BASE64`·`METAXTRACT_NOTARY_KEY_ID`·`METAXTRACT_NOTARY_ISSUER`를 구성합니다. 로컬 macOS 빌드는 기존 `METAXTRACT_MACOS_IDENTITY`·`METAXTRACT_NOTARY_PROFILE`도 사용할 수 있습니다. 구성한 서명이 실패하면 중단하지만 자격 정보가 없다는 이유로 배포를 막지는 않습니다. 미설정 시 Windows는 **미서명**, macOS는 **임시 서명·미공증**입니다. `MetaXtract-signing-<version>-<target>.json`과 체크섬에 실제 상태·커밋을 기록합니다. 소스·체크섬·출처를 검토한 뒤 OS의 명시적인 신뢰 승인 기능을 사용하세요.

네이티브 형식 검증은 NSIS 설치·보존된 이전 설치 파일이 있을 때 업데이트·재설치·제거와 EXE 내부 리소스, 읽기 전용 DMG 탑재·복사 앱 실행, AppImage 추출 실행, 일회용 CI의 DEB 설치·재설치·제거를 확인합니다. GUI 검증에서는 실제 스캔·필터 검색·상세 보기·분석·CSV/JSONL/HTML/JSON 내보내기·원본 보존·정화 사본·증분 재스캔·감시 시작·일시정지·재개·종료를 확인합니다. 설치 산출물에 실제 렌더링 화면과 작업 보고서를 보존합니다. 자동 네이티브 GUI 검사이며 사람에 의한 사용성·접근성 및 모든 GPU 조합은 검증하지 않았습니다. 또한 기존 압축 배포 롤백·이전 케이스 호환성 검증도 유지합니다.

Linux 실행 파일은 Ubuntu 24.04 실행기에서 빌드해 glibc 기준을 고정하고 설치 검증은 ubuntu-latest에서 수행해 이후 환경과의 호환성을 확인합니다. 실제 ABI 하한은 package.json을 기준으로 합니다. 릴리스에는 개별 .sha256 파일과 SHA256SUMS를 함께 제공합니다.

게시에는 main의 정확한 `chore(release): publish MetaXtract <version>` 커밋과 해당 SHA의 전체 CI 성공이 필요합니다. `chore(release): prepare ...`는 게시할 수 없습니다. 게시 의도 파일에 검증한 부모 준비 커밋과 CI를 기록합니다. 두 릴리스 커밋의 CI는 패키지·대응 소스를 새로 빌드합니다. 게시기는 구성 목록·의존성 잠금·고지·대응 소스·버전·커밋·서명 보고서를 검사하고 초안으로 업로드합니다. 업로드·다운로드 체크섬과 버전 태그를 확인하고 main을 다시 검사한 뒤 공개하며 다운로드를 재검증합니다. [Phase 9](finalization_KR.md)를 참고하세요.

`--native-formats`는 깨끗한 일회용 검증 환경에서 사용합니다. 실제 셸·레지스트리 등록과 OS 패키지 관리자를 실행하므로 CI에서 이 옵션을 켜며, 일반 압축·GUI 검증은 전용 임시 공간을 사용합니다. DEB는 libxkbcommon-x11을 포함한 X11·Wayland 실행 라이브러리를 선언하고 데스크톱 포털 제공자·한국어 글꼴을 권장합니다.
