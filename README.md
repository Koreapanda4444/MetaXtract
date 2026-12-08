# MetaXtract

[English](README.md) | [한국어](README_KR.md)

MetaXtract extracts metadata from local files and preserves the evidence behind its analysis.
The goal is broad format coverage, deep extraction, and accurate interpretation. Performance
and memory efficiency matter without sacrificing coverage or accuracy.

The application uses Rust and C++. Responsibilities are divided by task: C++ parses, decodes, and extracts raw metadata; Rust manages the application and analyzes
the results.

## Inspect and analyze local evidence

Scan files or folders, keep a resumable case, and inspect original metadata beside its source
bytes, parser identity and decoding status. Search and compare stored records, review timelines,
offline locations, duplicates and findings, and browse relationships across the complete selected
search scope. Unsupported formats and partial extraction remain visible.

Supported subsets include images/RAW, audio/video, PDF, Office/OLE, HWP/HWPX, EML/MIME,
Outlook MSG, declared mboxo/mboxrd mailboxes, archives and several executable, font, DICOM and geographic formats. Korean email and document
properties use complete CP949 and strict EUC-KR decoding with retained original bytes.
See [extraction coverage](docs/extraction.md) for format and version limits. Ordinary JPEG/TIFF
extraction includes supported Canon, Sony and Fujifilm MakerNote fields, preserving the raw
notes and conflicting standard/vendor claims; the [camera support table](docs/vendor-makernote.md)
identifies the verified layouts and capture families.

Run timeline, findings, hash duplicates, visual similarity and geography independently. Each job
pins the case revision and selected scope, exposes progress and cancellation, and retains its
own completion or limit state. Disk indexes and paged results also serve scan comparisons and
streamed HTML/JSON reports; an incomplete section keeps its coverage status.

PDF previews decode a selected page using supported embedded ToUnicode mappings; they do not
render page layout or perform OCR. Internal revision views compare supported historical PDF
metadata and attachments with their original object evidence. PDF signatures and Content
Credentials (C2PA) retain separate integrity, content-binding and explicit certificate-policy
results. These are scoped assessments, not complete C2PA conformance or proof of content truth.

Create verified metadata-removal copies individually or as durable batch jobs. Select location,
identity or date groups for JPEG/PNG/WebP and supported static HEIC/HEIF/AVIF images, or remove
all supported non-rendering metadata. Preview exact observed changes before publication; encoded
image data and checked rendering relationships are preserved. Existing files are never overwritten;
batch resume rechecks completed copies, their saved policy and receipts. Incremental
rescanning and opt-in directory monitoring retain disk-backed progress and expose coverage gaps.

Export selected CSV/JSONL records, privacy derivatives, HTML/JSON investigation reports and
verified case bundles. CSV column presets select file fields, normalized claims and raw tags,
with explicit missing/null/conflict/redacted states and all matching values. Reports include the same scoped signature, C2PA and revision states used
by the analysis views, with English, Korean or bilingual labels. Redaction does not change stored
original records or remove visible information from source files.

Use a session password for supported PDF, ZipCrypto/WinZip AES ZIP and Standard/Agile encrypted
DOCX/XLSX/PPTX inputs. The next submitted root selection receives the password through the
isolated worker's anonymous pipe; it is never saved or inherited by later queued scans or nested
inputs. The [protected-input guide](docs/protected-inputs.md) lists exact combinations and limits.

The desktop and CLI use shared application operations. The [application guide](docs/application.md)
contains commands and workflows; [case storage](docs/cases.md) and [analysis](docs/analysis.md)
explain persistence, evidence and limits. This guide describes the current source tree; check the
downloaded version's own documentation for its available features.

## Run the current application

[Stable downloads](https://github.com/Koreapanda4444/MetaXtract/releases): Windows Setup/portable, macOS DMG, Linux AppImage/DEB. Check SHA256SUMS and retain matching sources.

Standalone CI packages include the desktop, CLI, parser worker, native libraries and notices.
Extract the complete package and launch `MetaXtract.exe` on Windows, `MetaXtract` on
Linux, or `MetaXtract.app` on macOS. See the [package guide](docs/packaging.md) for platform
requirements, installation, updates and source archives.

For a single file, choose **Quick analysis → Choose file** or drop it into the window.
No case setup is required. **Save as case** keeps temporary results. Language, appearance,
recent items and favorites are available in the toolbar/sidebar.

Build with the prerequisites below, then launch from the repository root:

```bash
cargo build --workspace --locked
cargo run -p metaxtract-gui --locked
# Optional: open a case directly
cargo run -p metaxtract-gui --locked -- investigation.mxcase
# CLI
cargo run -p metaxtract-cli --locked -- --help
```

Create/open a case, select **Scan queue**, choose a file or folder and start scanning. Use
**Records** to inspect results, **Analysis** for derived views and **Export & tools** for delivery.
Keep the adjacent `metaxtract-worker` and native libraries from the same build. Cargo configures
library paths when launching. Standalone distribution must include the libraries and license
notices in [dependencies](docs/dependencies.md). Linux needs an X11/Wayland desktop, OpenGL and
libxkbcommon, including its X11 library. On Ubuntu/Debian, install the GUI runtime with
`sudo apt-get install libxkbcommon-x11-0 libegl1 libgl1-mesa-dri fonts-noto-cjk`.
Install Noto Sans CJK or set `METAXTRACT_FONT_PATH` for Korean labels.

The application uses approved linked or bundled native libraries. It does not invoke external
metadata executables such as ExifTool or ffprobe, and it does not require Python at runtime.

## Build from source

Use the pinned Rust 1.89.0 toolchain, CMake 3.24 or newer, and a C++20 compiler. Windows builds
using Visual Studio 2026 require CMake 4.2 or newer; CI uses CMake 4.2.3.

Native builds also require Python 3.11+, GNU make and a shell. Windows needs MSVC and MSYS2
bash/make; set METAXTRACT_MSYS_ROOT if MSYS2 is outside C:/msys64.

Python is used only by build and verification scripts; no Python application is installed.
From the repository root:

```bash
cargo build --workspace --locked
python conformance/run.py
```

Conformance verifies defined contracts, eight captured reference inputs, earlier case artifacts
and application workflows. Passing it does not establish exhaustive equivalence for every format;
see the documented coverage and limits. No separate root test directory is required.

## Repository layout

| Path | Purpose |
|---|---|
| [`crates/`](crates/README.md) | Rust schema, native bridge, and application foundation |
| [`native/`](native/README.md) | C++ raw parsers, native library adapters, and bounded decoding |
| [`conformance/`](conformance/README.md) | Fixtures, compatibility and regression checks |
| [`packaging/`](docs/packaging.md) | Build-time standalone assembly and dependency inspection |
| `docs/` | Design decisions, dependency policy, and native safety contracts |

## Documentation

The README covers getting started. The guides in `docs/` explain decisions and constraints that
contributors need when changing the extraction engine. Project guides have English and Korean
counterparts; update both when behavior or design changes.

| Guide | English | 한국어 |
|---|---|---|
| Architecture and responsibilities | [Architecture](docs/architecture.md) | [아키텍처](docs/architecture_KR.md) |
| Language boundary and ownership | [Rust/C++ boundary](docs/ffi.md) | [Rust/C++ 경계](docs/ffi_KR.md) |
| Libraries and dependency policy | [Dependencies](docs/dependencies.md) | [의존성 정책](docs/dependencies_KR.md) |
| Parser budgets and limitations | [Resource limits](docs/resource-limits.md) | [파서 자원 제한](docs/resource-limits_KR.md) |
| Native extraction coverage | [Extraction](docs/extraction.md) | [추출 지원 범위](docs/extraction_KR.md) |
| Case workspaces | [Cases](docs/cases.md) | [케이스](docs/cases_KR.md) |
| Analysis, search and reports | [Analysis](docs/analysis.md) | [분석·검색·보고서](docs/analysis_KR.md) |
| Compatibility verification | [Conformance](conformance/README.md) | [전환 검증](conformance/README_KR.md) |
| Current GUI and CLI | [Rust application](docs/application.md) | [Rust 앱 사용법](docs/application_KR.md) |
| Standalone installation and verification | [Packages](docs/packaging.md) | [독립 패키지](docs/packaging_KR.md) |
| Korean text and codepages | [Korean encodings](docs/korean-encodings.md) | [한글 인코딩](docs/korean-encodings_KR.md) |
| HWP/HWPX versions and limits | [HWP/HWPX](docs/hwp.md) | [HWP/HWPX](docs/hwp_KR.md) |
| PDF preview and internal revisions | [PDF evidence](docs/pdf-preview-revisions.md) | [PDF 근거](docs/pdf-preview-revisions_KR.md) |
| Large scans and monitoring | [Large scans](docs/large_scans.md) | [대규모 스캔](docs/large_scans_KR.md) |
| Whole-query file relationships | [Relationships](docs/relationships.md) | [파일 관계](docs/relationships_KR.md) |
| Explicit Content Credentials assessment | [C2PA](docs/c2pa.md) | [C2PA](docs/c2pa_KR.md) |
| Durable batch metadata-removal copies | [Batch copies](docs/batch_sanitize.md) | [일괄 정제 사본](docs/batch_sanitize_KR.md) |
| Scoped verification in reports | [Advanced reports](docs/advanced-verification.md) | [고급 검증 보고서](docs/advanced-verification_KR.md) |
| Manufacturer MakerNote fields | [Camera metadata](docs/vendor-makernote.md) | [제조사 메타데이터](docs/vendor-makernote_KR.md) |
| Configurable CSV columns | [CSV exports](docs/csv-exports.md) | [CSV 열 내보내기](docs/csv-exports_KR.md) |
| Selective image policies | [Image copies](docs/image-policies.md) | [이미지 선택 정제](docs/image-policies_KR.md) |
| Static HEIC/HEIF and AVIF copies | [HEIF copies](docs/heif-sanitize.md) | [HEIF 정제 사본](docs/heif-sanitize_KR.md) |
| Outlook MSG and MBOX | [Mail formats](docs/mail-formats.md) | [메일 형식](docs/mail-formats_KR.md) |
| Session passwords for protected inputs | [Protected inputs](docs/protected-inputs.md) | [암호 제공 분석](docs/protected-inputs_KR.md) |
