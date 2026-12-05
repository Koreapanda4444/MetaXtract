# HWP and HWPX metadata extraction

본 제품은 한글과컴퓨터의 한글 문서 파일(.hwp) 공개 문서를 참고하여 개발하였습니다.

This product was developed with reference to Hancom's public HWP document file specification. Hancom does not warrant this implementation. [한국어](hwp_KR.md).

## Recognition and supported subset

File extensions never establish HWP or HWPX support. The native C++ parser validates container structures; Rust selects parsers and retains their evidence and failures.

| Format | Required recognition evidence | Supported metadata subset |
| --- | --- | --- |
| HWP | Validated CFB directory/sector chains and an accessible root `FileHeader` with the 256-byte HWP signature structure | HWP 5.0.x.y file header and record framing; DocInfo document properties, font names, BinData declarations/links; section record hierarchy; HwpSummaryInformation properties; UTF-16LE preview text |
| HWPX/OWPML package | ZIP directory/local records/CRC, exact `application/hwp+zip` mimetype, and actual version/content/container/header/section XML roots | 2011 namespace HCFVersion with major 5/minor 0, XML versions 1.0–1.5; package metadata, application/version, OPF manifest/spine, package links, header section count, XML attributes, binary references, preview text |

HWPX member XML is namespace checked where its role is required. Unrecognized required namespaces do not establish a validated document family and produce explicit failures. This is an extraction subset, not complete KS X 6101 schema validation or a document renderer. Actual positive version coverage is HWP 5.0.3.4 and HWPX 5.0.5.0/XML 1.4. Other compatible 5.0 patch/revision records are framed and retained; individual records can remain uninterpreted.

Recognition observations use `validated_document_family=HWP` in `document.ole`, and `validated_document_family=HWPX` in `document.hwpx`. A recognized unsupported version can still establish its family; recognition does not imply successful plaintext extraction. Corrupt data and an extension-only disguise cannot establish successful extraction.

## Evidence and state

HWP exposes original FileHeader bytes, numeric version and flags, compression, password/distribution/DRM/certificate declarations, license flags and country, script/history/signature declarations and unknown flag bits. Protection declarations are reported without claiming authentication or signature verification. Unknown HWP record headers and payloads retain numeric tag, level, length and stream identity. Extended record lengths are checked before accessing payloads.

CFB stream fragments retain their file ranges. Reassembled, decompressed, nested, XML and interpreted fields use decoded provenance and stream identities instead of invented physical byte offsets. HwpSummaryInformation recognizes Hancom's actual format GUID, including title, subject, author, date string and paragraph count; unknown property variants or encodings remain explicit partial results with original bytes.

HWP raw DEFLATE decoding checks termination, trailing data, allocation, decoded bytes, member size and expansion ratio. Per-object BinData compression overrides the file default. BinData IDs are matched to existing streams; missing referenced streams are corrupt. External links are reported and never fetched. Embedded CFB data, including the observed four-byte length wrapper, recursively uses the same parser context and depth/read/allocation/entry/observation/decoded budgets. HWPX packages use the same shared budgets; OPF member links, item identifiers, spine references, binary IDs and required members are checked. Group members are never extracted to disk.

| State | Behavior |
| --- | --- |
| Complete metadata subset | Supported fields are decoded; unknown record bodies remain available as raw evidence |
| Password, distribution, DRM or certificate protected HWP | File header and available clear summary remain observable; protected record streams remain opaque; Unsupported |
| Manifest or ZIP encrypted HWPX members | Encoded member bytes and encryption declaration remain observable; no decryption attempt; Unsupported |
| Unsupported version/compression/encoding | Raw evidence and a specific unsupported diagnostic remain available |
| Invalid DEFLATE, CRC, length, required member, record hierarchy or link | Malformed/partial result; no successful plaintext claim |
| Resource policy reached | Shared budget failure; no silent truncation presented as complete |

HWP 2/3, HWP 5.1, encrypted record decryption, distribution-document decryption, document-history decoding, macro execution, signature/certificate verification, full body/layout semantics, rendering, editing and sanitization are outside this implementation. Raw embedded objects that are not recognized CFB/HWPX remain observable without a claim that their own metadata was parsed. Section payloads are retained; this parser does not claim full HWP control-aware text extraction.

## Verification and fixture rights

`conformance/hwp.py` independently serializes fictional CFB/HWP records and HWPX ZIP/XML packages. `conformance/corpus/native-hwp.json` contains these synthetic inputs only. It covers properties, raw DEFLATE, extended/unknown records, nested compounds, missing binary/package links, malformed DEFLATE, protected/unsupported versions, disguised extensions, member/depth/decoded/ratio limits and source immutability. The C++ harness is `conformance/hwp.cpp`; Python constructs and checks tests only and is not a product runtime dependency.

On 2026-12-05 the standalone native harness passed 30 synthetic cases and five independently downloaded source documents (35 checks). Source URLs pinned to commits, SHA-256 hashes, document sizes, observed versions and license references are in [hwp-sources.json](../conformance/hwp-sources.json). The real samples were only used locally and are **not redistributed**: a repository license alone does not establish personal-content clearance for every embedded document. Committed samples contain fictional metadata and no downloaded personal identifiers or nested-document bytes.

The real-file checks include HWP 5.0.3.4 blank/OLE documents from Apache-2.0 `hwplib`, and HWPX blank/SimpleOLE documents from Apache-2.0 `hwpxlib`. These validate actual record streams, stored and deflated package members, application version, OPF links and nested OLE. The current Hancom rev.1.3 specification's own HWP file declares **5.1.0.1**; it correctly produces Unsupported while preserving its header and readable summary. Its file version is not inferred from the specification title “5.0”. A hwpxlib blank package deflates its mimetype: it is decoded safely with a noncanonical-layout diagnostic.

After building the harness against the same C++ sources and reviewed pugixml/zlib dependencies, run:

```sh
python3 conformance/hwp.py /path/to/hwp-native-harness
python3 conformance/hwp.py /path/to/hwp-native-harness --samples /path/to/local-source-samples
```

The optional source-sample directory uses the filenames recorded in `hwp-sources.json`; downloaded bytes must match their recorded hashes. No Hancom application, ExifTool, ffprobe, external extraction executable or Python extraction library is involved.

## Primary format references

- [Hancom HWP/OWPML distribution and use conditions](https://www.hancom.com/support/downloadCenter/hwpOwpml).
- [HWP Document File Formats 5.0, revision 1.3](https://cdn.hancom.com/link/docs/한글문서파일형식_5.0_revision1.3.pdf), sections 3.2 and 4.1–4.2. Original documents have their own unmodified-copy distribution terms and attribution requirements; they are not licensed as project source code.
- [Hancom: HWPX package structure](https://tech.hancom.com/hwpxformat/).
- [Hancom: HWPX parsing and XML namespace examples](https://tech.hancom.com/python-hwpx-parsing-1/).
