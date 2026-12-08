# Native extraction coverage

[English](extraction.md) | [한국어](extraction_KR.md) | [Project README](../README.md)

## Coverage at a glance

Coverage refers to metadata capabilities, not to every encoding, codec or historical variant.
The detailed sections below define the limits. Corpus files contain generated structures and,
where identified, pinned upstream samples; passing a corpus is bounded evidence of support.

| Family | Parser capabilities | Evidence and important limits |
|---|---|---|
| JPEG, PNG, TIFF/BigTIFF, WebP, GIF, BMP, ICO/CUR | `images.structure`, `images.metadata` | [Image corpus](../conformance/corpus/native-image-metadata.json): geometry, EXIF/GPS, XMP, IPTC, ICC; metadata success does not validate every pixel |
| HEIF/HEIC/AVIF and camera RAW | `images.heif`, `images.raw` | [HEIF/RAW corpus](../conformance/corpus/native-heif-raw.json): items, extents, embedded metadata, LibRaw fields; no general HEIF/RAW image rendering |
| MP3, FLAC, WAV, AIFF, Ogg/Opus and library-supported tags | `audio.metadata` | [Audio corpus](../conformance/corpus/native-audio.json): original and TagLib fields; codec-frame validity is separate |
| MP4/MOV, Matroska/WebM, AVI and MPEG streams | `media.structure`, `media.details`, `media.inspect`, `media.decode` | [Media corpus](../conformance/corpus/native-media-library.json): container/track claims and bounded first-frame decoding; AV1 software decoding is unavailable |
| PDF | `pdf.metadata`, `pdf.security`, `pdf.preview` | [PDF corpus](../conformance/corpus/native-pdf-security.json): objects, revisions, security structures; detached CMS integrity is verified separately from certificate trust; preview text has font limits |
| OOXML/ODF and legacy Office/OLE | `document.package`, `document.ole`, `document.preview` | [Document corpus](../conformance/corpus/native-documents.json), [OLE corpus](../conformance/corpus/native-ole.json): properties, parts, streams, comments; no macro execution or full rendering |
| HWP / HWPX (OWPML package) | `document.ole`, `document.hwpx` | [HWP/HWPX scope](hwp.md): HWP 5.0 record/summary subset and validated HWPX XML/package metadata; protected content, full rendering and editing excluded |
| C2PA carriers and standalone stores | `c2pa.manifest` | [C2PA scope](c2pa.md): JPEG/PNG and supported BMFF extraction; integrity, asset binding and explicit certificate policy remain separate |
| EML/MIME, Outlook MSG, MBOX | `email.mime`, `email.mboxo`, `email.mboxrd`, `document.ole` | [Mail formats](mail-formats.md): MSG properties/recipients/nested attachments and explicit mboxo/mboxrd; automatic mailbox variants remain unconfirmed; no mail-authentication verification |
| ZIP, TAR, 7z and compressed streams | `container.archive` | [Archive corpus](../conformance/corpus/native-archives.json): bounded recursive regular members; links, unsafe names and encryption remain explicit |
| PE, ELF, Mach-O and scripts | `binaries.metadata` | Structural headers, imports, resources and signing bytes; no execution, disassembly or signer trust decision |
| Fonts, ebooks and application packages | `formats.resource` | Names, properties, manifests and original unknown values; WOFF2 transforms remain unsupported |
| DICOM | `formats.dicom` | Tags, private elements and transfer declarations; no clinical interpretation or general pixel decoding |
| GeoJSON, GPX, KML, SHP/DBF and GeoTIFF | `formats.geo` | Coordinates and declared CRS; no implicit projection conversion or online map requests |

## Reading the evidence

Start with the record status and diagnostics, then inspect raw observations and their provenance.
`Complete` means the requested operations finished under the selected policy; it does not certify
the whole file or establish that no other metadata exists. `Partial` retains earlier observations
and a reason for incomplete extraction. `Unsupported` and `Failed` require reviewing the reported
capability, encoding or worker failure. A finished scan is not a claim of complete format coverage.

Source byte ranges refer only to the source identified by that observation. Assembled, decoded
and library-resolved values identify their packet, stream or object instead. A virtual child's
offset is not an offset in its outer archive. Unknown tags and uninterpreted bytes remain useful
evidence; absence of a normalized claim does not mean absence of metadata.

Normalized claims retain supporting and conflicting observation IDs. Confidence describes that
interpretation, not authenticity or a statistical probability. Library defaults and agreeing wrappers
of the same implementation do not establish independent corroboration. A SHA-256 match establishes
byte identity with the recorded content; authenticity requires a separately trusted signature/key.
Unresolved local timestamps retain their unknown timezone, and anomaly findings require review.

See [analysis](analysis.md) for interpretation and [application](application.md) for the operator flow.

## Content identification

The Rust `metaxtract_native::detect_content` API calls the C++ signature detector through
bounded read-only input. It reads at most the first 64 KiB and returns all recognized candidates,
including their MIME, container, source byte range, and detection state.

| State | Meaning |
|---|---|
| Signature | Recognized bytes; structural validity is not established |
| HeaderValidated | The stated header checks passed; this does not validate the entire file |
| Truncated | The recognized header or its declared extent exceeds the available input |
| Invalid | Recognized signature with contradictory header fields |

The detector recognizes JPEG, PNG, TIFF/BigTIFF/CR2, WebP, GIF, BMP, ICO/CUR, HEIF/HEIC/AVIF,
RIFF audio/video, AIFF, FLAC, Ogg, ID3/MPEG audio, APE, WavPack, ISO BMFF/QuickTime, EBML,
MPEG program/transport streams, PDF, ZIP, and OLE signatures. ZIP package subtypes, Ogg codecs,
EBML DocType, and individual metadata records require deeper parsers. ID3 alone does not prove
the following data is MP3 audio.

If no signature is recognized, the detector returns an empty candidate list. Read failures and budget exhaustion
produce errors rather than an apparently successful unknown result. A signature at a nonzero
offset and multiple candidates are preserved; detection does not silently select one truth.

See [resource limits](resource-limits.md) for budgets and
[conformance](../conformance/README.md) for normal, truncated, contradictory, and mixed-signature checks.

## Type conflicts

Rust's `metaxtract_core::assess_content` compares candidates with an extension, declared MIME,
and declared container. It reports mismatches, multiple signatures, invalid/truncated headers,
unrecognized content, and unverified subtypes while retaining the original candidates.
Case and common MIME aliases are normalized. A DOCX-like extension over ZIP, or WebM over EBML,
does not prove the package subtype; it remains unverified until a deeper parser confirms it.
An ID3 wrapper similarly does not establish the following audio format. Generic binary MIME
does not create a spurious conflict.

## Image structures

The native `images.structure` parser extracts JPEG frame/scan/segment fields, PNG chunk fields
with CRC and ordering checks, classic TIFF and BigTIFF directories, WebP headers/animation
geometry, GIF frames/control blocks, BMP DIB fields, and ICO/CUR directories and embedded images.
TIFF observations retain unknown tags and original values. Entry offsets and embedded image
ranges are checked against their enclosing source, and directory cycles are rejected.

`metaxtract_native::extract_parser` returns typed values, original bytes, source ranges, budget
statistics, and an optional failure. Observations read before a recoverable failure remain available.
Canonical conversion retains the original bytes separately from the interpreted value.
These are structural and metadata checks; compressed pixels are not decoded to certify image validity.


APNG animation controls retain frame count, loop count, frame rectangles, delay fractions and blend/disposal operations. CRCs, sequence numbers, canvas bounds and frame-data ordering are validated; a separate default image is included in the displayed frame count. This does not validate compressed pixel content.

## Image metadata

`images.metadata` adds nested EXIF/GPS/interoperability/SubIFD directories, signed and floating
TIFF values, original unknown tags, JPEG comments/JFIF thumbnails/Photoshop resources,
IPTC datasets, namespace-aware XMP fields, and ICC headers/tags. JPEG ICC fragments are
ordered and checked for missing/duplicate parts. PNG supports EXIF, text, compressed text,
international text/XMP, compressed ICC, physical dimensions and modification time;
WebP adds EXIF/XMP/ICC/animation metadata, and GIF preserves comments/application blocks.
The original XML/profile/dataset and unknown payloads remain available.

Pugixml parses XMP without resolving custom or external entities. Zlib decompresses metadata
in bounded chunks with allocation and decoded-byte accounting. XML traversal enforces depth,
entry and deadline budgets. Decoded fields have packet/stream provenance and no fabricated
source offsets; direct fields retain their exact encoded source bytes. Extended JPEG XMP
fragments are assembled only after validating their GUID, declared length, coverage and MD5.
Missing, overlapping, conflicting or unlinked fragments retain explicit failure evidence. Image pixels and arbitrary
Photoshop resources are not decoded by this parser.

## Manufacturer MakerNote interpretation

Ordinary JPEG/TIFF extraction preserves the full MakerNote while interpreting the
verified Canon headerless IFD, Sony `SONY DSC` and Fujifilm `FUJIFILM` layouts.
Settings, supported camera/lens/serial fields and manufacturer codes retain original
tag IDs and byte/packet provenance. Unknown/model-dependent blocks remain raw;
standard EXIF, manufacturer and LibRaw claims are not silently overwritten or counted
as independent agreement. Nikon/Apple behavior is retained. The
[manufacturer support table](vendor-makernote.md) identifies exact version/camera
families, actual capture samples and malformed/endian/array tests; this is not every
camera model or every MakerNote format.

## HEIF and camera RAW

`images.heif` walks HEIF/HEIC/AVIF item information, extent locations, primary-item and
property associations, spatial/color/transform properties and item references. EXIF and XMP
in file extents or `idat` are extracted; contiguous data keeps source offsets, assembled
fragments identify their item instead. Protected/external/unsupported item constructions are
reported without fetching external data. Image codec bitstreams are retained as properties,
not decoded to certify pixels. A separate verified-copy writer supports the bounded
static image/grid/extent/auxiliary structures in [HEIF/AVIF sanitization](heif-sanitize.md).
That writer preserves coded image bytes and rendering graphs; external libheif decoding
is a verification-only check, not a product runtime or general image renderer.

`images.raw` dynamically bundles LibRaw 0.22.2 and uses a Rust-backed read-only stream to
inspect supported camera RAW families, including DNG, CR2/CR3, NEF, ARW, RAF, ORF and RW2.
It returns camera/lens/serial/exposure/sensor/GPS/thumbnail and maker-note-derived fields,
alongside source-located raw callback tags. Library-normalized names can differ from original
tags; both remain distinguishable. LibRaw defaults are not proof that a field was present.
No RAW pixel unpacking or filesystem opening is requested.

LibRaw gets cooperative read/progress budgets, a 16 MiB raw-memory setting, and a precharged
working-memory allowance. This is not a complete meter of every internal library allocation
or a preemptive hard timeout. Production scans add the bundled worker's memory/time boundary;
exhausted budgets and library failures are surfaced with any observations already obtained.

## Image reconciliation

Rust `metaxtract_core::reconcile_image_metadata` builds provenance-linked canonical claims
without modifying observations. It separates main, sensor, thumbnail, frame, page and icon
variant dimensions, composes primary HEIF transforms into EXIF orientation, checks color
channel compatibility, and retains incompatible alternatives as unresolved conflicts.
Unlinked HEIF metadata is not silently assigned to the primary image. Display dimensions
are available only when the main geometry and any stated orientation have no conflict.

EXIF/ISO timestamps validate calendar fields and retain offset/fraction companions. No local
timezone is assumed, `-00:00` remains unknown, and leap seconds are retained without ordinary
Unix-second projection. Differing precision alone does not establish a timestamp conflict.
Correlated capabilities of the same parser family do not count as independent agreement.
Duplicate observation IDs and mixed sources are rejected. Configurable analysis limits bound
observation count, alternatives per key and claim links; exhaustion reports an error and
does not silently truncate the source observations. Case persistence and exports retain the
typed observations and claims; compatibility evidence is tracked by the conformance corpus.

## Audio metadata

`audio.metadata` combines source-located native structures with TagLib 2.3.2 interpretation
through a Rust-owned read-only stream. It reads MP3 ID3v1/v2 frames (including unknown frames),
FLAC STREAMINFO and metadata blocks, Vorbis/Opus headers and comments, WAV/AIFF chunks,
BWF origin and timing fields, APEv2 items, and APE/WavPack technical properties. Repeated tags
are preserved. UTF-8, Latin-1 and unspecified text encodings remain distinct. Compressed and
unsynchronized ID3 packets retain their original bytes for library interpretation. TagLib also
exposes supported M4A/MP4, ASF and DSF tags; native container detail is handled separately.

Library values name the TagLib stream and do not invent source offsets. The adapter retains
partial source observations when a library cannot inspect a damaged file. Metadata success
is not proof that every audio frame decodes. Ogg headers and continuations are bounded; full
page CRC and codec-frame verification are not performed here. Library reads and output are
budgeted, and a 16 MiB working allowance is charged before TagLib. Its internal allocations
and cooperative deadline are supplemented by the production scanner's worker memory/time limits.

## Media containers

The media.structure parser walks MP4/MOV boxes, including 64-bit sizes and movie fragments;
reads movie/track clocks, display matrices, dimensions, language, handlers, sample
descriptions, sample counts/tables and chunk offsets; and retains unknown metadata boxes.
QuickTime without ftyp is supported. Media bytes in mdat are not copied as metadata, and
external data references are never opened.

Matroska/WebM inspection reads EBML, segment/track identities, timing, codecs, video/audio
properties, language, color fields, chapters, tags and attachment payloads. Streaming segments
and clusters with unknown sizes stop at known sibling boundaries. Unknown metadata elements
are retained; large encoded blocks are skipped. AVI inspection reads main and stream headers,
formats, INFO chunks, OpenDML frame counts and index sizes while skipping the media list.

MPEG elementary/program streams expose sequence geometry and rates, pack/system headers,
stream IDs and user data. Transport streams support 188/192/204-byte packets, bounded
multi-packet PAT/PMT assembly, CRC checks, program/elementary PIDs and descriptor packets.
Continuity gaps, scrambled payloads, incomplete PSI and trailing packets remain explicit.
This parser inspects declared container structures; it does not certify every codec frame,
resolve external resources or reconstruct an entire playback timeline. Original source
ranges and assembled-packet provenance remain separate, and all descent/read/output budgets apply.

## Media details and embedded artwork

The media.details capability adds native sample descriptions, AVC/HEVC/AV1 parameter packets,
MPEG-4 descriptors, color/ICC and pixel aspect data, edit lists, chapter timing/track references,
QuickTime keys and typed metadata, cover data, subtitle configuration, Matroska block header
timing, AVI format fields and transport language/subtitle/registration descriptors. ID3 CHAP/
CTOC/APIC and FLAC pictures retain original byte ranges; TagLib complex properties independently
return picture bytes and attributes with library provenance. No attachment or linked artwork
is opened on disk or over a network.

FourCC bytes are preserved as original encoded text. Internal path components escape non-ASCII
and control bytes reversibly, preventing malformed names from breaking the Rust boundary.
Embedded resources remain bounded byte observations. Rust also exposes supported attachments as
virtual child evidence, and the desktop offers verified previews. Codec configuration is declared
data, not a successful decode result.
Extended QuickTime sound layouts and laced Matroska per-frame boundaries remain explicitly
uninterpreted for the in-process demuxer rather than guessed.

## In-process media inspection and decoding

media.inspect and media.decode link FFmpeg 9.0.2 shared libraries through Rust-backed custom
I/O. Programs, network support, protocols, encoders, GPL/nonfree components and automatic
system dependency selection are disabled. External-resource opening is denied.

Inspection extracts container/track identities, clocks, rates, language/tags, color fields,
codec private data, programs, chapters and attached pictures. Library values identify their
track/chapter/program without invented original offsets. Source-located media.structure and
media.details observations remain available separately.

Decoding returns one frame per supported audio/video track: audio samples with format/layout,
or RGB24 image pixels with the longest preview side limited to 256. This does not validate every
frame. Common AVC/HEVC, MPEG, VP8/VP9, JPEG/PNG, raw video, MP3/AAC/AC3, FLAC/Vorbis/Opus,
ALAC/APE/WavPack and PCM software decoders are enabled. A codec/profile can still be unavailable;
AV1 without an enabled software backend is unsupported for decoding. Inspection results and
explicit decode diagnostics remain available for unsupported codecs.

Reads, packet traversal, decoder frame buffers, preview copies and output are budgeted.
A 32 MiB working allowance and a 64 MiB maximum individual FFmpeg allocation complement
these checks. They do not meter all library allocations or provide a forced timeout;
the production scanner's bundled worker provides the additional process boundary.

## PDF metadata and revisions

pdf.metadata statically links reviewed qpdf 12.4.2 and libjpeg-turbo 3.1.4.1. Rust-backed custom
input permits read-only parsing without qpdf programs or external resources. It preserves Info
strings and uninterpreted string bytes, custom fields, catalog attributes, XMP packets, inherited
page geometry, Unicode attachment names, stream dictionaries, associations and decoded payloads.

A bounded lexical reader walks the actual final startxref, classic tables, cross-reference
streams, hybrid supplements and Prev chain. It retains original dictionary/row bytes and offsets.
EOF-like text inside streams does not count as a revision. Deleted generations cannot revive older
slot mappings. Compressed cross-reference/object streams are supported. Library-resolved fields
identify their object and do not invent byte ranges. An indirect raw xref-stream length is explicitly
reported as requiring library resolution; metadata parsing still uses qpdf's full resolver.

Unknown stream filters, malformed trees and budget exhaustion preserve earlier observations
and report incomplete extraction. Empty-password encryption can be opened by qpdf; protected
documents report password_required and remain partial unless a user-supplied session password
is accepted. See [application password input](application.md).

The adapter charges a 32 MiB working allowance, checks read/traversal/output limits and inserts
parser-local budget checks before qpdf's internal buffer and string growth, including object-stream
decompression. Warnings are limited to 100 per extraction and charged before retention. The adapter
does not enable qpdf's eager page-repair pass; page traversal and inherited geometry use the bounded
read-only adapter. These checks do not meter every allocation or provide preemptive worker isolation.

Supported historical xref boundaries are reopened as immutable source prefixes with recovery disabled.
They retain Info fields, catalog XMP, EmbeddedFiles and catalog-associated attachments, including
object/object-stream identifiers and supporting observations. Adjacent complete snapshots can show
added, replaced or deleted values. Partial, unavailable or redacted snapshots cannot prove deletion.
Revision 0 is the latest state; linearized xref companions are not invented edit revisions. This is
metadata/attachment history, not page-content differences or a reconstructed editing chronology.
See [PDF snapshot evidence and limits](pdf-preview-revisions.md).

## PDF security structures

pdf.security includes pdf.metadata results and inventories every current cross-reference object,
including unreachable dictionaries and compressed objects. Direct dictionaries/arrays obey depth
and entry limits; indirect edges retain identities and are inspected once through the object table,
so ordinary page-parent and action-reference cycles do not cause unbounded descent. Unknown
keys, strings and string bytes, stream filters, object-stream identities and original object offsets
remain available, with original dictionary bytes for current uncompressed dictionaries/streams.
Compression and embedding markers are separate from active-content features; neither implies
maliciousness. Arbitrary historical object semantics are not reconstructed; the supported historical
metadata/attachment subset is described above.

Encryption inspection preserves raw Standard/security-handler and crypt-filter dictionaries even
when the document requires a password. Empty-password RC4/AES documents additionally expose
library-resolved methods and permission flags. No password or derived encryption key is returned.
Session password input uses the isolated worker's anonymous credential pipe.

Signature inspection retains dictionaries, certificate/signature bytes, signing claims and
ByteRange values. It checks integer counts, ordering, source bounds, final covered offset,
unsigned tail size and whether a two-range exclusion matches the source offset and bytes of the
Contents hex string. Compressed or indirect Contents report the offset check as unavailable.
These are structural facts, marked `structural_verification_scope`. The Rust native backend
additionally verifies detached CMS signed attributes, content digests and signatures against
the exact checked ByteRange bytes inside the isolated worker. `cms_integrity` distinguishes
valid signed revisions, invalid signatures, unsupported subfilters, malformed CMS and limits.
Later unsigned bytes remain explicitly outside the signature. Encrypted/compressed signature
Contents without an exact original gap cannot be authenticated. Certificate trust is unknown by
default; explicit PDF anchors and a recorded evaluation time permit a separate scoped chain
assessment. Revocation, trusted timestamps, signer identity and content truth remain unverified.
See [application certificate policy](application.md).

Revision output follows actual cross-reference sections, not EOF string counts. Forward Prev
links are retained for linearized PDFs rather than rejected as out of order. The incremental count
subtracts forward xref links; the raw section count is not an editing-event count or linearization
certification. Supported reconstructed metadata states are separate from that inventory.
Non-whitespace data after the final EOF is explicit.

JavaScript strings/streams, launch/URI/remote actions, OpenAction/AA, XFA, RichMedia and embedded
file markers are preserved as features. Only selected JavaScript streams are decoded; external
streams are denied. Actions, scripts, URLs and filenames are never executed or opened. C++
returns observed structures; severity and investigation policy belong to Rust.

## OOXML and ODF document packages

`document.package` reads ZIP/ZIP64 package directories and stored/deflate metadata through the bounded input. It preserves central/local extra fields, comments, DOS/Unix/FILETIME values, names, flags and physical payload offsets. Decoded selected parts are checked against their declared size and CRC; data descriptors and local/central header agreement are checked. Unselected payload CRCs are not verified. Duplicate and non-canonical member names remain separate by entry index; no member is written to disk.

OOXML/ODF properties, custom XML, settings, content types, relationship attributes, comment/revision authors and dates, and namespace-qualified unknown XML attributes are retained. Document-body text outside revisions/comments is omitted from projected XML fields; original decoded XML packets are retained. The application promotes ZIP to DOCX/XLSX/PPTX only when the parsed main XML root and its exact content-type declaration agree. DOCX also exposes body paragraph/table counts and section-property counts. Macro/embedded-object payloads and signature XML are retained without execution or cryptographic signature verification. ODF encryption declarations remain metadata. Supported password-supplied ZipCrypto/WinZip AES members use the same bounded ZIP reader; unsupported protection or compression remains partial. Encrypted OOXML CFB envelopes are handled by the Office path below.

Pugixml allocations use the same thread-local parser budget as XMP, and XML traversal checks entry, depth, output and deadline budgets. Invalid parts preserve previously collected metadata. Decoded fields have stream identifiers and no invented physical offsets; ZIP inventory observations retain physical source ranges. Full Office application/schema validation and historical document reconstruction are not performed. Session-password input and the supported Standard/Agile encrypted OOXML combinations are described in [protected inputs](protected-inputs.md).

## OLE compound and legacy Office metadata

`document.ole` reads CFB v3/v4 headers, DIFAT/FAT/mini-FAT chains, directory entries, CLSIDs, state bits, raw FILETIMEs and stream sizes. It keeps orphan entries visible, checks cycles, shared sectors and bounds, and records physical stream fragments. Reconstructed mini/fragmented streams carry decoded provenance and an entry identity rather than an invented contiguous file range. Every nonempty stream is retained under the common budgets; nothing is executed or written to disk.

SummaryInformation, DocumentSummaryInformation and custom property sections retain format IDs, property IDs, dictionaries, declared code pages and complete raw values. Common scalar, string, FILETIME, GUID, blob and vector types are interpreted. UTF-8, UTF-16LE/BE, ASCII, ISO-8859-1, Windows-1252, complete CP949 and strict EUC-KR conversion is supported; other code pages and unsupported value types retain raw bytes and produce a partial unsupported result. Numeric 949 uses CP949; 51949 uses strict EUC-KR. Original bytes, declared codepage, decoded value and complete/invalid/truncated/unsupported states stay separate. See [Korean encoding policy](korean-encodings.md). Embedded NULs are retained. No system-locale fallback or replacement characters are used.

Word extraction covers FIB language/version, save count, table selection, protection/encryption flags and available count fields. Excel covers bounded BIFF records, version/code page, BIFF5/8 sheet names, visibility and protection/link records. PowerPoint covers record hierarchy, document dimensions, user-edit facts, text atoms and CurrentUser metadata. Macro markers and all original streams remain inspectable; VBA execution/decompilation and full Office rendering are outside this parser. Ole10Native data and nested compound streams are retained and inspected within shared depth limits. Encrypted legacy Office remains unsupported. For encrypted OOXML CFB envelopes, the supported Standard AES-128 and Agile AES-CBC AES-128/SHA-1 or AES-256/SHA-512 combinations are decrypted inside the worker after explicit session-password input; package integrity and ordinary ZIP/OPC validation precede completed internal results. These facts are source claims, not proof of authorship, a complete edit history, macro safety or cryptographic authenticity.

## HWP and HWPX metadata

HWP uses validated CFB chains and the root FileHeader, with HWP 5.0.x.y record framing,
DocInfo properties/fonts/BinData links, section hierarchy, HwpSummaryInformation and UTF-16LE
preview text. HWPX/OWPML uses `document.hwpx`: exact `application/hwp+zip`, checked package
links and actual version/content/container/header/section XML roots. The supported version
namespace is 2011 HCFVersion major 5/minor 0, XML 1.0–1.5; positive real-file coverage is HWP
5.0.3.4 and HWPX 5.0.5.0/XML 1.4. Extensions alone never establish support.

Unknown records/attributes and source stream identities remain available under shared budgets.
Password/distribution/DRM/certificate-protected HWP and encrypted HWPX retain clear declarations
and available summary, without plaintext decryption. HWP 2/3, HWP 5.1, full control-aware body
semantics, rendering, editing, macro execution and sanitization are outside this subset.
See [recognition, protection states and actual version evidence](hwp.md).

## EML and MIME metadata

`email.mime` preserves header order, duplicates, folds and original physical byte ranges. Unfolded and RFC2047-decoded values have separate decoded provenance. Subject and address headers, Date, Message-ID, References, MIME descriptors, custom fields, every Received route and authentication/security headers are retained. Explicit angle-addresses outside quoted displays/comments are exposed as claims; full mailbox grammar, date normalization, route trust and anomaly analysis belong to later Rust analysis. Received indexes follow file header order, not a claim of independently verified chronology. DKIM, SPF, ARC and signed/encrypted MIME data are preserved with verification marked `not_performed`.

The parser walks bounded multipart structures, handles digest defaults and message/rfc822 or message/global nesting, and retains preambles/epilogues. Exact boundary lines avoid prefix collisions. Binary attachments retain decoded payload, media type, disposition, filename, Content-ID headers and size. RFC2231 single/continued encoded parameters, RFC2047 B/Q words, Base64 and quoted-printable are decoded with structural checks. UTF-8, UTF-16LE/BE, ASCII, ISO-8859-1, Windows-1252, complete CP949 and strict EUC-KR are supported without locale fallback. Encoded words, text bodies and RFC2231 filenames retain declared charset, payload and distinct decode states; see [Korean aliases and evidence](korean-encodings.md). Unknown charsets keep decoded bytes and return a partial unsupported status; invalid encodings, missing boundaries or ambiguous MIME controls retain prior results with diagnostics. LF-only input is accepted with diagnostics.

Identity MIME parts retain source ranges; transfer-decoded nested messages use packet identity without fictitious file offsets. Body and header byte payloads remain available even where interpretation is unsupported. HTML is returned as text, never rendered or executed. Filenames are claims and are never used for disk extraction. No links, remote content, mail servers or external executables are contacted. The shared allocation/read/decoded/depth/entry/observation/deadline limits apply across the complete message tree. This is extraction, not a mail delivery client or cryptographic verification service.

## Outlook MSG and MBOX

MSG reuses the bounded CFB reader with its own property/recipient/attachment model.
Mail `IPM.Note` objects retain Unicode/String8 with declared code pages, named and
multivalue properties, unknown values, transport headers, body-format declarations,
recipients, file attachments and embedded MSG children. Non-mail classes stay explicit;
compressed/unsupported bodies are not guessed as text. Reconstructed compound children
have virtual identities rather than invented outer-file ranges.

MBOX streams messages at validated envelope boundaries. Explicit `.mboxo` and
`.mboxrd` filenames choose their distinct `From` dequoting rules; `.mbox` remains
unconfirmed because those variants cannot reliably be inferred. Content-Length
mboxcl/mboxcl2 framing is unsupported. Each message retains ordinal, original range
and stable virtual identity; dequoted data has decoded provenance. Valid earlier
messages remain visible when later damage or a shared mailbox limit stops work.
Messages and attachments join existing search, timeline, relationship and report
workflows. Repeated Message-ID is a relationship claim, not file or author identity.
See [exact mail scope and verification inputs](mail-formats.md).

## Native archives and compressed streams

`container.archive` uses pinned libarchive with bundled zlib, liblzma and bzip2 for ZIP, TAR, 7z, gzip, bzip2, XZ/LZMA and UNIX compress streams. Member names, owners, modes, timestamps, link targets and decoded regular-file payloads are retained. Names and library claims remain separate from physical ranges. Links and unsafe names are recorded without following or writing them. Without a supplied session password, protected members remain password-required.
For ZIP, explicit credentials enable the [documented ZipCrypto and WinZip AES
combinations](protected-inputs.md), with authentication/CRC and ordinary size/path
checks before internal payload publication. Encrypted 7z/RAR and other methods remain
unsupported. Native codecs are registered individually, without external-program fallback. Library, decoder and adapter allocations share the parser ledger; sparse gaps count toward expansion limits.

## Nested extraction and evidence paths

`metaxtract_core::extract_recursive` walks archive members and document/email attachments in Rust. Native parser ledgers are shared cumulatively across backends and children. Depth, queued bytes, member size, node count, allocation, decoded bytes, reads, observations and one tree deadline are bounded; previously extracted nodes survive a limit stop. Links are never followed and child byte content is processed in memory.

Nested evidence is converted into separate canonical records with `evidence_paths()` and `canonical_records()`. Each path records member kind and ordinal, so duplicate names remain distinct. Invalid UTF-8, traversal and absolute member names use a reversible hexadecimal name; their original bytes remain in `NestedIdentity`. Ranges in decoded children refer to those virtual sources, never to fabricated offsets in the outer file. Resource limits and individual parser failures remain visible as partial-result diagnostics.

## Executable and script metadata

`binaries.metadata` reads PE headers, sections, data directories, imports, export summaries, CodeView/PDB information, resource trees and version blocks; ELF headers, sections, notes, dynamic library references and program tables; and thin/fat Mach-O headers, load commands, UUIDs, paths and version declarations. Certificate and signing data remain raw and do not establish trust. Script headers and shebangs are read without executing content. Binary timestamps remain unconverted declarations. All ranges, counts and recursive resource trees use the shared budgets.

## Fonts ebooks and package resources

`formats.resource` retains font tables and interprets TTF/OTF/TTC/WOFF naming records, language declarations, font permissions and core properties. WOFF metadata XML uses bounded zlib decoding. WOFF2 headers, private data and transformed bytes are retained, with an explicit unsupported-transform result. EPUB package/container XML, JAR manifests, APK binary XML attributes, Appx manifests and Python package metadata retain unknown fields and part identities. MOBI/Palm headers and EXTH records retain original IDs and bytes. Font glyphs, scripts, package code and external XML references are never executed or fetched.

## DICOM and geospatial metadata

`formats.dicom` reads file meta, explicit/implicit VR datasets, little/big endian values, bounded sequences and deflated metadata. Every unknown/private element retains its tag, VR and bytes. Common patient, study, device, imaging and acquisition declarations are decoded where their charset/VR is supported. Unsupported transfer syntaxes and charsets remain explicit; pixel data is described by ranges and fragment lengths rather than clinically interpreted. `formats.geo` reads GeoJSON properties and coordinates, GPX/KML XML fields, SHP records, DBF field/record bytes and GeoTIFF model/GeoKey declarations. CRS codes remain declarations; no projection sidecar, network map or coordinate conversion is assumed. Large geometry and private metadata use the same resource limits.

## Content Credentials extraction and assessment

`c2pa.manifest` retains supported JPEG APP11, PNG caBX, standalone JUMBF and root BMFF C2PA
UUID stores. C++ retains carrier/packet evidence; the scoped verifier separately evaluates claim
signatures, referenced assertion hashes, supported asset binding and local ingredient/provenance
references. Standalone associations require an explicitly selected original. Supported BMFF v2/v3
hash policies are bounded; arbitrary exclusions, Merkle bindings and remote retrieval are outside
scope. Only an explicit anchor/policy/time tuple enables C2PA certificate-chain assessment.
Profile, revocation, timestamp, identity and full C2PA conformance remain unverified.
See [C2PA carriers, policy and limitations](c2pa.md).

## Unknown fields and independent backend claims

Raw observations preserve unknown tag IDs, names, source bytes, decoded payload bytes and derived values. The bridge distinguishes already decoded UTF-8 from original Latin-1/UTF-16 bytes, preventing double conversion and keeping lossless text provenance. `independent_backend_claims()` creates a separate unresolved claim for every supported scalar/sequence observation, linked to its parser and observation ID; identical values are not merged or counted as independent agreement. Reversible raw keys retain case, punctuation and unknown names. Lossy text, opaque bytes and exact rationals stay raw until a supported interpretation is available. Claim count, value depth/nodes and text/key memory have separate limits, and exhausted claims retain earlier results and all original observations. Fixed scores describe interpretation provenance, not authenticity or statistical probabilities. OLE streams and nested payloads retain typed virtual source identities.

Non-UTF-8 tag, namespace, encoding and packet identities use reversible `~raw-bytes:` hexadecimal escaping across the bridge. Literal identities starting with that reserved prefix are escaped too. `original_identity_bytes()` recovers the exact identity bytes; invalid names cannot discard an otherwise recoverable extraction run.

Application preview requests opt into `media.decode`, `pdf.preview` and `document.preview`
through the bundled worker. Normal metadata scans do not decode previews by default. The
reviewed FFmpeg decoder allowlist additionally enables native BMP/GIF/TIFF/WebP implementations
without external codec plugins, programs, network protocols, GPL or nonfree components. PDF
text preview decodes one selected page using supported embedded ToUnicode CMaps and the existing
unmodified Standard-14 ASCII fallback. Checked UTF-16BE mappings can include Korean, other Unicode
and ligatures; unsupported/ambiguous maps retain raw codes and reasons rather than guessed text.
It does not render layout or perform OCR. See [selected-page PDF preview](pdf-preview-revisions.md).
