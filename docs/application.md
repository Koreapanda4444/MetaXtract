# Rust application

[English](application.md) | [한국어](application_KR.md)

Build both the command-line application and bundled parser:

```bash
cargo build -p metaxtract-cli -p metaxtract-worker --locked
cargo run -p metaxtract-cli --locked -- --help
cargo run -p metaxtract-cli --locked -- scan /path/to/evidence --case investigation.mxcase --progress
cargo run -p metaxtract-cli --locked -- case history investigation.mxcase
cargo run -p metaxtract-cli --locked -- verify investigation.mxcase
```

Use `.exe` on Windows. Cargo launches configure native library search paths automatically. Standalone binaries require
`metaxtract-worker` plus the shared libraries and notices described in [dependencies](dependencies.md). `inspect FILE` creates an isolated temporary case. `compare CASE
OLD_SCAN NEW_SCAN` compares persisted scans. Case commands create/open information, history and
notes. Output is JSON; scan progress goes to stderr. Input paths retain native OS path units.

Scans persist records incrementally into a single-file case. A separate `.scan.sqlite` journal
retains active checkpoints; preserve it while a scan is paused. Resume using the original source,
`--resume RUN --scan CASE_SCAN_ID`, the same case and `--journal PATH` if customized. Completed
results are replayed with atomic receipts to close interruption gaps without duplicating records.
The journal must differ from the case and output files are excluded from discovery.

Content recognition validates the container and document roots rather than trusting extensions.
HWP 5.0 record/summary and HWPX/OWPML package metadata have a dedicated supported subset;
protected content and unsupported versions retain evidence without a plaintext claim.
See [HWP/HWPX version scope](hwp.md). Korean header/body/attachment and OLE property text
uses complete CP949 or strict EUC-KR with original bytes and explicit failure states;
see [Korean encoding policy](korean-encodings.md).

For supported PDF, ZIP or encrypted DOCX/XLSX/PPTX, use
`inspect FILE --input-password-stdin` or the same option on `scan`. The original
`--pdf-password-stdin` remains an alias. Supply a UTF-8 password on stdin; one final
line ending is removed. Explicit empty input attempts an empty password. In the
scan queue, enable **PDF / ZIP / Office password (next scan roots only)** and use
the masked input. Submission consumes the password for the submitted root selection;
other queued scans and nested inputs do not inherit it. Credentials use the isolated
worker's anonymous pipe and are absent from request files, results, cache, settings
and history. Authenticated scans bypass the cache and reject checkpoint/incremental
reuse, so a new operation requires re-entry. Verifier failure may mean a wrong
password or damaged data; decryption does not authenticate an author or remove PDF
permissions. See [exact protected-input combinations and verification](protected-inputs.md).

For Outlook messages, inspect `.msg` normally. For MBOX, use an explicitly declared
`.mboxo` or `.mboxrd` filename; an ordinary `.mbox` keeps provisional boundaries and
an unconfirmed variant instead of silently choosing quoting rules. Messages and
attachments join the existing search, timeline and relationship views; duplicate
Message-ID values do not establish byte identity. See [mail formats](mail-formats.md).

PDF inspection also reports `cms_integrity` for detached `adbe.pkcs7.detached` and
`ETSI.CAdES.detached` signatures. The verifier requires an exact checked Contents gap and
four ordered ByteRange entries, then verifies CMS signed attributes and the digest/signature
against those original bytes. `valid_for_signed_revision` does not cover a later unsigned
tail; inspect `unsigned_tail_bytes` and `covered_end_is_current_eof`. Malformed CMS,
unsupported subfilters and resource limits have distinct outcomes. Checks are bounded to
32 signatures, 2 MiB CMS and 64 MiB signed bytes, within the scan's stricter budgets.
Certificate trust remains unknown without explicit trust anchors. Timestamps, revocation
and the truth of the document contents are not established by a valid CMS signature.

Add `--pdf-trust-roots roots.pem` to `scan` or `inspect` to evaluate the certificate path
against that PEM bundle (up to 16 certificates / 128 KiB). Desktop scans provide **Choose
PDF trust roots (PEM)** and **Clear PDF trust roots**. The evaluator uses no system roots,
network issuer discovery, OCSP or CRLs. It checks a strict X.509 path, signatures, validity
at the recorded evaluation time, chain constraints and signing key usage. A restricted EKU
requires a separate document policy and remains unknown. `--pdf-verification-time UNIX_SECONDS`
sets an explicit UTC evaluation time; otherwise the worker records the current time.
Configured-anchor scans bypass the metadata cache so a later run reevaluates validity.

Use `analyze CASE SCAN --view signatures` or **Analysis → PDF signatures** to review integrity,
current-file coverage, certificate path, subjects, issuers, validity dates, fingerprints and
chain errors with their supporting observations. Certificate path validity is separate from
CMS integrity. Revocation and a trusted signing timestamp remain unknown; this evaluation
does not establish a legal signature profile, signer identity or document truth.

Content Credentials assessment accepts embedded JPEG/PNG and supported MP4/MOV/HEIF/HEIC/AVIF
stores, or an explicitly selected standalone `.c2pa` manifest and original asset. Use
`analyze CASE SCAN --view c2pa` for stored results or **Analysis → Content Credentials (C2PA)**.
To assess a new association in an existing writable case:

```sh
cargo run -p metaxtract-cli --locked -- c2pa verify selected.c2pa --case investigation.mxcase --original original.bin
cargo run -p metaxtract-cli --locked -- c2pa verify signed.mp4 --case investigation.mxcase
```

Selected sources are privately snapshotted and rehashed before saving a new assessment scan;
filenames and directories never associate a standalone manifest with an asset automatically.
A missing asset is `external_asset_required`. Raw JUMBF/CBOR/JSON and supporting observations
remain available. Claim signatures, assertion hashes, supported content binding, local ingredient
references and local provenance links have separate states. Supported BMFF v2/v3 bindings enforce
their exact supported mandatory exclusions and offsets; extra exclusions, Merkle policies and
remote resources remain unsupported or unverified.

C2PA certificate trust is unknown by default. `--trust-roots PEM --policy-id ID
--verification-time UNIX_SECONDS` must be provided together to assess only those explicit
anchors at that time. There is no system-root lookup, automatic evaluation time or network fetch.
Certificate profile, revocation, timestamp, signer identity, full C2PA conformance and content
truth remain outside this result. A successful signature or chain is not a single overall
provenance verdict. See [C2PA scope, supported carriers and limits](c2pa.md).

## Analysis and delivery

**Independent analyses** runs timeline, findings, exact duplicates, visual
similarity, geography and content similarity with separate Run/Cancel controls,
progress and result pages. Cancelling one preserves other completed jobs. Rows
open supporting case records; group members and comparison field/claim details
load separately. Similarity pairs reuse the authorized worker preview. The map
shows the current page; GeoJSON/KML exports read all pages. Changed query/options,
selection or case revision invalidates current presentation. Disable this mode
to use the bounded detailed report preview for small cases.

CLI responses declare `metaxtract.analysis-page.v1` or
`metaxtract.comparison-page.v1`: `summary` describes the full attempted scope,
`page` has bounded items and `next_offset`. Check status and format; no page is not
verified empty coverage. Existing case/slice APIs are unchanged. Each invocation
runs a new fixed job; later page requests rerun the query against the current case.

```sh
metaxtract analyze CASE SCAN --view timeline --offset 0 --limit 64 --progress
metaxtract analyze CASE SCAN --view duplicates --section exact_members --group 'Sha256:DIGEST'
metaxtract analyze CASE SCAN --view similar --threshold 8
metaxtract analyze CASE SCAN --view locations --section clusters --radius 100
metaxtract analyze CASE SCAN --view content --source-root ORIGINAL_FOLDER --threshold 800
metaxtract compare CASE BEFORE_SCAN AFTER_SCAN --section changed --limit 64
metaxtract compare CASE BEFORE_SCAN AFTER_SCAN --detail-before RECORD_ID --detail-after RECORD_ID --detail-section fields
```

Content reads require an explicit file/directory and verify recorded SHA-256/size
and file identity through the existing read-only capability root. No permitted
fingerprints is `NotRun`; virtual members stay unavailable. Ctrl+C cancels work
and cleans private indexes. Exit codes are cancellation 130, resource limit 6,
failure 5 and not run 7. Distinct budgets are `--max-records`, `--max-input-bytes`,
`--max-working-bytes`, `--max-temp-bytes`, `--max-results`, `--max-result-bytes`,
`--max-comparisons` and `--timeout-ms`. Buffer limits are not an OS RSS promise.
Actual evidence reads, including reads before failure/cancellation, appear in
`evidence_input_bytes` and total charged input bytes.

Scan media and `.xmp` sidecars together, then use `analyze CASE SCAN --view relationships`
or the desktop relationship graph. XMP fields retain their own source file and raw packet.
Same-folder filename matches are candidates; multiple originals stay explicitly ambiguous.
Shared XMP DocumentID/OriginalDocumentID values retain both observation identifiers and are
declared metadata relationships, not proof of authorship. Original fields are never overwritten.

The same graph associates Live Photo stills and movies using Apple MakerNote/QuickTime content
identifiers. Filename-only pairs remain candidates, and contradictory identifiers block that
fallback. Scan Google Takeout JSON beside the originals: its declared title identifies the file
within that folder even when the JSON filename was truncated. Reported capture time comes from
`photoTakenTime`, not export creation time. Reported coordinates retain their JSON source;
zero/zero is flagged as ambiguous. Raw JSON is preserved, malformed exports receive diagnostics,
and album-only JSON does not establish a media association. All links remain unconfirmed.

Use the scan ID returned by `scan` or `case history`:

```bash
cargo run -p metaxtract-cli -- search investigation.mxcase SCAN_ID --query 'mime:png' --limit 128
cargo run -p metaxtract-cli -- export investigation.mxcase SCAN_ID selected.csv --format csv
cargo run -p metaxtract-cli -- redact investigation.mxcase SCAN_ID private.jsonl
cargo run -p metaxtract-cli -- report investigation.mxcase SCAN_ID report.html --analyst Analyst
cargo run -p metaxtract-cli -- analyze investigation.mxcase SCAN_ID --view timeline
cargo run -p metaxtract-cli -- bundle export investigation.mxcase snapshot.zip
cargo run -p metaxtract-cli -- bundle open snapshot.zip reopened.mxcase
```

Search supports the structured grammar in [analysis](analysis.md); `--cursor` accepts the previous
page's `next` JSON and `--save NAME` persists the typed filter. `--order path|size|insertion` is
shared by search and exports. `redact --preview RECORD_ID` returns changes without writing a file.
A custom `--profile FILE` uses the existing redaction JSON schema; originals remain untouched.
`import CASE INPUT --kind jsonl|python|python-bundle` imports earlier scans and reference cases.

`keygen PRIVATE PUBLIC --name NAME --password-stdin` creates an encrypted Ed25519 private key.
Feed a password via stdin; a password argument is deliberately unavailable. For unattended usage,
`METAXTRACT_KEY_PASSWORD` is also accepted. Keep the public PEM independently trusted. `sign INPUT
SIGNATURE --key PRIVATE --password-stdin` signs exact bytes; `verify-signature INPUT SIGNATURE
PUBLIC` verifies them. Bundle export and reports accept the same key options. Signed reports
require `--receipt FILE` so their digest manifest and signature survive independently of console
output. Existing output files are never overwritten. Bundle verification distinguishes internal
integrity from independently trusted signatures; supply `--public-key PUBLIC` to authenticate.

## Command output contract

Successful commands write one JSON object to stdout: `{"ok":true,"command":"search","result":...}`.
`--pretty` changes whitespace only. Help is human-readable. Errors write one JSON object to stderr
with `ok:false`, `error.kind`, `error.message` and `error.exit_code`; stdout stays empty.
`--progress` emits command-specific JSON lines to stderr: scan events use
`{"event":"scan","data":...}`, batch events use `{"event":"batch_sanitize","data":...}`,
and monitoring reports `monitor_progress` with coverage fields.
Unknown options, duplicate flags and excess positional arguments are rejected before case mutation.
Native paths are accepted for filesystem arguments; search text must be UTF-8.

Exit codes: **0** completed; **2** invalid arguments; **3** I/O or application failure; **4** invalid
data/integrity; **5** completed file workflow with failed/unstable files; **6** durably paused; **130** cancelled.
`verify-originals` also emits a completed result envelope and exits 4 when any original fails
verification; inspect `verified`, file counts and issues. A partial or paused scan still emits its successful result envelope, counts and checkpoint IDs.
A closed output pipe exits cleanly. `case history` and `search` return `items` plus `next`;
restart pagination after a case revision change. `--pause-after N` pauses cooperatively after at
least N completed files (already running work may finish); retain the journal and resume with the
returned run/scan IDs. Abrupt OS interruption leaves the journal available for recovery.

## Rust desktop

```bash
cargo build -p metaxtract-worker --locked
cargo run -p metaxtract-gui --locked
cargo run -p metaxtract-gui --locked -- investigation.mxcase
```

The native desktop starts with New/Open, recent cases, read-only opening, scan history, title and
notes. Writes persist in the local case; Save copy creates and verifies a consistent portable
snapshot before reopening the copy. The original case is retained. A bounded path picker accepts
typed paths and native directory entries without launching another program. Recent paths are
stored in the operating system's MetaXtract configuration directory.

Korean text uses Malgun Gothic on Windows, Apple Gothic/Apple SD Gothic Neo on macOS, or installed Noto Sans
CJK/Nanum Gothic on Linux. Set `METAXTRACT_FONT_PATH` to an installed TrueType/OpenType font if
needed. Font loading is bounded to 128 MiB per file, including system TTC collections larger
than 32 MiB. Malformed or non-Hangul overrides fall back to a usable system font. Installed
desktop acceptance checks Hangul glyph availability in both proportional and monospace text.
Linux requires a desktop display, OpenGL and libxkbcommon's X11 runtime
(`libxkbcommon-x11-0` on Ubuntu/Debian); `--smoke` opens the actual window and exits
after several rendered frames for installation checks. Case operations execute in background jobs
so the interface remains responsive. Original application artwork is preserved.

### Streaming scan queue

Open a writable case, choose **Scan queue**, browse to a file/directory and add it to the queue.
Up to 64 sources are queued with 1–32 workers per scan. Progress and counts update while each
completed file is persisted. **Pause** preserves a resumable checkpoint and holds the remaining
queue; **Cancel scan** marks the current scan cancelled. Queue removal affects waiting sources
only. Reopen the case and use **Resume checkpoint** for paused/interrupted scans; the receipt
selects the original source and journal with native paths and verifies their session binding.
Closing the window first pauses active work and waits for its checkpoint to finish. Waiting sources are saved per case and restored in a held queue after reopening. The welcome
page offers recovery after an interrupted temporary session. Durable active-scan checkpoints
remain in the separate journal. Reorder or remove selected waiting sources without affecting
the active scan. The latest 256 file events, skipped entries and first 64 failures are visible.

### Quick analysis and desktop preferences

Use **Quick analysis**, choose **Choose file** (multiple selection) or **Choose folder**, and
analysis starts without a case-creation step. Dropping files/folders into the window also starts
an analysis or adds them to the current writable queue. Results open in **Records**; the first
file is selected automatically. Inputs, evidence values and native paths retain their original data.

Quick analysis uses a temporary local workspace. **Save as case** keeps the case and scan journal
at the chosen destination; closing or replacing an unsaved session offers Save/Discard/Keep working.
Cleanly discarded temporary data is removed. After a crash, pending temporary sessions appear under
**Recover pending scans**; resumed queues stay held until **Continue queue** is chosen.

The toolbar selects Korean or English, System/Dark/Light appearance and 75–200% UI scale.
Window geometry, navigation width, record order and scan display preferences are saved locally.
The sidebar provides recent files, folders and cases; the star toggles a persistent favorite.
**Notifications** provides error details, a copy action and recovery guidance. Native dialogs
use the platform's file picker (the Linux desktop needs an XDG portal provider).

### Paged results and selections

**Records** loads 64 lightweight headers per page, with path/size/discovery ordering and previous/next
controls. A changing case invalidates old cursors and restarts paging explicitly. The first page
refreshes during a scan. Opening one row loads only that full record. Checkboxes or Ctrl/Cmd-click
select up to 64 record IDs across pages; the count stays visible. Selected CSV/JSONL exports use
those exact IDs within the selected scan, including when several records share a path.
**Replace selected annotations** writes the entered note/tags for the entire selection in one
audited transaction. Existing annotations are replaced. Clear the selection before a different
batch. The structured CLI also accepts `id=NUMBER` for an exact record selection.

### Verified previews

Opening a native record reconnects its original source when its path belongs to a source root
previously authorized on this computer. Other cases require choosing the original once; nested
members require an independently extracted file. Every source must match the recorded size and
SHA-256 before decoding. Verification streams an immutable temporary snapshot and uses the bundled
worker. PDF sources may be up to 1 GiB; other previews retain the 64 MiB source limit. Hex is
limited to 64 KiB and text to 32 KiB. A path in an imported case alone does not authorize a preview.

C++ decodes JPEG/PNG/BMP/GIF/TIFF/WebP and supported media codecs to their first RGB frame
(longest side 256 pixels); audio shows first-frame decode information. Unsupported codecs and
unapplied display transforms are identified. OOXML/ODF previews show bounded body text.

For PDF, select a one-based page and choose **Load page**, or run
`preview CASE RECORD_ID FILE --page N`. Only that page's content and used mappings are decoded;
the page total remains the document's declared count. Embedded ToUnicode CMaps support checked
1–4 byte codes, UTF-16BE destinations, surrogate pairs and character sequences. The unmodified
Standard-14 ASCII fallback remains available. Unsupported or ambiguous mappings preserve raw
codes and an explicit reason; no text is inferred from glyph shapes. This is content-order text,
not page layout or OCR. **Cancel preview** interrupts verification and the worker. Full metadata
stays in the case. See [PDF preview and internal revisions](pdf-preview-revisions.md).

`analyze CASE SCAN --view revisions` and the PDF revision view compare supported complete Info,
XMP and attachment snapshots from validated xref/Prev states. Partial or redacted snapshots do
not prove deletion. These are internal metadata changes, not reconstructed editing chronology.
Changed engine fingerprints require a new scan instead of resuming an old parser checkpoint.

Scan results retain the first 64 file-error summaries in `result.errors`; total failures remain in
`summary.failed`, and the complete per-file receipts stay in the case. Progress events also carry
`data.error`. A bundled-worker fingerprint mismatch explains that the application and worker
must be rebuilt together.

### Record inspection

A focused record has **Raw**, **Normalized**, **Provenance**, **Conflicts** and **Diagnostics** tabs
alongside Preview. Raw observations retain original values/encoded bytes, parser identity, packet,
stream and source ranges; interpretation is shown separately. Normalized claims show confidence,
resolution and supporting/contradicting observation IDs. Imported records are analyzed on a
read-only in-memory copy; failures leave the original available. Field lineage resolves exact
links, and conflict alternatives navigate to their claims. Large lists render only visible rows.
Detail JSON is capped at 16 KiB per view and binary previews at 128 bytes; complete data stays in
the case and exports.

### Search and comparison

**Search & compare** applies structured queries to the selected scan. Use whitespace AND, quoted
values and `-` negation, or the optional typed JSON editor for bounded AND/OR/NOT trees. Facet
summaries show MIME/status/claim/tag counts and explicitly indicate additional groups. Named
filters persist their full typed criteria; loading rebinds them to the selected scan. Legacy
criteria stay preserved and unknown status/query syntax requires manual review.

The comparison tab offers labeled before/after scan selectors and an optional shared restriction. It retains
the compared IDs, query and case revision, distinguishes added/removed/changed/moved records,
and opens each changed field's before/after value beside semantic claim changes. Binary changes
use length and SHA-256 rather than large byte arrays. Pause active scans for a consistent
comparison; a revision change aborts the operation.

### Analysis views

**Analysis** includes whole-case totals, a revision-bound dashboard, provenance-linked timeline,
offline longitude/latitude plot, exact hash groups, visual similarity and severity-filtered findings.
The current record filter or selected IDs define the analysis scope. File completion/failure counts
are persisted atomically with scan status and survive reopening; older imports may lack these counts.
GeoJSON/KML export contains all valid locations. The plot caps drawn points at 5,000 and exposes
all samples in the paged display. Invalid coordinates stay in diagnostics. Tracks require explicit
path-to-group assignments and resolved time zones; points are never linked by guesswork.

Enable **Decode previews** on a new scan to retain bounded native-decoded image fingerprints for
visual comparisons. Missing fingerprints are shown as coverage gaps. Similarity and anomaly flags
are leads for review and do not establish common authorship or tampering.

## Export and tools

Configured CSV adds file/claim/raw-tag columns, ordered labels, typed value states,
a five-row preview and reusable JSON/preset settings. CLI `export` and `redact`
accept the same `--columns CONFIG.json`. Preview display limits do not truncate the
exported search scope. See [CSV column configuration](csv-exports.md).

The desktop **Export & tools** menu runs CSV/JSONL exports for the current filter or selected IDs,
custom redaction previews/profile saving, English/Korean/bilingual HTML/JSON reports and optional comparison
baselines. Redaction creates derivatives; the stored originals remain available. Signed reports
require a separate new receipt path. **Verify report receipt** checks the report's exact bytes and
signature against an independently trusted public PEM. The CLI equivalent is
`verify-report REPORT RECEIPT PUBLIC_PEM`.

Reports read the full chosen scope in pages and write HTML or versioned
`metaxtract-investigation-report-v2` JSON sequentially. Each analysis has its own
coverage and completion state; a limited optional analysis produces a clearly
partial report while retaining completed sections. Metadata or case-integrity
failure prevents publication. Content similarity requires the explicit checkbox
and source root (CLI: `--source-root ROOT`); it never opens evidence merely
because a report was requested. Report progress and cancellation share one overall
deadline, and cancellation leaves no published partial file. See
[report resource limits](analysis.md) for CLI budget options and measurement scope.

Reports include `advanced_verification` summaries derived from the same PDF signature, C2PA and
internal revision assessments as the desktop and `analyze` views. `--language en|ko|bilingual`
changes labels without changing machine states. Profiles apply before these summaries: hidden
certificate identities, fingerprints, historical Info/XMP and encoded payloads stay withheld;
redacted partial history cannot prove a deletion. Generating a report does not rerun verification
against an absent original. See [advanced report scope and privacy](advanced-verification.md).

Encrypted Ed25519 keys, exact-file signatures and trusted verification use masked password input;
the input is cleared when an operation starts and key passwords are never saved in preferences.
Public identities can be named and registered in a writable case. Complete portable case bundles
include original metadata/notes/annotations, irrespective of record filters or redaction settings;
they do not contain original evidence files. Bundle reopening creates a new destination. JSONL,
Python case and Python bundle import append to an existing writable case.

Audit verification accepts an optional independently retained anchor, exports the current anchor
and pages activity by sequence (128 entries per request). Parser diagnostics show current build
fingerprint, native registry/library versions, worker availability and stored scan engine details.
An engine change requires a new scan rather than resuming checkpoints under different parsers.

Background operations keep the UI responsive. Output paths must be new; existing files are not
overwritten. Pause an active scan before reports, bundle operations, imports or case switching.

## Investigation workflow

1. Extract the complete native package, launch the desktop and create a case outside the app
   folder. Keep original evidence in its own directory and record the package's build commit.
2. Add evidence to **Scan queue**. Enable **Decode previews** when visual similarity is needed.
   Retain the case and its `.scan.sqlite` journal while scans are active or paused.
3. Review record status, diagnostics, Raw and Provenance before using normalized claims. Review
   conflicting values and partial coverage in **Analysis**. Filters and selections restrict an
   operation; they do not remove other case records.
4. Pause the scan before reports or snapshots. Keep an unredacted record export for internal review
   and preview a separate redacted derivative when needed. Metadata redaction does not sanitize
   information embedded in an original evidence file.
5. Retain the case snapshot, original evidence and independently trusted public key/report receipt.
   Reopen the snapshot into a new case and verify it before removing a working copy. A portable
   case snapshot contains the database; original evidence is managed separately.

The examples below run the source checkout through Cargo. For a packaged application, use
`./MetaXtract --cli` on Linux or `.\MetaXtract.exe --cli` in Windows PowerShell before the same
command arguments; macOS CLI paths are listed in [packaging](packaging.md). Use the returned IDs
for following operations.

```text
cargo run -p metaxtract-cli --locked -- scan evidence --case investigation.mxcase --progress
cargo run -p metaxtract-cli --locked -- case history investigation.mxcase
cargo run -p metaxtract-cli --locked -- search investigation.mxcase SCAN_ID --limit 64
cargo run -p metaxtract-cli --locked -- verify investigation.mxcase
cargo run -p metaxtract-cli --locked -- report investigation.mxcase SCAN_ID report.html --analyst Analyst
cargo run -p metaxtract-cli --locked -- bundle export investigation.mxcase snapshot.zip
cargo run -p metaxtract-cli --locked -- bundle verify snapshot.zip
cargo run -p metaxtract-cli --locked -- bundle open snapshot.zip reopened.mxcase
```

**Import an earlier case:** create a writable Rust case, choose **Import into case**, and select
Python case/JSONL/Python bundle as appropriate. The CLI equivalent is `case create new.mxcase`,
then `import new.mxcase old.mxc --kind python`. Review the returned scan IDs and run `verify`
on the destination. Source cases stay unchanged; original imported rows and unsupported filter
syntax remain available for review. A signed Python bundle requires an independently trusted key.

**Recover an interrupted scan:** reopen the original case, retain its journal and evidence root,
then choose **Resume checkpoint**. CLI users supply the original `--resume RUN --scan SCAN_ID`
and custom `--journal PATH`, if any. An engine mismatch requires a new scan. If the journal was
lost, completed case records remain readable but the missing checkpoint cannot be reconstructed.

## Original verification, evidence delivery and cache

```bash
cargo run -p metaxtract-cli --locked -- scan evidence --case investigation.mxcase --include-hidden --decode-previews --cache on
cargo run -p metaxtract-cli --locked -- verify-originals investigation.mxcase SCAN_ID evidence
cargo run -p metaxtract-cli --locked -- export-evidence investigation.mxcase SCAN_ID evidence selected.zip --query 'path=evidence.txt'
cargo run -p metaxtract-cli --locked -- verify-evidence selected.zip
cargo run -p metaxtract-cli --locked -- analyze investigation.mxcase SCAN_ID --view locations --format geojson --output locations.geojson
cargo run -p metaxtract-cli --locked -- analyze investigation.mxcase SCAN_ID --view similar --threshold 8
cargo run -p metaxtract-cli --locked -- doctor --case investigation.mxcase
cargo run -p metaxtract-cli --locked -- cache purge investigation.mxcase.cache.sqlite
```

The desktop Workflows menu exposes original verification, selected evidence export, archive
integrity verification and cache purging. Scan queue options include hidden files, file limits
and cache use. Preview decoding during a scan is opt-in and retained decoded frames enable
visual similarity. Missing previews and conflicting orientation remain explicit coverage gaps.

A source root is authorized by the operator; case paths never authorize arbitrary disk access.
Original verification reopens regular root files within that root, refuses symlinks and compares
recorded size and SHA-256. Nested virtual records are counted separately and never opened as OS
paths. Selected evidence export requires physical root records; filter nested records out first.
The resulting ZIP contains typed metadata and unchanged original bytes, including their embedded
private metadata. It is distinct from a redacted metadata export and a portable case snapshot.
`verify-evidence` validates the complete canonical inventory and hashes without extracting files;
this proves internal integrity. Use `sign` and an independently trusted public key for authenticity.

Repeated exports of an unchanged case use fixed ZIP timestamps; snapshot `created_ms` is the case
content's last update time, not the wall-clock export time. The separate bounded cache stores raw
extraction results under content, engine and policy identities. `--cache off` bypasses it. Purging
accepts only a dedicated existing cache database and preserves case records and scan checkpoints.

### File workspace and visual investigations

The **Files** workspace places the resizable source explorer, file table and inspector together.
The table provides global ascending/descending size and path ordering, MIME/status group ordering,
modified UTC dates and page-local collapsible groups. Sort and filter changes restart keyset paging.
Right-click a filename to copy its path, inspect, export selected records or queue authorized originals
for another scan. Reanalysis creates a new scan and preserves previous evidence.

The inspector starts with a summary and categorized EXIF/GPS/XMP/document/media fields. Search covers
field names and textual/typed values; right-click copies the complete name, value or JSON up to 1 MiB.
Larger values require export. **Advanced evidence and diagnostics** retains raw, normalized, provenance,
conflict and diagnostic views. The provenance diagram links parser, original tag and normalized claim;
click a raw node to open its recorded observation. Zoom affects the bounded preview, not native decode
resolution. Previous/next file controls cross result pages.

The Files search bar applies after a short delay; **Conditions** builds AND/OR/NOT groups without JSON.
An empty AND matches all records and an empty OR matches none. **Set key** applies a custom canonical
claim key. Named filters preserve base restrictions; switching to advanced JSON preserves the full query.
**Reset filters** removes both base and expression restrictions. Scan comparison uses labeled scan
selectors, the same search scope and highlighted before/after values. Analysis items link back to files.

The dashboard shows file-type distribution and analysis coverage, extraction statuses and findings.
Timeline date filters require UTC dates or timezone-qualified ISO timestamps; unresolved times remain
separate. The offline coordinate plot supports panning, clusters and explicitly assigned track groups.
Duplicate review offers paired, size/SHA-256-verified previews of locally authorized originals. Findings
keep extraction status, anomaly severity, conflicts and parser diagnostics distinct.

**Relationships** indexes the complete current query/selection in a temporary disk-backed index.
The 200-node/4,000-link limits apply to a displayed neighborhood, not to the analyzed input.
Search the whole index, expand groups or change the focused file to page through other members.
Digest/size agreement and shared metadata remain distinct evidence; neither proves authorship.
Role anchors and spanning stars avoid constructing every pair. See [relationship coverage](relationships.md). **Changes across scans** tracks one evidence path across
2–16 selected scans, ordered by scan start time, with field and claim changes. Missing records do not prove
file deletion; equal paths do not prove identity. Graph/history snapshots retain their scan IDs and case
revision. Rebuild them after changing scope or evidence. These views do not alter original records.

### Commands, delivery and task history

| Shortcut (Ctrl on Windows/Linux; Cmd on macOS) | Action |
|---|---|
| O / Shift+O / N | Open case / Quick analysis / New case |
| F / E / Shift+A | Focus file search / Export / Analysis |
| K or Shift+P | Search commands; Enter runs the first match; Escape dismisses |

**Export and tools** groups existing operations under Export, Privacy and security, Case management and Diagnostics. Choose CSV/JSONL/HTML/JSON, Whole scan/Current filter/Selected records, then a new destination. Existing files are never overwritten. Reports select baseline scans from a list. Sensitive delivery/verification dialogs review case, scan, paths and signing/trust scope.

The redaction form supports privacy/all-metadata presets, selector rules, Remove/Mask and focused-record preview. Advanced JSON remains available. These export changes preserve source files and stored originals. Full-case bundles include original metadata; export filters/redaction do not silently apply to case copies.

**Saved presets** retains up to 32 named search, analysis-radius and export/redaction settings. Passwords, private keys and file destinations are excluded. ID filters require the original case/scan; field filters can bind to the current scan. Applying preserves the current selection and tab.

**Notifications → Task and error history** retains up to 512 bounded entries across restarts, with search, errors-only filtering and copying. Interrupted tasks are identified after restart. Local `history.json` beside `desktop.json` may contain file paths and error text; handle it like investigation settings.

The Case workspace's version panel offers **Check for updates**. Only a click contacts the official GitHub latest-release endpoint, with timeout/response limits and no evidence upload. Review the official download/checksum page; downloads and installation require your action. Close scans and back up cases before following the [installation guide](packaging.md).

Sanitized image copies
----------------------
`cargo run -p metaxtract-cli --locked -- sanitize INPUT OUTPUT` (GUI: Export and tools → Create sanitized copy)
creates a new JPEG, PNG, WebP or supported static HEIC/HEIF/AVIF copy. The default
removes supported non-rendering metadata; `--image-remove location`, `identity`,
`dates` or comma-separated combinations select groups, while `all` is used alone.
For example, location removal retains supported camera/date/exposure/copyright
metadata and removes known EXIF/XMP/IPTC location duplicates. `--preview` verifies
proposed changes and returns a receipt without publishing the requested output.
The desktop exposes the same policy selection and preview before copy creation.

Encoded image data, orientation, resolution, color profiles and supported animation
or HEIF rendering relationships remain protected. HEIF uses a compact item-graph
repacker without re-encoding or copying removed payloads. Unsupported or ambiguous
layouts are refused. Source identity, hashes, independent normal-parser re-extraction
and protected rendering digests are checked before atomic no-overwrite publication.
Signature invalidation requires explicit consent. Visible content, retained profiles
and unknown metadata remain outside a guarantee of anonymity. See
[image policies and exact limitations](image-policies.md) and
[HEIC/HEIF/AVIF support](heif-sanitize.md).

Document property copies
-----------------------------
The same command and GUI also accept unencrypted PDF, OOXML and ODF packages.
Choose document property groups with `--remove author,title,description,dates,custom,application`;
all groups are selected by default. PDF Info/catalog XMP and package property XML
are rewritten; historical PDF objects and ZIP comments/extra fields are not copied.
PDF protected object graphs (including encoded content/resources) and non-property
package member bytes are compared before/after. Encrypted PDFs/ODF, ambiguous members,
DTD property XML, unsupported layouts and exhausted budgets fail without publication.
Document signatures require explicit invalidation consent. Signature fields may
remain and are invalid for the transformed copy. Body text, comments, revisions,
macros, attachments, nested metadata and visible content remain outside this scope.

Verified output publication
-------------------------
Sanitized output is first written to a private temporary file next to its destination.
The bundled normal parsers independently re-extract original and candidate, compare
detected format, verify the candidate's SHA-256 and require complete, stable root
records. The receipt lists changed/removed and remaining observed fields (up to 256
per list; truncation is explicit), without copying private values into the receipt.
Rust then checks the original's identity/full hashes again and atomically publishes
with no-clobber semantics. Failure or cancellation drops the candidate. A successful
receipt proves these checks, not that every possible identifying fact was found.

Batch metadata-removal copies
----------------------------
Use `sanitize-batch create JOB OUTPUT [INPUT...]`, optionally adding `--folder ROOT` or
`--case CASE --scan SCAN --source-root ROOT --query TEXT`, then `sanitize-batch run JOB`.
The desktop's batch-copy panel provides the same file/folder/search selection, output folder,
filename suffix, collision policy and explicit signature consent. `status`, `resume`,
`--retry-failed` and `--stop-after-files N` preserve a fixed, reviewable selection.

Each file has its own state and immutable receipt. Cancellation leaves unattempted rows pending;
unsupported or damaged input does not hide other successes. Resume rechecks original/copy hashes
and committed receipts, and never overwrites an existing output. A copy published without a
committed receipt is preserved for review. Job files contain source paths and hashes.
See [batch workflow, limits and recovery](batch_sanitize.md).

Incremental rescanning
---------------------
`cargo run -p metaxtract-cli --locked -- rescan ROOT --case CASE --baseline SCAN_ID`, or Scan queue → Rescan selected scan,
creates a new scan while retaining the baseline. Each selected file is reopened and fully hashed;
cache reuse independently checks engine/options/native filename/content. Restoring a modification
time cannot authorize a stale result.

Inventories use `<case>.inventory.sqlite`, compared in indexed pages of 128 entries with a 4 MiB
retained-page budget. A version-two receipt anchors the inventory nonce, root, engine/options,
counts and full SHA-256 seal; it no longer embeds a 10,000-file/4 MiB inline inventory. Older
version-one inline receipts remain readable. Missing, corrupted, unsealed or incompatible
baselines leave comparisons unverified. Confirmed additions/removals require complete compatible
coverage. Keep the sidecar if later rescans need that baseline; the case remains readable without
it. See [inventory integrity and large-scan limits](large_scans.md).

Optional directory monitoring
-----------------------------
Monitoring is off by default. Choose Scan queue → Monitor selected directory, or
`cargo run -p metaxtract-cli --locked -- watch ROOT --case CASE [--interval-ms 5000 --polls N --progress]`. CLI monitoring
continues until interrupted unless a positive poll count is supplied. The GUI offers
pause/resume/stop and ends the watch on case/window close. Notifications request capability-based
rescans; analysis still reopens and fully hashes originals through the normal scanner.

`<case>.monitor.sqlite` retains discovery/comparison cursors, the active file offset and a fixed-size
content checkpoint. Work advances across polls: chunks are at most 1 MiB, within 64 MiB of source
bytes, 512 work steps and 10 seconds per poll. The old 32 MiB per-file monitoring ceiling does not
apply. The chunk-chain identity includes ordered positions/lengths; it is not a standard whole-file
SHA-256 or an extraction-cache key. Unix ctime and available Windows ChangeTime detect source
changes; a missing change token cannot justify a multipoll stability claim.

Restart and pause gaps, permissions, mutation, limits and queue overflow remain explicit through
progress/coverage reasons and rescan requests. An incomplete cycle cannot prove removal. Discovery
restarts when directory handles cannot survive process restart, and an interrupted active file
rechecks its prefix. Case/journal/inventory/monitor/cache and their SQLite auxiliary files are
excluded. See [durable monitoring and coverage gaps](large_scans.md).
