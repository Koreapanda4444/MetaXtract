# Rust metadata analysis

[English](analysis.md) | [한국어](analysis_KR.md)

`metaxtract-analysis` consumes typed `ExtractionRecord` values independently of native parsers.
All analysis is read-only and has explicit field, result, byte and comparison budgets. Raw evidence
is retained; unsupported interpretations remain visible rather than being silently invented.

## Normalization

`normalize::normalize` returns additional claims, decoding status and issues. The caller may append
the claims before storing a new analysis record; it never overwrites source observations.
ISO/EXIF/PDF timestamps retain original spelling, precision and explicit offsets. Partial dates,
unknown timezones (`-00:00`) and leap seconds do not receive fabricated UTC instants. Windows
FILETIME uses checked integer arithmetic. GPS DMS, references, decimal positions, duration
nanoseconds and bitrate units are normalized. Stream and item scopes stay separate.
Identity display values are preserved; `identity_comparison_key` only collapses whitespace and
lowercases text, and does not assert two people are the same or perform Unicode normalization.
Encoding labels are canonicalized without re-decoding bytes; decoding belongs to C++.
Unknown fields remain in the original record. Unsupported date syntaxes produce explicit issues.

## Field lineage and timelines

`provenance::field_lineage` resolves supporting and dissenting observation IDs to original tags,
parser/library identities, virtual paths, streams, extraction methods and byte ranges. Invalid links
are rejected. `timeline` retains each conflicting claim and its resolution/confidence, plus separately
labelled filesystem events. Known instants sort chronologically; unresolved local/partial dates form
a separate trailing group and retain their original spelling and precision. This ordering does not
resolve their timezone or imply second-level accuracy for minute-precision dates.

## Claim validation

`validation::reconcile` derives support, dissent, conflicts, confidence and resolution from linked
observations, never from unverified parser-name lists. Wrappers sharing a library count as one
family; builtin parser prefixes conservatively identify a shared implementation. Unknown zones
and overlapping timestamp precision are indeterminate, not contradictions. Different known
instants or values remain explicit alternatives. Confidence is an evidence classification score,
not a statistical probability. User selections and rejected alternatives remain identified.

## Findings

`findings::classify` returns stable rule IDs, severity, category, source path and supporting claim/
observation IDs. Rules cover location and identity exposure, local paths, conflicting claims,
lossy decoding, incomplete extraction, type mismatch, active content and unusual chronology.
Tampering indicators are explicitly heuristic; they are not conclusions of forgery or malware.
No external network enrichment is performed, and original observations remain reviewable.

## Duplicate analysis

`duplicates::exact` groups full SHA-256/BLAKE3 digests with consistent sizes, separately by algorithm.
`fingerprint_content` streams caller-opened evidence, verifies the recorded size and SHA-256, and
constructs content-defined chunk hashes. `near` compares chunk-set Jaccard similarity; it is a
candidate heuristic, especially limited for short files, and does not establish byte equality.
`visual_fingerprints` consumes C++ RGB24 preview observations, checks dimensions/length, and
computes an explicitly oriented 64-bit dHash. `visually_similar` applies a Hamming threshold.
No image decoder or external executable is added to Rust. Missing native previews yield no
visual fingerprint; callers must report that coverage gap. Different algorithm scores are not
interchangeable, and similarity never authorizes automatic evidence deletion.

## Offline geographic analysis

`geo::locations` preserves claim/observation references and associates only unambiguous capture
times in the same scope. `clusters` computes radius-connected components with a spherical
centroid that handles the antimeridian; it is single-link clustering, not DBSCAN. Distances use a
spherical Earth approximation. `tracks` accepts explicit path-to-group assignments, splits long
time gaps, and flags excessive speed or simultaneous different positions. Ungrouped paths stay
separate; missing/ambiguous UTC times remain unresolved. Track indices reference the input sample
list. GeoJSON uses longitude/latitude order; KML escapes source text. No online tiles or geocoding
are requested. GPS altitude references below sea level are preserved.

## Scan and field comparison

`diff::compare_records` distinguishes missing values from explicit null, uses typed key/index path
segments, and reports original-observation changes separately from canonical claim alternatives.
Claim comparisons identify equivalent values even when provenance or IDs changed; unknown time
zones remain indeterminate. Large binary fields are represented by byte length and SHA-256 in
the diff, with originals retained in the case. `compare_scans` rejects duplicate evidence paths,
reports additions/removals, and identifies relocation candidates only for unique matching SHA-256
and size pairs. A matching hash does not establish who moved a file or why.

## Whole-query file relationships

`disk_relationships::build_index(case, query, control, limits)` streams every matching record
through 128-header pages into a temporary SQLite index. Typed groups retain digest algorithm,
size, original claim/observation IDs, XMP and related-media association evidence. Case identity,
scan and revision bind the index; changes or cancellation cannot publish complete coverage.

The desktop shows neighborhoods of at most 200 nodes/4,000 edges, with whole-index search,
group expansion and neighbor paging. This display limit does not discard matches after the
first 200 records. Common-value groups use bounded stars/role anchors rather than every pair.
Shared values remain candidates, not authorship or authenticity findings. Limits and extraction
coverage remain explicit. See [whole-query relationships](relationships.md).

## Scoped signature, C2PA and PDF revision evidence

PDF signature, C2PA and internal revision projections preserve the native evaluator's separate
states and supporting observations. `pdf_revisions::assess` compares supported complete historical
Info/XMP/attachment snapshots; missing, unsupported or redacted snapshots cannot prove deletion.
Signature revision association requires a unique exact parsed boundary, not proximity to an EOF.
C2PA originals and certificate policy must be explicitly selected through the application;
matching signatures, assertions, asset ranges and certificate chains remain distinct outcomes.
See [PDF evidence](pdf-preview-revisions.md) and [C2PA policy](c2pa.md).

## Structured search and saved filters

`search::parse(scan_id, text)` accepts AND-separated terms, quoted values and leading `-`
negation. Examples: `mime=image/jpeg size>=1024 claim.metadata.author="Alice Smith"`,
`tag=review raw:exif`, and `claim.metadata.created>=unix:1704067200`. `*` checks field existence.
The typed `SearchExpression` API additionally supports nested OR/AND/NOT groups. Text matching
is case-sensitive. Numeric claims use their stored type, integer sizes retain the full u64 range,
and timestamp ranges require explicit UTC epoch seconds. `claim.key!=value` excludes matching
values, including when other alternatives exist. Free text covers paths, MIME, claims and notes.
Raw namespaces are searchable; encoded binary payloads are not treated as prose.

`CaseWorkspace::search_records`, `count_search`, and `search_facets` execute bound SQL with
existing indexes and keyset paging, without loading complete cases. Contains predicates may
scan matching index candidates. Facets count distinct records and expose pagination truncation.
Cursors bind the full query, case and revision. Save the typed query as `FilterQuery::Structured`;
existing legacy and record filters remain readable. These newer filters require this engine when
opening a case. Writes remain covered by the case audit chain.

## Previewable redaction profiles

`redaction::preview` creates a separate metadata derivative and a change manifest without changing
the case or source bytes. Profiles select canonical-key prefixes, raw namespaces/names, privacy
fields or all metadata, with removal or explicit mask text. Dependency expansion covers linked
observations, competing claims for the same field and conflict references, preventing a selected
value from surviving in another linked interpretation. Conflicting overlapping actions are rejected.
Masks are labelled as generated derivatives, not original parser output.

The privacy profile strips encoded payloads and unstructured diagnostics/container context. File
paths, digests and filesystem dates each have explicit options; path hiding requires a caller-
supplied safe alias. The preview reports unselected fields for review. This is field-aware metadata
redaction, not a sanitizer for original file content, and unselected free text may retain sensitive
information. Export the derivative record, not the preview's original-value comparison.

## Selected exports

[Configured CSV columns](csv-exports.md) add a versioned ordered selection of file
fields, normalized claim keys and exact raw namespace/name pairs. Shared GUI/CLI
preview and presets retain all values and explicit missing/null/conflict/unresolved/
redacted states. Redaction is applied before raw or claim column lookup. With no
column configuration the legacy CSV and JSONL formats below are unchanged.

`export::export_records` streams filtered case pages into JSONL or CSV. JSONL preserves the typed
record; CSV contains path, MIME, full-range size, status, SHA-256, all claims as JSON, and diagnostic
count. CSV text cells are quoted and spreadsheet formula prefixes are neutralized. An optional
redaction profile exports only its derivative, with generated aliases when paths are hidden.

`export_original_evidence` creates a selected-evidence ZIP with per-record metadata, original bytes
and a manifest. The caller supplies safely resolved opened sources, including virtual members.
Every original must match its recorded size/SHA-256. This format is a selected evidence package,
not a complete portable case snapshot; original embedded metadata is retained. It intentionally
does not accept a redaction profile. A separate byte sanitizer would be needed to sanitize originals.

Both workflows verify the case chain/state, bind a revision and audit head, enforce selection/byte
budgets, and return an output SHA-256 receipt. They fail if the case changes. Output publication
uses a same-directory temporary file and does not overwrite existing files; errors leave no partial
destination. Audit consistency alone is not independent authentication of the case's author.

## Investigation reports

`reporting::build_report` verifies case state, records the scan history and audit head, and derives
normalization, validation, field lineage, findings, timelines, duplicates, locations, clusters, tracks
and an optional baseline comparison. Scope includes selected/total counts, extraction status and
decoder availability. Invalid coordinates remain findings and are excluded from spatial calculations
with explicit coverage issues. Original observations and stored claims remain distinguishable from
new analysis; binary fields are displayed by length/SHA-256, with originals retained in the case.

Optional verified content fingerprints enable near-content comparison. Absent or partial fingerprints
and missing native previews are reported as coverage gaps. Visual reporting uses decoded preview
orientation as supplied; callers can use the explicit orientation API for other comparisons. Reports
do not include original evidence bytes. Generated time is supplied by the caller for reproducibility.

`write_report` writes standalone HTML or JSON atomically. HTML escapes all evidence text, uses a
restrictive Content Security Policy and fetches no external assets. Section labels support English,
Korean or both; raw evidence and rule explanations retain their original language. The returned
receipt includes output length/SHA-256 and, optionally, an Ed25519 signature over `signed_manifest`.
Verify that manifest with `verify_manifest` and an independently trusted public key. Preserve the
receipt beside the report when authentication is required; a digest inside its own report is not an
independent signature. An optional trusted case anchor also verifies its recorded chain prefix.

Redacted reports omit the original search expression and scan-source path, apply the profile before
analysis, and preserve derivative labels. Titles, analyst names, track group labels and unselected
free text remain caller-provided content requiring review. The desktop and CLI use these shared APIs.

Reports include `advanced_verification` from the same assessment functions used by the analysis
views and `analyze --view signatures|revisions|c2pa|verification`. Language choices change labels
while retaining the same machine states. Redaction runs before advanced projection: removed
certificate identities/fingerprints, encoded payloads and historical Info/XMP are withheld there
too. A redacted historical snapshot is partial and cannot establish a hidden deletion. Reports
summarize recorded evidence; they do not rerun cryptography against an absent original. See
[advanced report states and privacy](advanced-verification.md).

```rust,ignore
let query = metaxtract_analysis::search::parse(&scan_id, "mime=image/jpeg size>=1024")?;
let options = metaxtract_analysis::reporting::ReportOptions::new(
    "Metadata investigation / 메타데이터 조사", "Analyst", generated_unix_seconds,
);
let report = metaxtract_analysis::reporting::build_report(
    &case, &query, &options, None, None, Default::default(),
)?;
let receipt = metaxtract_analysis::reporting::write_report(
    &report, "report.html", metaxtract_analysis::reporting::ReportFormat::Html,
    None, Default::default(),
)?;
```

## Scoped analysis jobs

The Rust `analysis::scoped` API runs timeline, findings, recorded-hash duplicates,
visual similarity, geography and caller-supplied content fingerprints independently.
A request fixes the case identity, revision, audit anchor,
scan, query and relevant options. Results live in private SQLite indexes with
bounded pages; duplicate group membership is paged separately and retains case
record IDs. Completion, cancellation, limits and failure are distinct. A stopped
job cannot clear a different completed job, and changed/corrupt sources invalidate
completed result pages.

Budgets distinguish selected records, charged payload reads (including final case
verification), resident record buffers/page caches, scratch space, result rows and
bytes, comparisons and one overall deadline. Resident-buffer limits are not an OS
RSS measurement. Failed verification has unavailable verification counters rather
than fabricated totals. Redaction is applied before deriving analysis inputs, and
public redacted pages withhold the original query/options.

Visual candidate partitions are exact for the configured 64-bit Hamming distance;
matching buckets still undergo the existing full-distance test. Geography uses
three-dimensional sphere cells and the same spherical distance, radius-connected
components, centroid and track rules. Accepted edges are applied in legacy order.
Locations, cluster members, track members and outliers have separate bounded pages.
Content candidates share a recorded content chunk and retain the exact Jaccard
score; a zero threshold includes disjoint candidates too. Content fingerprints
must match recorded evidence identity and hash. With no permitted supplied
fingerprints that job is `NotRun`, not an empty completed verification. Redaction
can withhold previews/content fingerprints before any candidate computation.
Dense inputs can reach comparison, output or scratch limits; their status never
claims full coverage. Candidate inspection also consumes comparison budget.

`analysis::disk_diff::compare` joins two fixed queries in a private disk index.
Both input counts and reads share the same job budgets and deadline. Path matches
are compared first; only a unique recorded SHA-256 and size on each unmatched side
becomes a relocation. Ambiguous hashes remain separate additions/removals. Results
retain case record IDs; selected field/claim details are re-read in bounded pages
and checked against the indexed comparison hash. Field detail pages explicitly
distinguish `Missing`, `Null` and `Value`, including changes to observation provenance.
The legacy slice-based comparison API and case storage format remain readable.
Redacted comparisons derive their indexes from projected metadata and use stable
private aliases across both sides; omitting digests also withholds hash relocations.

## Sequential investigation reports

GUI/CLI reports use `metaxtract-investigation-report-v2`. Selected records, advanced
verification, timeline, findings, duplicate groups, spatial components and tracks
are read sequentially from private job stores. There is no whole-case record/result
vector. Group members and comparison details retain their existing meaning and
supporting record/observation IDs. Current-scan redaction aliases agree across the
sections. The public v1 report builder and existing report receipts remain usable;
v2 files retain the same authenticated digest receipt contract.

Every requested analysis has its own status, reason, counts and resource limits.
A limited optional analysis leaves completed sections intact and makes the report
`Partial`. Metadata projection and case integrity must complete; corrupt/stale
sources, overall cancellation or an essential budget failure prevent publication.
Output is streamed, hashed and optionally signed before an atomic new-file publish;
source checks run again immediately before publication. Existing destinations stay
untouched. Redaction precedes all cached and advanced derivation, including PDF
history and C2PA/certificate summaries. Original source files are never embedded.

Working-cache limits apply per active job; completed caches are shrunk. Aggregate
payload reads and retained scratch space, output bytes and one report deadline are
separate limits. SQLite rollback data stays on disk with reserved scratch capacity.
`observed_scratch_peak_bytes_at_metrics_write` describes measured scratch snapshots
at that point, not an OS RSS measurement or an exhaustive filesystem high-water mark.
Metadata input counters charge bounded stored payload bytes and final verification;
explicit content reads also charge their actual bytes, including before failure.
