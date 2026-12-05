# PDF Unicode preview and internal revision evidence

Command examples run from a source checkout. For a packaged application, use the
platform-specific CLI entry point in [packaging](packaging.md).

The preview decodes one requested page. In the desktop Preview tab, enter a one-based page number and choose **Load page**; **Cancel preview** interrupts verification and the isolated worker. The CLI equivalent is:

```sh
cargo run -p metaxtract-cli --locked -- preview case.mxcase RECORD_ID original.pdf --page 9
cargo run -p metaxtract-cli --locked -- analyze case.mxcase SCAN_ID --view revisions
```

The source must match the case record's size and SHA-256. Verification copies a streaming, immutable snapshot; it necessarily reads the source to verify its full digest. PDFs may be up to 1 GiB, other preview sources 64 MiB. This does not imply loading every PDF page into memory. The parser walks page references only until the selected leaf and decodes only that page's content streams and used font mappings. The displayed page total is the document's **declared** `/Count`, not an independently enumerated total. An ordinary scan with `--decode-previews` continues to extract PDF metadata and signature evidence; the dedicated preview request uses preview-only mode.

Unicode output uses an embedded `/ToUnicode` CMap, including simple, subset, embedded-program and Type 0 composite fonts. Supported CMap data has an unambiguous 1–4 byte code space, counted `bfchar`/`bfrange` blocks, UTF-16BE destinations, valid surrogate pairs and character sequences such as ligatures. Both array destinations and bounded sequential ranges are supported. The parser does not execute PostScript, fetch predefined CMaps, or infer Unicode from glyph shapes, CIDs, Identity-H/V, embedded font names or font program glyph indices. The earlier unmodified Standard-14 ASCII fallback remains available. Custom font encoding without a supported mapping is explicit.

Every text string preserves `preview_raw_codes` and records mapping status, page object, content object, font resource/object and CMap object. Corrupt, ambiguous, inherited or unsupported maps and unmapped character codes produce an explicit reason and no guessed string. A partially decoded string is not returned as a complete result. The GUI shows the raw-code evidence; the CLI JSON includes structured runs. The decoded CMap bytes are separately retained with the CMap object identifier. These are decoded object values, not invented physical byte ranges.

The preview is content-order text, not page layout. It does not perform OCR, reconstruct form XObject text, render font outlines, or edit the source. It preserves the scope of existing signature/security assessments. Password-protected previews remain unavailable unless the existing extraction path can authenticate; the preview UI does not retain passwords.

Limits include 32 KiB text, 4,096 strings, 65,536 mapping entries, 1 MiB accepted CMap data, bounded graphics/operand stacks, parser read/allocation/decoded/output limits and worker deadlines. Original-source verification checkpoints cancellation and a 30-second verification deadline between 64 KiB reads. The worker has separate bounded deadlines. Oversized streams can be stopped by the shared decoded/member limits before a mapping becomes available. The parser may need PDF cross-reference data and structural page nodes even when only one page is decoded.

## Actual internal revisions

`pdf.metadata` follows validated xref tables/streams, `/Prev` links and hybrid `/XRefStm` supplements. It retains the existing current metadata fields. For each supported historical boundary it opens an immutable source prefix with recovery disabled and reconstructs:

- Info dictionary fields as individual raw PDF values;
- catalog XMP as decoded packet bytes;
- EmbeddedFiles name-tree attachment specifications and payloads;
- catalog-associated (`/AF`) attachment specifications and payloads.

Compressed objects include their object-stream identifier, index and the container's physical offset. Free xref entries retain structural evidence. Linearized first/main xref companions remain visible to the security parser and are consolidated into one historical document state; a forward linearization link is not an invented edit revision. At most 32 raw xref-chain sections and 4,096 metadata fields per snapshot are accepted, in addition to the shared resource budgets. Unavailable indirect-length xref boundaries, broken chains, unsupported filters, unauthenticated encrypted states and partial library results are explicit. Recovery scanning is not used.

`pdf_revisions::assess` compares adjacent complete snapshots and reports added, replaced and deleted field values with before/after object and offset evidence and supporting observation IDs. Raw relocation alone does not imply that a field value changed. A partial or missing snapshot cannot imply deletion. Redacted derivatives retain structural chain completeness separately but mark snapshots `partial_redacted_projection` and suppress metadata comparisons. Individual historical values use Bytes observations so stripping encoded payloads also removes their contents; there is no hidden JSON capsule of old metadata.

Info display decoding is separately labelled: strict UTF-16BE with BOM and checked surrogates, or the printable ASCII subset of PDFDocEncoding. Other PDF string encodings remain bytes-only. Valid UTF-8 stream bytes can be presented as UTF-8 bytes without claiming an XML encoding conversion. Raw values always remain available and share the same supporting observation IDs as the display value.

Signature ByteRange observations, signed covered end, integrity status and relation to each EOF marker are retained. An exact endpoint match is evidence of a boundary relationship; an endpoint after a marker does not itself authenticate that revision. Certificate trust, revocation, trusted signing time and content truth remain separate. Revision 0 is the latest xref state. PDF date strings, filesystem times, authorship and a real-world editing chronology are not inferred.

This revision view covers metadata and the listed attachments. Page-associated attachments, page content diffs, every historical signature dictionary, deleted filesystem files, and arbitrary object semantic interpretation are outside this implementation. XMP changes compare complete decoded packet bytes rather than asserting semantic RDF equivalence. The desktop review traverses all records in the selected search scope within the existing analysis budgets; it does not silently show only the first search page.

## Fixtures and validation

`crates/metaxtract-native/tests/pdf_advanced.rs` builds original synthetic PDFs with independently declared Korean/mixed text, ligatures, supplementary Unicode, malformed/overlapping code spaces and ordered mapping overrides, selected late pages with corrupt unrequested content, incremental Info/XMP/attachment changes, object streams and hybrid xrefs. The embedded TrueType subset is generated from DejaVu Sans; its full bundled license is beside the fixture. The composite Korean mapping fixture is a text-extraction fixture and makes no claim about visual glyph rendering. Analysis tests cover before/after evidence, immutable inputs, partial/redacted suppression, Unicode display, conflicts, signature scope and resource budgets. Existing encrypted, signed and linearized conformance fixtures remain required regressions.

Primary references:

- [Adobe PDF Reference 1.7](https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/pdfreference1.7old.pdf), §§3.4.5–3.4.7, 5.6, 5.9.2 and Appendix F.
- [ISO 32000-1:2008, Adobe-hosted copy](https://udp.adobe.io/document-services/docs/assets/35e4369068f86065372c18787171a17e/PDF_ISO_32000-1.pdf), §§7.5.6–7.5.8 and 9.10.3.
- [PDF Association official ISO 32000-2 syntax errata](https://pdf-issues.pdfa.org/32000-2-2020/clause07.html).
- [QPDF object and cross-reference stream documentation](https://qpdf.readthedocs.io/en/stable/object-streams.html).

Code-space bounds are checked per corresponding byte, and later mapping definitions override earlier ones. Supported `bfrange` source ranges stay within one fixed byte prefix; broader ranges are explicitly unsupported. The observed immediate single EOF line ending is retained separately so exact signed-range endpoints can also match a verified line boundary.

- [Adobe Technical Note 5014, CMap and CIDFont Files Specification](https://adobe-type-tools.github.io/font-tech-notes/pdfs/5014.CIDFont_Spec.pdf), pp. 48–52.

If the latest hybrid table and its supplement disagree on an object’s active/deleted definition, raw slots follow the bundled QPDF table-first policy and the snapshot is marked `partial_hybrid_xref_conflict`. Metadata deletion is not inferred from that ambiguous snapshot. The positive hybrid fixture uses a genuine `/Prev` update over a formerly hidden free entry; same-section conflicts are retained separately as a negative regression. The specification ambiguity is tracked in [PDF Association issue237](https://github.com/pdf-association/pdf-issues/issues/237).
