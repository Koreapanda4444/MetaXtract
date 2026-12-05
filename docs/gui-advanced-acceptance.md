# Installed desktop advanced acceptance

`metaxtract-gui --validate-workflows DIRECTORY` retains the existing native desktop
scan/search/inspector/analysis/export/sanitized-copy/rescan/monitor checks, then runs
the additional checks below. The directory must already contain the package
verifier's `validation.png`. This is an explicit acceptance mode, not normal startup.

The installed application calls the same selection, start, background-task, export
and batch dispatch handlers used by the desktop controls. It reads actual stored
records, manifests, receipts and report files. It also checks the current egui paint
lists for the selected-page, binding, batch-stop/completion and all-record summary
labels before requesting native viewport screenshots. A missing output, different
state, absent painted label or empty frame fails acceptance.

| Receipt check | Executed scope |
| --- | --- |
| `pdf_page_preview` | Generate a two-page PDF with independently declared ToUnicode Hangul mappings; scan through the desktop; request page 2; verify `한글`, page identity and raw-linked mapping evidence; cancel a page-1 request and check control cleanup and retained page 2. |
| `c2pa_association` | Select the bundled small standalone signed store and its explicit original through shared selection handlers; run the real assessment/store task; compare GUI and reloaded canonical projections and check the association receipt. |
| `advanced_reports` | Use the shared workflow exporter for HTML and JSON with `hide_paths`; check independent C2PA states, supporting observation IDs, redaction and absence of the synthetic secret filenames. |
| `batch_copies` | Create a ten-file job through the shared batch dispatcher; observe a real processing event, cancel at a safe checkpoint, verify resumable state, resume the same job, reopen/verify every completed output and receipt, and compare source bytes. |
| `relationship_index` | Create and hash 256 equal-content synthetic files, store their canonical records, invoke the shared relationship-index handler, and verify 256 indexed records versus a 200-node display page with continuation. |

The relationship fixture's preparation uses the public read-only evidence hasher
and storage API; it is not presented as a parser scan. The 10k relationship scale
measurement belongs to separate acceptance evidence. Report tables are checked as
HTML artifacts, not through a browser-layout test. PDF text/code/ToUnicode mappings
are checked independently of visual glyph-shape correctness or full page layout.
Native file-dialog interaction, pixel clicks, accessibility and manual usability
are not claimed.

The PDF is generated entirely in Rust and embeds no redistributed font. The small
C2PA store in `conformance/corpus/gui-c2pa-standalone.json` is project-generated
regression data derived from the independent expansion generator. Its test signing
key existed only in memory; no trust policy is selected, so certificate trust must
remain `unknown_no_C2PA_trust_policy`. PNG inputs are copies of the package verifier's
existing synthetic image. No customer data, remote retrieval or runtime external
PDF/image tools are required.

`desktop-workflows.json.advanced_acceptance` and `desktop-advanced.json` contain the
same final receipt snapshot. `complete` is true only after all five checks and six
frames have been checked. Each completed check has `status: "passed"` with its
observed values and scope; a failure retains only the checks already completed.
The package verifier requires the receipt, HTML/JSON reports and correctly sized
RGB PPM payloads for these frames:

* `desktop-advanced-pdf-page2.ppm`
* `desktop-advanced-c2pa.ppm`
* `desktop-advanced-report.ppm`
* `desktop-advanced-batch-cancelled.ppm`
* `desktop-advanced-batch-complete.ppm`
* `desktop-advanced-relationships.ppm`

Receipts describe the OS/process that actually ran them. Implementing this flow or
passing a local unit test does not establish that another OS's installed package
has run it. The final Windows, macOS and Linux package-verification jobs each need
their own successful receipt and rendered evidence.
