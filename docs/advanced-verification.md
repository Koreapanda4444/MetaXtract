# Advanced verification in investigation reports

[English](advanced-verification.md) | [한국어](advanced-verification_KR.md)

Command examples run from a source checkout. For a packaged application, use the
platform-specific CLI entry point in [packaging](packaging.md).

Investigation reports include dedicated PDF signature, C2PA and internal PDF revision summaries. The desktop views, `analyze` commands and HTML/JSON reports use the same assessment functions and evaluator state strings. These summaries describe recorded evidence; generating a report does not rerun cryptography against an absent original.

```text
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view signatures
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view revisions
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view c2pa
cargo run -p metaxtract-cli --locked -- analyze CASE SCAN --view verification
cargo run -p metaxtract-cli --locked -- report CASE SCAN report.html --format html --language en
cargo run -p metaxtract-cli --locked -- report CASE SCAN report.json --format json --language ko --profile privacy.json
```

Use `--query` and `--order` for the current search scope. The desktop also supports selected record IDs. Reports bind the selected scope, case revision and audit anchor; a case change during collection refuses the report. `--language en|ko|bilingual` changes report labels, retaining the same machine states. The desktop report form offers the same three language choices.

| Evidence | Separate results |
|---|---|
| PDF signature | CMS integrity, declared signed ranges, exact revision-boundary association when available, bytes outside the signed range, explicit certificate-path result, evaluation time, revocation and timestamp scope |
| C2PA | Signature, assertion hashes, original content binding, explicit certificate policy, ingredients and provenance references; policy ID/time and remaining profile/revocation/timestamp limitations |
| PDF revision | Validated xref/Prev states, current/previous metadata, supported attachments, object offsets/identifiers, source observations, partial or unavailable snapshots |

A valid signature does not imply a trusted certificate or correct document content. A positive chain evaluation is scoped to the explicitly provided anchors and evaluation time. Unsigned tail bytes describe bytes outside the declared signed range; they do not identify an editor or establish an editing time. A revision is assigned to a signature only when a unique exact parsed boundary agrees; nearby or unavailable boundaries stay unverified.

HTML includes readable state tables and structured details linked to each record's raw metadata and observation IDs. JSON carries the same `advanced_verification` projections. Unknown, conflicting, unsupported, failed and withheld evidence do not become successful verification states.

## Redacted reports

The report applies its profile before deriving advanced summaries. Path aliases, removed namespaces/fields, encoded-payload removal, certificate identity removal and omitted cryptographic fingerprints therefore apply to these sections too. PDF historical Info fields follow their logical `pdf.info` namespace and names; privacy removal also withholds historical XMP packets that may contain personal fields. A redacted historical snapshot is partial and cannot prove metadata deletion or reconstruct hidden changes. Raw cases and original files remain unchanged.

Inspect the chosen profile and remaining metadata before sharing a report. Visible document content, unselected metadata and user-entered report text may contain personal information. Filtered and redacted reports are derivatives; neither exports original evidence automatically.
