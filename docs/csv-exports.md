# Configurable CSV exports

[English](csv-exports.md) | [한국어](csv-exports_KR.md)

In **Export & tools → Export → CSV**, enable **Choose CSV columns**. Add file
fields, normalized claim keys, or raw tags identified by their exact namespace
and name. Rename columns, move them with the arrow buttons, and choose typed JSON
or a text array. **Preview 5 rows** uses the selected scope and redaction profile.
Preview truncation affects only the display; exporting reads every matching record
in pages and writes one row per record.

**Save columns** and **Load columns** exchange a versioned JSON file with the CLI.
Use a new destination when saving. **Saved presets** also retain the column
configuration with the existing filter, scope and redaction settings. Older desktop
presets without column settings retain the original fixed-column CSV behavior.

```sh
metaxtract export CASE SCAN photo.csv --format csv --columns docs/examples/csv-photo-columns.json
metaxtract export CASE SCAN document.csv --format csv --columns docs/examples/csv-document-columns.json
metaxtract redact CASE SCAN private.csv --format csv --columns columns.json --profile privacy.json
```

The [photo](examples/csv-photo-columns.json) and
[document](examples/csv-document-columns.json) examples are editable column presets.
Raw selectors are case-sensitive: copy the namespace and name shown by the field
inspector. A missing selector produces `missing`, so a profile can be reused across
heterogeneous files. A column label must be unique within its configuration. Unknown
versions, invalid keys and more than 256 columns are rejected before writing.

Each configured cell is JSON containing `state` and `values`. States are `present`,
`missing`, `null`, `conflict`, `unresolved` and `redacted`. All matching claims or
observations appear in deterministic ID order. Typed cells retain schema variants,
claim resolution, raw and interpreted values, units and source IDs. Timestamp values
retain the original text, precision, fractional seconds and explicit offset. Text
arrays retain the same state envelope and convert each complete value into text;
they never select only the first value. Decimal string wrappers protect file sizes
and filesystem timestamps from lossy JSON number consumers; schema integer variants
are serialized as exact decimal numbers without a floating point conversion.

A redaction derivative is created before any column values are selected, including
raw columns. Affected fields are marked `redacted`; preserved masks or safe aliases
may still appear in their values. A genuinely absent field remains `missing`.
Original records and files remain unchanged.

The CSV writer quotes fields, doubles embedded quotes and guards formula-like column
labels. JSON envelopes keep metadata formulas inside a JSON string. CSV quoting
alone does not force a spreadsheet to retain number or date types: import configured
cells as text when exact digits matter. Legacy CSV without `--columns` and JSONL
retain their existing output formats.

Exports use the existing case-integrity validation, change checks, atomic publication,
no-overwrite policy, output budget and SHA-256 receipt. The shared app request pins
the case revision and verifies it immediately before publication. A failed selection,
stale case, limit or existing output leaves no newly published partial CSV.
