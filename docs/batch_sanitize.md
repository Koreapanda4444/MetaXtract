# Batch metadata-removal copies

Command examples run from a source checkout. For a packaged application, use the
platform-specific CLI entry point in [packaging](packaging.md).

Batch jobs apply the existing verified `sanitize::create_copy` operation to a
fixed selection of regular source files. Each file keeps its own success,
failure, skip, cancellation and receipt. An unsupported or damaged file does not
turn other files into an ambiguous all-or-nothing result. The originals and all
existing output files are preserved.

## CLI workflow

```sh
cargo run -p metaxtract-cli --locked -- sanitize-batch create JOB_DIRECTORY OUTPUT_DIRECTORY photo.png report.pdf
cargo run -p metaxtract-cli --locked -- sanitize-batch create JOB_DIRECTORY OUTPUT_DIRECTORY --folder SOURCE_FOLDER
cargo run -p metaxtract-cli --locked -- sanitize-batch create JOB_DIRECTORY OUTPUT_DIRECTORY \
  --case CASE --scan SCAN_ID --source-root SOURCE_FOLDER --query QUERY
cargo run -p metaxtract-cli --locked -- sanitize-batch run JOB_DIRECTORY --progress --stop-after-files 10
cargo run -p metaxtract-cli --locked -- sanitize-batch status JOB_DIRECTORY
cargo run -p metaxtract-cli --locked -- sanitize-batch resume JOB_DIRECTORY
cargo run -p metaxtract-cli --locked -- sanitize-batch run JOB_DIRECTORY --retry-failed
```

A new job directory must not already exist. The output directory can already
contain files; creation never overwrites them. Explicit files, folder contents
and search selections can be combined in a single `create` command. Folder and
search discovery is cancellable and bounded to 10,000 selected rows. Reaching a
limit returns an incomplete-selection error instead of silently creating a
partial job. Directory traversal skips symlinks and records discovery notices.
Search selection requires the case, scan and original source root together;
virtual members and records without SHA-256 become explicit skipped rows.
Reversible native scanner paths preserve non-UTF filenames. Search originals
must still agree with the selected record SHA-256 before processing.

`--suffix TEXT` changes the default `-sanitized` suffix; only ASCII letters,
numbers, hyphens and underscores are accepted, up to 64 bytes. Extensions are
retained. `--collision number` (default) chooses a free numbered name during
planning, such as `photo-sanitized-2.png`; `--collision skip` records a skipped
row. Planning reserves case-folded names and deduplicates repeated paths and
hard-linked originals. A collision appearing after planning is a per-file
failure and never overwrites or silently renames the planned destination.

`--remove author,title,description,dates,custom,application` selects the existing
document property groups. `--image-remove location,identity,dates` selects image
groups, or use `--image-remove all` alone for the previous full non-rendering
policy. JPEG/PNG/WebP and supported static HEIC/HEIF/AVIF use the same single-copy
implementation. The versioned image policy is separate from document groups;
old manifests without image settings retain full removal. New jobs persist the
image policy for pause, reopening and retries. See [image policies](image-policies.md)
and [HEIF/AVIF copies](heif-sanitize.md). Embedded signature invalidation is disabled by
default. `--allow-signature-invalidation` records explicit consent when creating
a new job; retry and resume retain that decision. A new copy containing an
invalidated signature has the existing warning in its receipt. The job does not
change the removal behavior, rendering checks, parser budgets, independent
before/after extraction or source-identity checks of `create_copy`.

Creation, run/resume and status return `{manifest, summary, directory}` inside the
CLI JSON envelope's `result`. Failed rows produce exit 5, a paused job exit 6 and
cancellation exit 130; other successful rows remain in the result.
Inspect the per-file states and summary failure/skipped counts; finishing a job
is separate from every file succeeding. `--stop-after-files N` pauses after N
`file_finished` events, including failures, and leaves the unattempted range
pending. Resume continues pending/cancelled rows. `--retry-failed` additionally
retries failed rows. Completed verified files are preserved, including their
receipt bytes and attempt counts.

## Persistence and resume

The job directory contains `manifest.json`, an append-only sequenced
`journal.jsonl`, a lock file and immutable `receipts/NNNNNN.json` receipts. Each
transition appends and syncs its journal record before atomically replacing the
manifest snapshot. Receipt publication is atomic and uses no-clobber semantics;
its SHA-256 is committed with the completed item. File data is synced, and Unix
builds also sync containing directories. An OS advisory file lock allows one
writer per job and is released when a process exits. This uses Rust 1.89 standard
library file locking and introduces no new dependency.

Opening/status and every run recheck committed receipt hashes, source/output
paths, original SHA-256 and byte count, copy SHA-256 and byte count, and distinct
original/output file identities. Source or output symlinks, replaced output
folders, modified receipts, changed originals and missing/tampered copies are
not reported as successful completion. A cancelled recheck leaves unverified
rows explicit. A stale manifest is recovered from complete sequenced journal
entries; only an incomplete final journal line is discarded. A malformed or
missing committed journal is an error.

If interruption occurs after output publication but before the receipt/commit,
the existing copy remains untouched and is reported as an uncommitted output
requiring review. It is not claimed as completed or automatically overwritten.
Retries cannot replace that copy or an existing receipt. Restoring exact committed
bytes allows a previously failed receipt check to recover completion without
recreating the copy or increasing its attempt count. A source identity
changed since planning, an uncommitted output, or a selection without a planned
destination requires a new reviewed job after the issue is resolved. Transient
failures can be retried with the original source/destination plan. Disk/state
publication failures stop the writer so it cannot continue with an unreliable
journal. State is bounded to a 64 MiB manifest, 128 MiB journal and 16 MiB receipt
read budget; start another job if a state budget is reached.

## Desktop and application interface

The independent `BatchSanitizeUi` panel collects file/folder/search selections,
output/job folders, suffix, collision policy and signature consent. It returns
`BatchAction` values for host dialogs and background tasks. Background execution
sends `BatchEvent` values through a standard channel and requests repaints. The
cancel button owns a shared `ScanControl` and remains active while the desktop
host is busy; closing the panel drops its control and requests cancellation.
Files already safely published receive their receipts before the loop stops.

The application API is `BatchJob::create(BatchRequest)`,
`BatchJob::open_with_control(directory, control)`,
`job.run(control, retry_failed, on_event)` and `job.manifest()`.
`BatchJob::open` performs the same checks with a new uncancelled control.
`collect_folder` and `collect_search` take an explicit selection limit and
control. `BatchSummary` separates succeeded, failed, skipped, pending, cancelled
and unverified counts. Per-file progress describes state transitions; there is
no byte-level percent-complete claim for a native transform.

Manifests, journals and receipts contain source paths and hashes. They belong
with sensitive case data. The output may still contain visible personal
information, profiles, retained properties, comments, attachments or nested
metadata. This workflow removes only the existing supported metadata scope; it
is not visual redaction or a guarantee of anonymity. Completed receipt checks
detect changes against the job's saved hashes; the job files are not digitally
signed attestations against a party able to rewrite all state.

## Regression checks

`batch_sanitize.rs` contains state-layer unit regressions for locking, journal
replay/torn tails, filename collisions, duplicate hardlinks, symlink rejection,
discovery bounds, cancellation, original changes, missing outputs, receipt
changes and preservation of uncommitted outputs. The state fixtures explicitly
do not stand in for sanitizer correctness.

```sh
python3 conformance/batch_sanitize.py --cli PATH_TO_METAXTRACT
```

The real workflow suite uses JPEG, PNG, WebP, ODF and PDF copies alongside an
unsupported file, damaged PNG and signed PDF. It checks per-file results,
stop/resume, unchanged completed receipts, failed retries, source hashes,
protected document content, explicit signature consent, numbering/skips,
receipt tampering, missing copies, folder snapshots and search-record hash
validation. `--driver PATH` also exercises the actual bundled-worker transform
through `batch_sanitize_driver.rs`, independently of the central CLI; that mode
does not claim public CLI/search integration coverage.
