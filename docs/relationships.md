# Whole-query relationship analysis

[한국어](relationships_KR.md)

Relationship analysis indexes **every record matching the current query or selection**. The GUI's 200-node display limit applies only to a neighborhood page. A duplicate, metadata match, sidecar or related media file beyond the first display page remains part of the analysis.

The index streams record headers in pages of 128, loads one extraction record at a time, and stores file descriptors, typed relationship groups, memberships and original evidence identifiers in a temporary SQLite database. The application does not retain the selected records in a large RAM vector or build complete graphs for common metadata values. The index is deleted when its owner is released.

| Evidence | Indexed relationship semantics |
| --- | --- |
| ContentDigest | Recorded SHA-256/BLAKE3 digest and file size agree; digest algorithm remains distinct |
| SharedMetadata | Equal canonical key and normalized value; rejected/null claims are excluded; original claim IDs and supporting observation IDs remain linked |
| XMP | Same-folder filename candidates preserve ambiguity; declared document identifiers preserve both original observation IDs; container members and exported metadata are excluded from filename inference |
| RelatedMedia | Live Photo declared identifiers preserve still/movie observation IDs; conflicting declared IDs block filename fallback; Takeout's declared title is resolved only to an eligible source in the same folder, retaining the metadata packet observation |

These groups describe evidence and candidates. Shared metadata, filenames or identifiers do not establish common authorship, chronology or authenticity. Input records and claims are not merged or rewritten. Partial, unsupported and failed input extraction counts are reported separately from complete query coverage.

## Browsing

The GUI supports an entire-index file-path search, arbitrary record/group IDs, paged group selection, group expansion and previous/next neighborhood pages. The existing selection, zoom, pan, digest-only filter, neighbor selection and source-file navigation remain available. Edge details show the group, record, claim and observation references.

Every page contains at most 200 nodes. A record-focused page keeps the focus node and pages its unique neighbors. A group-focused page keeps one anchor per necessary role and pages the remaining members. Generic groups use a spanning star; two-role associations use role anchors instead of a complete bipartite graph. This can omit some pair combinations from one visualization while retaining every membership in the index. Selecting a specific file provides its other eligible neighbors across the full scope.

The JSON response keeps `files` and `edges` at the top level and adds `summary`, `record_ids`, typed `evidence`, `focus`, `offset`, `next_offset`, `total` and `edge_limit_reached`. `total` counts page candidates: all indexed files for All, unique eligible neighbors for Record, and group members excluding the retained anchors for Group. `next_offset` is authoritative. If an edge/count/serialized-display limit is reached, the page reports it explicitly; the full index is still available for another focus.

## Snapshot and resource policies

The index records the case identity, scan and revision. Each input page and final publication check the revision; file/group/neighborhood reads re-open the case read-only and validate the snapshot. Case replacement or modification makes the index unusable until rebuilt. Cancelling before or during indexing stops at a safe checkpoint and publishes no complete index. GUI context discard cancels its active build.

Default limits are 5,000,000 records, 5,000,000 feature groups, 50,000,000 memberships, a 4 GiB SQLite index, 100 GiB of serialized input, a 16 MiB individual record, a five-minute build and a 4 MiB SQLite page cache. SQLite's page-count limit enforces the index file cap. Display output is limited to 200 nodes, 4,000 edges and 16 MiB of serialized graph/evidence. Policy failures are explicit errors; the application never silently labels the first 200 inputs as the complete analysis. SQLite may use filesystem temporary space for sorting and distinct queries. The case's original files are never opened or modified by this analysis.

The public Rust API is `analysis::disk_relationships::build_index(case, query, control, limits)`. `IndexControl::new/default`, `cancel` and `progress` support background work. A completed index exposes `summary`, `files`, `groups` and `neighborhood(Focus, offset, limit)`. Display queries accept 3–200 nodes, reserving room for role anchors. This temporary index is rebuilt for a new query or case revision; it is not a persistent cache or a distributed graph database.

## Verification

Dedicated tests cover 10,050 small records, a duplicate at record 10,050, a 10,050-member metadata group, records beyond the first 200, neighbor/group pagination, bounded star rendering, top-level JSON compatibility, original claim/observation IDs, XMP/Live Photo/Takeout semantics, conflicting identifiers, pre-start and in-flight cancellation, changed cases during construction and after publication, and record/disk policy failures.

A Linux debug run indexed 6,050,292 serialized input bytes into an 8,531,968-byte SQLite file in 6.063 seconds. A 200-node common-value page contained 199 edges. The test process's resident/high-water memory changed from 28,932 KiB before indexing to 34,588 KiB after browsing. These are whole-process figures including the storage/test harness, not an allocator-isolated index measurement. Process I/O counters increased by 14,670,140 read characters and 21,553,396 written characters; block-byte counters were zero on this filesystem and are not a physical disk-throughput measurement. Performance depends on the case, metadata size, filesystem and build mode; this is a regression example, not a universal throughput claim.

```sh
cargo test -p metaxtract-analysis --offline disk_relationships -- --nocapture
```
