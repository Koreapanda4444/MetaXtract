# Large incremental scans and directory monitoring

Incremental inventories use a core-owned SQLite sidecar, `<case>.inventory.sqlite`. Monitoring uses `<case>.monitor.sqlite`. These are separate from the case format and extraction cache; the case, journal, inventory, monitor, cache and their SQLite auxiliary files are excluded from evidence discovery by the application.

## Inventory coverage and integrity

Version-two receipts contain the root identity, engine fingerprint, complete options hash, counts, a random inventory nonce and a SHA-256 seal. The seal covers the identity and every sorted path/entry with explicit lengths. The case's inventory receipt anchors that seal. Reattaching a baseline checks its nonce, identity, row count, individual checksums and complete seal, then retains one SQLite read snapshot through comparison. Recreating a deleted sidecar cannot reuse an old receipt merely because SQLite reused its integer row ID.

Rows are compared with indexed keyset pages of at most 128 entries and a 4 MiB retained-data budget; the public page API permits at most 256 entries. SQLite uses a 2 MiB page cache and disk temporary storage. Inventories commit every 128 rows, and `ScanInventory::seal()` commits the final batch before the application stores its receipt. A receipt remains small when the evidence contains more than 10,000 files. New inventories do not fill the old inline `files` map. Version-one inline receipts remain readable.

| Outcome | Required evidence |
| --- | --- |
| Added | Fully verified current content and a compatible, complete baseline in which the path was absent |
| Changed | Verified content or file metadata differs at the same file identity |
| Replaced | Both entries are verified and their device/file identities differ |
| Removed | Both inventories are complete and compatible, and the baseline path is absent from the current inventory |
| Unchanged | The full digests and file stamp agree under the same engine/options |
| Unverified | A hash, identity, policy, baseline or coverage check cannot support a confirmed result |

Failed/unstable hashes retain an unverified path entry, so one known failed file is not counted twice as both a failed record and an absent baseline path. If the baseline sidecar is unavailable, its exact path overlap is unknown; the unverified count is a conservative lower bound using the known receipt/current counts. Missing, corrupted, substituted or unsealed sidecars never prove a deletion. Engine/options changes make the comparison unverified. Recovered scans whose earlier coverage cannot be reconstructed also remain incomplete.

Extraction cache reuse still requires the engine, options, native filename and verified complete content digests. A timestamp or file size alone never authorizes a cache hit. The bounded metadata cache can evict entries independently of the complete inventory.

## Polling progress and gaps

`DirectoryMonitor::new_persistent()` stores discovery rows, completed file positions, the active file offset and a fixed-size content checkpoint. Every bounded poll commits its state together. A process failure replays at most the uncommitted poll. Discovery walks advance across polls rather than repeatedly scanning the first prefix. Directory iterator handles cannot safely survive a process restart, so interrupted discovery starts over without treating the unseen suffix as deleted.

Large files advance in chunks of at most 1 MiB, within the default 64 MiB source-byte budget per poll. The default is no longer a 32 MiB file-size ceiling. A domain-separated SHA-256 chain includes every chunk's hash, position and length; completion also binds the file length and chunk size. This is a monitor content identity, not a standardized whole-file SHA-256 value and not an extraction-cache key. It avoids serializing opaque hash-library internals or accumulating all chunk hashes in memory.

The default per-poll work limit is 512 steps and 10 seconds. Pending changes are bounded by both their configured count and 4 MiB of encoded data. Directory traversal retains the existing 10,000-directory and depth-64 bounds. Reaching any traversal/source limit, encountering a permission error, source mutation or queue overflow exposes incomplete coverage and requests a rescan. Raising a file-count ceiling does not allocate an in-memory map of that many files.

Each chunk validates the handle's file stamp and change token. Completion also reopens the evidence path and checks that it still names the same file. Unix uses `ctime`; Windows uses `FILE_BASIC_INFO.ChangeTime` when available. If the filesystem cannot supply a change token, a file that spans polling passes is reported as `change_timestamp_unavailable_for_multipoll_hash`, rather than claiming its previously read prefix stayed unchanged. A file that fits within one poll can be deferred to the next full byte budget. These tokens help detect ordinary concurrent changes and restored modification times; they are not a guarantee against a privileged adversary or an atomic snapshot of a live directory.

| State or event | Observable behavior |
| --- | --- |
| Discovery/hashing/comparison in progress | `coverage_complete=false`, durable phase/position/byte counters and `cycle_in_progress` |
| First complete reference | `initial_baseline_completed` requests reconciliation with the application's initial scan |
| Interrupted poll | Committed position retained; interruption reason and rescan request; the interrupted cycle cannot prove deletion |
| Process restart | `restart_gap`; interrupted discovery restarts, and an active large file rereads its prefix; a resumed interrupted cycle remains incomplete until a fresh complete cycle |
| Pause/resume | Gap reasons and rescan request; the active file prefix is reverified and the interrupted cycle stays incomplete |
| Engine upgrade | `engine_changed_gap`; old checkpoints are discarded and a fresh reference is built |
| Root identity/options mismatch | Opening the old monitoring journal fails rather than resuming under a different source or policy |
| Incomplete cycle | Missing previous entries are retained; no removal notification leaves the monitor |

Notifications schedule capability-based rescans. They are not trusted, already-open evidence. A live directory can change after any individual file check, and changes occurring entirely during an offline gap cannot be reconstructed. A complete cycle describes the verified traversal; gap reasons and `full_rescan_required` remain separate signals.

`ChangeBatch` preserves `changes`, `full_rescan_required` and `coverage_complete`, and adds `progress` and `coverage_reasons`. Progress includes cycle/phase, seen/verified/unverified files, source bytes read, active file size/offset, queued changes and completed cycles. Retried source bytes are included in `bytes_hashed`. Starting a new application watch resumes a previously paused journal and records the resume gap; direct core callers can retain its paused state. The application shares the same API with CLI and GUI monitoring; CLI `watch --progress` emits progress JSON, and GUI monitoring displays phase, byte progress and coverage reasons.

## Executable scale regression

Build and run the production API driver:

```bash
cargo build -p metaxtract-core --example scale --locked
python conformance/scale.py --driver target/debug/examples/scale --report /tmp/large-scale-linux.json
```

For an unbundled development example, supply its native runtime directory with `--native-library-dir /path/to/metaxtract-native-build/out/lib` (repeat for separate directories), or use the environment configured by the build. Bundled executables can use their normal loader paths.

`python conformance/scale_ci.py --report /tmp/large-scale-linux.json` builds the production example and resolves its native runtime paths for the hosted Linux gate. It requires all 19 actions, the valid WAV fixture and actual permission denial, then records the exact Git commit and Rust compiler version in the retained CI report.

The primary fixture contains 10,021 actual 16-byte files and a valid 80 MiB RIFF PCM WAV (`large.wav`). Its 44-byte header declares 48,000 Hz, signed 16-bit little-endian stereo PCM; the 83,886,036 data bytes contain complete four-byte silent frames. The byte rate is 192,000, the frame count is 20,971,509 and the duration is 436.9064375 seconds. The generator checks exact RIFF/data lengths and independently parses the first and last frames with Python's standard `wave` module. The fault fixture changes PCM samples at offset 44, preserving the valid WAV header. These runs measure complete-content I/O; native media inspection is a separate check. Inventory comparison asserts one confirmed addition, content change with restored `mtime`, file replacement and removal, and verifies the entire large monitoring reference. A separate eight-file/80 MiB fixture exercises restored `mtime`, mutation while hashing, cancellation, abrupt process exit without destructors and restart, actual denied permissions, suppression of removals during incomplete coverage, recovery and pause/resume.

Each action runs in a new process. The report records elapsed time, Linux `VmHWM`, source-byte counters and `/proc/self/io`. `rchar`/`wchar` include evidence and SQLite traffic; physical `read_bytes`/`write_bytes` can be zero on the backing filesystem and must not be described as zero physical work. Results are warm-cache measurements for this environment, not a throughput guarantee. The inventory driver uses a 4 KiB hashing buffer, and monitoring keeps its 1 MiB chunk/64 MiB poll defaults. Permission coverage is explicitly marked unexecuted if the process can still read `chmod(000)` files.

### WAV fixture format basis

The fixture follows Microsoft's [RIFF chunk layout](https://learn.microsoft.com/en-us/windows/win32/xaudio2/resource-interchange-file-format--riff-) and [PCM format fields](https://learn.microsoft.com/en-us/windows/win32/api/mmeapi/ns-mmeapi-waveformatex). It uses `RIFF`/`WAVE`, a 16-byte `fmt ` payload with PCM format tag 1, then `data`. RIFF size is file size minus 8; data size is file size minus 44. Block alignment is `2 × 16 / 8 = 4` bytes and average byte rate is `48,000 × 4 = 192,000`. Zero-valued signed 16-bit samples represent silence, with no incomplete sample or extra chunk padding.

A Linux debug production-driver run completed all 19 actions in 59.404 seconds. The primary inventory (10,022 files / 84,046,416 bytes) took 5.993 seconds with a 14,884 KiB peak RSS; comparison took 8.945 seconds / 17,004 KiB and full monitoring 6.551 seconds / 15,792 KiB. Actual permission denial, restored-mtime changes, in-flight mutation, interruption, abrupt exit, restart and pause/resume passed. The changed fault WAV also remained valid PCM. Workspace tests and CLI/native contracts overlapped the run, so these warm-cache figures are not an isolated throughput benchmark. The byte-identical 80 MiB source was separately inspected by the public CLI: Complete, audio/wav, pcm_s16le, 48,000 Hz and two channels, with its original SHA-256 unchanged. The receipt is [large-scale-linux.json](../conformance/expected/large-scale-linux.json). Final release CI reruns the production example at the exact candidate commit and retains a commit-linked metrics artifact.
