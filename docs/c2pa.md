# Offline Content Credentials assessment

Command examples run from a source checkout. For a packaged application, use the
platform-specific CLI entry point in [packaging](packaging.md).

MetaXtract extracts C2PA packets and reports separate, bounded integrity assessments.
It does not establish full C2PA conformance, the truth of an image or statement, or
the identity of an author. A matching signature does not make a certificate trusted.

The implementation follows the supported portions of the
[C2PA 2.3 technical specification](https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html):
JUMBF URI/hash rules in §8.4, COSE/X.509 handling in §§13–15, ingredient references
in §15.11/§18.16, BMFF hashing in §18.6, and BMFF carriage in Annex A.5. This is a
pinned implementation scope, not a claim to implement every requirement in 2.3 or
later editions.

## Selecting a standalone manifest and asset

The Content Credentials GUI accepts a selected `.c2pa` file and an independently
selected original asset. It also accepts a JPEG, PNG, MP4, MOV, HEIF/HEIC or AVIF
containing a supported embedded manifest. No filename, directory or network lookup
associates files automatically.

For an existing writable case:

```sh
cargo run -p metaxtract-cli --locked -- c2pa verify selected.c2pa --case investigation.mxcase --original original.bin
cargo run -p metaxtract-cli --locked -- c2pa verify signed.mp4 --case investigation.mxcase
```

A standalone manifest without a selected asset retains its signature and assertion
results and reports `external_asset_required` for its asset binding. Selecting an
unrelated original produces an independent binding failure; it does not invalidate
an otherwise matching claim signature.

The request's `max_wall_time_ms` is one parent-owned deadline for snapshot/hash
work, policy preparation, worker startup, native assessment and final source
rechecks. Worker creation and internal phase transitions do not restart it. A
zero time budget is rejected before accessing the selected sources.

GUI and CLI use the same application entry point. The application opens originals
read-only and creates immutable snapshots in a private directory. The adjacent
`metaxtract-worker` receives only those captures and the explicit policy metadata;
carrier parsing, certificate PEM decoding and cryptographic assessment run there.
It uses the scanner's existing process supervisor, platform memory limits, bounded
checksummed frames and concurrent stdout/stderr readers. There is no in-process
fallback when the worker is unavailable or fails. Keep application and worker
from the same installed bundle.

The parent checks cancellation and the original deadline while the worker is
active, terminates and reaps it on cancellation/timeout/failure, and joins its pipe
readers. Streaming snapshot/hash work remains cooperative. A response must have
the expected engine, operation, unique request ID, request digest and source
identity; truncated, corrupted, oversized or unrelated responses are rejected.
The application reopens and hashes the originals again before case publication.
A changed source, failed process or rejected response creates no completed
assessment or case audit change. Private captures and request files are removed.
Existing meaningful partial parser observations keep their partial status; an
incomplete transport response is never treated as a partial assessment.

Completed assessments retain the existing canonical records, source descriptors
and association receipt. GUI, CLI and reports still consume the same
`analysis::c2pa::extract` projection. Format support, algorithms, explicit trust
policy semantics and unverified states are unchanged.

## Independent results

| Field | What a positive result means |
| --- | --- |
| `signature_integrity` | COSE signature matches the original claim bytes for a supported algorithm and key. |
| `assertion_integrity` | All declared supported assertion references resolve locally and their original JUMBF payload hashes match. |
| `content_binding` | The selected asset matches the supported hard binding and exclusion policy. |
| `ingredient_integrity` | Supported local ingredient manifest/signature references resolve and their JUMBF payload hashes match. |
| `provenance_integrity` | Supported backward local manifest links also refer to manifests whose supported signature/assertion/link checks succeeded. |
| `certificate_trust` | An X.509 chain matches only the explicitly selected anchors and evaluation time. This is a scoped chain assessment. |
| `certificate_validity` | Certificate validity was assessed at that explicit time, when chain verification permits it. |

`certificate_profile`, `certificate_revocation` and `timestamp_integrity` remain
explicitly unverified. Signer-supplied ingredient validation results are preserved as
declarations, not adopted as the validator's own conclusions. Original packets,
unknown JUMBF content, source ranges and supporting observation IDs remain available.

Each manifest retains its active/earlier status, exact reason/status strings and
`validation_scope`. `asset_source` contains a status code, not an original path.
Detailed selected paths belong to canonical source descriptors and the receipt.
No single green result represents full provenance or signer trust.

## Explicit certificate policy

There are no built-in C2PA anchors, OS-root imports, automatic anchor promotion or
automatic evaluation time. All three options below are required together:

```sh
cargo run -p metaxtract-cli --locked -- c2pa verify selected.c2pa --case investigation.mxcase --original original.bin \
  --trust-roots selected-anchors.pem --policy-id organization-review-v1 \
  --verification-time 1800000000
```

The time is nonnegative Unix seconds supplied by the user. It is an assessment time,
not an asserted signing time or a trusted timestamp. PEM files must contain only
certificate blocks, with at most 64 anchors, 4 MiB per PEM input and 64 KiB per DER
certificate. X.509 verification uses an empty OpenSSL trust store populated only
with those anchors, strict chain checks and root self-signature checks. Policy ID,
time, anchor-file digest and signer-certificate digest are retained. Embedded
certificates are untrusted chain candidates, even when self-signed.

Without a policy, trust is `unknown_no_C2PA_trust_policy`. A successful chain is
`chain_valid_for_explicit_anchors_at_evaluation_time`; it does not imply completed
C2PA certificate-profile, revocation, timestamp, signer-identity or content-truth
validation. No AIA, OCSP, remote manifest, ingredient or assertion is fetched.

## Supported carriers and bindings

| Carrier | Implemented scope |
| --- | --- |
| JPEG | Contiguous, ordered APP11 JUMBF reconstruction; supported exact carrier-range data hash. |
| PNG | `caBX` packet with CRC validation; supported exact carrier-range data hash. |
| Standalone `.c2pa` | JUMBF extraction; explicit separate-asset data hash, with no exclusions unless they exactly match recognised C2PA carrier ranges in that asset. |
| MP4/MOV/HEIF/HEIC/AVIF BMFF | Root C2PA UUID FullBox version/flags zero, `manifest` purpose, auxiliary-offset field, bounded JUMBF store and zero padding. |
| BMFF hard binding | `c2pa.hash.bmff.v2`/`.v3`, a single non-Merkle hash, root absolute offsets and precisely the mandatory `/ftyp`, `/mfra`, UUID-data-matched C2PA exclusions. Other UUID boxes remain hashed. |

The BMFF verdict includes the specification's excluded `ftyp` and `mfra` ranges;
it is not a byte-for-byte digest of the whole file. Root offsets are hashed so that
moving included boxes is detected. The UUID exclusion's offset is matched against
the actual 32-bit/64-bit box header. Extra exclusions of media, arbitrary metadata,
nested XPath/FullBox/subset policies, Merkle bindings, auxiliary/update/original
carriers, multiple stores and unsupported binding algorithms remain unverified.
Legacy `c2pa.hash.bmff` is not accepted as a supported hard binding.

COSE algorithms: ES256/384/512, PS256/384/512 and Ed25519, with bounded supported
key types and sizes. Integer `33` and deprecated text `x5chain` certificate headers
are accepted according to §14.5, with integer `33` taking precedence. Duplicate
headers, duplicate CBOR keys, unsupported critical headers, trailing CBOR, excessive
depth/size and ambiguous references fail closed.

Ingredient assertions v1/v2/v3 support local `c2pa_manifest`, `activeManifest` and
`claimSignature` hashed references to earlier supported manifests. Cycles, forward
references, cross-manifest signature mismatches, missing targets, future ingredient
versions and external URLs have explicit unsupported/failure reasons. Redaction,
compressed/update/timestamp manifests, complete action semantics and remote
resources are outside this scope. Ingredient assets themselves are not available
merely because their manifest was copied into a store.

## Regression evidence

`conformance/corpus/native-c2pa.json` retains the existing official C.jpg/CA.jpg and
normal/tampered claim/assertion/asset cases. `native-c2pa-expanded.json` adds explicit
correct/wrong/missing originals, absent policy, valid/expired/damaged/malformed
anchors, broken local ingredient references and synthetic MP4/MOV/HEIF v3 bindings
with tampered media. Native tests verify every expected assessment independently;
application process tests check stored/reloaded projection equality and original
hashes. Run `cargo test -p metaxtract-app --test c2pa_worker --locked` for the
controlled-worker suite: after actual carrier parsing, test-only interception can
wait indefinitely or exit with code 73; the parent must cancel/timeout, kill and
reap it. Other cases inject truncated, checksum-invalid, malformed, oversized,
wrong-request/engine/source responses and stderr/stdout flooding. Tests check case
and audit preservation, private-file removal, source mutation refusal and a
previously spent parent deadline. The deliberate nonzero exit is a test fault,
not a reproduced parser vulnerability. Public CLI regressions and installed GUI
acceptance additionally exercise the ordinary bundled worker; installed-package
checks hide the worker and require explicit C2PA evaluation to fail without
changing the case.

Independently signed detached v3 manifests additionally bind all three unchanged real
media captures successfully; the captures themselves are not re-signed or modified.

The expanded corpus includes unmodified `video1.mp4`, `c.mov` and `sample1.heif` from
[c2pa-rs revision 6b5b653](https://github.com/contentauth/c2pa-rs/tree/6b5b65343232de3cc50a1ca4254c4a27bfcafb26/sdk/tests/fixtures).
Each has a SHA-256 and upstream Git blob ID. The historical MP4 has matching
signatures, assertions and supported ingredient links, but its broader exclusion
policy is reported unsupported. The MOV/HEIF captures have no credentials and must
not produce false positives. Apache-2.0 license/notice files are retained in
`conformance/licenses`. Independent synthetic fixtures are project-generated data without copied upstream
media or implementation, using ephemeral signing keys; their BMFF payloads are structural/hash tests,
not playable media.

The generator requires Python `cryptography` only when regenerating fixtures;
normal tests and runtime extraction do not require it. Parser member/read/allocation,
entry/observation, depth and wall-time budgets still apply. A resource-limit verdict
never becomes a positive integrity result.
