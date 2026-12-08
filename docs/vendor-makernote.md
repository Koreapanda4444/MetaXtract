# Supported MakerNote fields

[English](vendor-makernote.md) | [한국어](vendor-makernote_KR.md)

The ordinary JPEG/TIFF metadata path decodes a bounded set of manufacturer fields.
Original MakerNote bytes and every visited IFD tag remain available, including unknown
IDs and unsupported field types. Interpreted fields retain the numeric parent tag and
actual encoded source bytes/ranges (or the containing decoded-packet identity).

| Manufacturer / layout | Verified capture families | Interpretation |
|---|---|---|
| Canon headerless classic TIFF IFD, inherited byte order and TIFF-relative offsets | PowerShot S70 and DIGITAL IXUS 400, little-endian camera notes | Image type, firmware, image number, owner, model ID; settings-array quality, flash, drive, focus, contrast, saturation, sharpness, ISO-setting code, metering/exposure/lens codes; declared lens focal endpoints; shot white-balance code |

| Sony `SONY DSC` 12-byte prefix, inherited TIFF byte order/base, no next-IFD pointer | DSC-G1 and DSLR-A450 camera APP1 captures | Quality, white-balance, flash EV rational, focus/exposure/macro/anti-blur codes, color mode/temperature, lens code, stabilization and dynamic-range settings; packed/encrypted/model-dependent blocks remain raw |

| Fujifilm `FUJIFILM` header, little-endian note-relative IFD, version `0130` | FinePix Z33WP and FinePix6900ZOOM | Format version, serial (when present), quality text, sharpness/white-balance/saturation/flash/macro/focus/picture/bracketing/warning codes and signed-rational flash EV; unverified versions remain entirely raw |

Camera/lens codes are retained as codes. Unknown model IDs are not expanded into guessed
names, and ambiguous lens codes are not resolved to a unique lens. Serial numbers and
lens-model text are decoded only when the declared tag type/count matches the supported
shape; not every verified camera contains those optional fields. Model-specific packed
CameraInfo/custom-function blocks remain raw. Nikon/Apple and LibRaw paths are unchanged.
No time zone is inferred from a manufacturer name. An edited note whose byte order or
layout no longer matches the enclosing TIFF is rejected with retained raw evidence.

Settings arrays must declare the exact byte count before individual positions are decoded.
Out-of-note values, truncated tables and invalid ranges produce explicit diagnostics and
a malformed result while retaining valid observations before and after a malformed value. Unsupported types/shapes retain
raw entries/bytes with diagnostics; they do not become guessed normalized values.
Manufacturer selection resolves the top-level Make independently of IFD tag ordering and
refuses ambiguous duplicate Make declarations. Nested structures are not followed as
unverified IFD pointers. Existing TIFF directory cycle/depth/resource checks remain active.

The camera fixtures and synthetic endian/range/array cases are in
`conformance/corpus/native-vendor-canon.json`, `native-vendor-sony.json` and `native-vendor-fujifilm.json`; the standard conformance runner automatically
replays them through the production FFI and checks every located observation against the
original source bytes. Actual JPEG imagery, metadata-only captures and synthetic inputs
are labelled separately. Capture provenance is not cryptographic camera authenticity.
See [sample notices](../conformance/licenses/vendor-samples-NOTICE.md) for redistribution
terms and format references.

## Normalized fields and evidence

The existing fields/search/compare/report interface exposes shared identity keys
`metadata.device_serial`, `metadata.lens_serial`, `metadata.lens_model`,
`metadata.owner` and `metadata.firmware`. Numeric Canon serials retain their full
integer spelling. Every alternative keeps its own observation references. A disagreement
with standard EXIF or LibRaw is unresolved; a matching value from two branches of
the same parser family does not become independent corroboration. LibRaw's `raw`
packet identifies provenance while its whole-image identity claims use the same
semantic image scope as the direct TIFF observations. Separate item/decoded-message
scopes remain separate.

Vendor-specific settings use `camera.canon.*`, `camera.sony.*` and
`camera.fujifilm.*`, including original `_code` suffixes. Unknown codes remain exact
integers and never become guessed lens names. Ratios remain numerator/denominator
text in these normalized keys; the original rational value and encoded bytes stay
linked. Known Canon fixed-ISO codes additionally produce `camera.iso`; Auto and
use-standard-EXIF codes do not invent an ISO measurement. Observed automatic
white-balance code zero produces `camera.white_balance = auto`. Other codes retain
their vendor-specific values. No manufacturer timestamp is manufactured: existing
EXIF capture timestamps retain original precision and an unknown zone.

Privacy derivatives remove owner/serial claims and their source observations. The
existing encoded-payload stripping also removes the same bytes from duplicate raw
MakerNote tags and the full retained MakerNote packet. This rule does not modify
the evidence image. `vendor_metadata.rs` checks stored claim searches, alternative
resolution, family independence, timeline zone preservation, LibRaw packet links
and absence of owner/serial values from the derivative.
