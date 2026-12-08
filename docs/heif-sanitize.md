# Static HEIC, HEIF and AVIF copies

The image sanitization command supports local `hvc1` HEVC and `av01` AV1 image
items, and `grid` images referencing local coded tiles. It applies the same
version 1 location, identity, dates and full policies used for JPEG, PNG and WebP.
EXIF and XMP are rewritten together, so removing EXIF GPS also removes supported
XMP GPS duplicates. Selective policies retain unrelated metadata. Full removal
retains only the supported EXIF fields needed for rendering; XMP items disappear.

```sh
metaxtract sanitize photo.heic photo-location-removed.heic --image-remove location
metaxtract sanitize picture.avif picture-clean.avif --image-remove all
metaxtract sanitize photo.heic unused.heic --image-remove location --preview
```

The preview runs the same isolated transformation and normal-parser verification,
returning a receipt without publishing the output. Output paths must be new.
The receipt includes policy version, observed removed/retained fields, original
and output hashes, protected-rendering digest and verification scope.

The writer reads typed item information, item locations, ordered property
associations including essential bits, primary-item selection and complete
supported item-reference lists. It accepts explicit, bounded local `iloc`
construction methods 0 and 1, including `idat` and multiple extents. Output uses
new 64-bit explicit extents into a compact `mdat`. Only retained payloads are
written: the original `mdat`/`idat` is never copied wholesale. Image extent order
and bytes remain unchanged; there is no recompression.

Supported rendering relationships are `dimg` for grids, `thmb`, `auxl` for the
standard HEIF/AVIF alpha and depth auxiliary types, and `prem`. Metadata `cdsc`
references are updated when their source item disappears. Ordered image
properties retain their original bytes, index, association order and essential
bits, including codec configuration, `ispe`, `pixi`, `colr` ICC/nclx, `irot`,
`imir`, `clap`, `pasp` and supported HDR color properties. The original coded
items, thumbnail and auxiliary payloads remain protected together with the main
image. Before publication the writer reparses the output, compares the protected
item graph and payload digest, and checks that reapplying the policy changes
nothing. The app independently extracts the candidate through its ordinary
parsers and rechecks the original before atomic publication.

Encrypted or external items, construction method 2, unspecified extent lengths,
metadata overlapping another item, unsupported derived images, unknown essential
properties, unknown references, image sequences and offset-sensitive unknown
boxes are refused. Gain-map/tone-map representations whose complete rendering
semantics are outside the supported graph are refused, rather than discarded.
Authenticity UUID/JUMBF containers are currently refused for HEIF rewriting.
Known metadata removal does not anonymize visible pixels, coded-image comments,
ICC profile contents, item names or unrecognized nonessential properties.

The retained [encoded fixtures](../conformance/corpus/heif-sanitize-samples.json)
contain twelve self-generated HEIC/AVIF images: single images, grids, multiple
extents, `idat`, nonopaque alpha, depth, thumbnails, rotation and ICC/nclx color.
They are synthetic encoded pictures, not captured camera photographs. The
[independent checker](../conformance/heif_sanitize.py) compares exact protected
graphs and encoded bytes, checks removed bytes and unrelated metadata, and can
require installed test-only libheif to compare decoded RGBA pixels:

```sh
python conformance/heif_sanitize.py --metaxtract target/debug/metaxtract --decode
```

libheif is a verification dependency only; the product neither loads it nor
requires a decoder executable. The default native conformance corpus additionally
runs positive copies and malformed/unsupported refusal cases on every platform.
The format model follows the [AVIF specification](https://aomediacodec.github.io/av1-avif/v1.2.0.html)
and its HEIF/ISOBMFF references. This support is bounded to the structures above;
it is not a claim of complete HEIF, AVIF or HDR conformance.
