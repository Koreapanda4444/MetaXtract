# Image metadata copies

Sanitized copies preserve the source and refuse an existing output path. The bundled isolated worker transforms image metadata; the app re-extracts the original and candidate through the normal parser, verifies protected rendering data, rechecks source identity and hashes, then publishes the verified candidate without overwriting another file.

Image policy version 1 is separate from document property groups. Existing saved jobs without the image policy fields retain the previous full non-rendering removal policy. New batch jobs persist the selected image version/mask and signature consent for pause, reopening and retries.

| Image group | Mask | Verified removal |
|---|---:|---|
| `location` | 1 | EXIF GPS directory and payload; supported EXIF GPS XMP properties; IPTC City, Sublocation, Province/State, Country/Code and corresponding supported XMP properties |
| `identity` | 2 | Supported EXIF artist, copyright, owner, body/lens serial fields; supported XMP creator/contact/serial properties and IPTC byline/contact datasets |
| `dates` | 4 | Supported EXIF creation/modification/original/digitized dates, offsets, subseconds and GPS date/time; supported XMP dates, IPTC dates/times, PNG timestamp and standard date keywords |
| `all` | 8 | Existing full non-rendering metadata removal while retaining the supported rendering information |

Combine selective groups with commas; `all` is used alone. Unknown metadata is outside the verified selective removal scope. Visible pixels, unselected fields, color profiles and unknown packets may still disclose information.

```sh
metaxtract sanitize original.jpg location-removed.jpg --image-remove location --preview
metaxtract sanitize original.jpg location-removed.jpg --image-remove location
metaxtract sanitize original.png identity-date-removed.png --image-remove identity,dates
metaxtract sanitize original.webp clean.webp --image-remove all
metaxtract sanitize-batch create image-job copies photo1.jpg photo2.png --image-remove location
metaxtract sanitize-batch run image-job
metaxtract sanitize-batch resume image-job
```

`--preview` runs the same transformation and independent re-extraction in a private temporary directory and returns proposed changed/retained fields, policy, source hash and warnings. It does not create the requested output. In the desktop, choose image groups under Create sanitized copy and use Preview exact metadata changes before creating the copy. The batch panel exposes the same image groups.

JPEG, PNG and WebP selective copies preserve encoded image data, orientation, color/ICC, resolution and supported animation/frame timing. TIFF directories are compacted in place; retained out-of-line values keep their original offsets and selected directory/value bytes are overwritten. This preserves supported MakerNote offsets for location removal. Identity/date removal with MakerNote is refused because selected values inside the opaque packet cannot be verified. Aliased/overlapping selected and retained TIFF ranges, unsupported TIFF types, embedded TIFF XMP/IPTC/Photoshop carriers, extended JPEG XMP and unknown APP13 formats are explicitly refused when their preservation/removal cannot be verified. Unknown packets are never silently dropped during selective removal.

The receipt includes policy version/mask, original/output hashes, protected rendering digest, normal-parser before/after field comparisons, unknown-scope explanation and signature warnings. A changed or removed signature requires explicit `--allow-signature-invalidation`; consent is stored in batch jobs. Matching rendering digests establish protected compressed payload and declared rendering-data equality; they do not authenticate a photograph or establish that visible content is anonymous.

HEIC/HEIF and AVIF use a separate bounded item-graph repacker described in the format support documentation. Unsupported rendering relationships are refused instead of flattened or re-encoded.

Document `--remove author,title,description,dates,custom,application` keeps its existing meaning. It does not select image groups.
