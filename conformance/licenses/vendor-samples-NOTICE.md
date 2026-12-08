# Camera regression sample notices

Fixtures are test data; none is an executable runtime dependency or a tag dictionary.
Original byte identities and source paths are in each corpus record. Synthetic fixtures
are MetaXtract-authored and have no third-party image content.

## Canon DIGITAL IXUS 400

`native-vendor-canon.json`: unchanged `jpg/Canon_DIGITAL_IXUS_400.jpg` from
[ianare/exif-samples](https://github.com/ianare/exif-samples/tree/5332a9cf0220e9c6c93f88a187daa90808051e10),
original [Ducati749.jpg](https://commons.wikimedia.org/wiki/File:Ducati749.jpg).
Author: Monster1000 (original uploader; embedded camera owner Jean-Pierre Grignon).
The upstream test repository resized the picture using GIMP; MetaXtract retains its
fixture bytes unchanged. Licensed under [CC BY-SA 3.0 Unported](https://creativecommons.org/licenses/by-sa/3.0/)
([legal code](https://creativecommons.org/licenses/by-sa/3.0/legalcode)). The image
and adaptations remain under that license; this does not license the application code
under CC BY-SA. Source description also offers GFDL 1.2 or later; this redistribution
selects CC BY-SA 3.0. No endorsement is implied.

## Canon PowerShot S70

The unchanged libexif metadata-only capture already retained in
`native-camera-captures.json` is reused with additional assertions. Its LGPL-2.1-or-later
notice remains in `libexif-COPYING.txt`; see the recorded original Git revision/blobs.

## Format-fact references

The independently written bounded reader uses numerical format facts, not copied code
or a copied tag table. Canon's TIFF base, settings-array positions and basic tags are
cross-checked with David Burren's Canon MakerNote research and Evan Hunter's
[Canon format notes](https://www.ozhiker.com/electronics/pjmt/jpeg_info/canon_mn.html).
A small set of identifiers is cross-checked with Apache-2.0 metadata-extractor
(revision `4d5cd46935c1987d8b19bfb49f3a24eb1d832e53`), Copyright 2002-2026 Drew Noakes
and contributors. Its original Apache license is retained as
`metadata-extractor-Apache-2.0.txt`. No Exiv2 or ExifTool implementation/table is copied
or distributed. ExifTool, when separately installed, is a verification tool only.

## Sony DSC-G1 and DSLR-A450

Two camera-recorded APP1 metadata captures from Apache-2.0 metadata-extractor,
revision `4d5cd46935c1987d8b19bfb49f3a24eb1d832e53`, Copyright Drew Noakes and
contributors. Original source paths, Git blob IDs and SHA-256 are in
`native-vendor-sony.json`. Each test input removes only the six-byte APP1
identifier to exercise the unchanged TIFF bytes directly. No photographed artwork
is included. The DSLR-A450 capture lacks an out-of-line preview; it intentionally
returns a malformed/partial result while retaining valid settings both before and
after that reference. The upstream `SonyType1MakernoteTest.java` independently
expects the DSC-G1 exposure/quality/macro/stabilization descriptions. Its original
Apache-2.0 license is in `metadata-extractor-Apache-2.0.txt`. These factual metadata
captures do not authenticate a camera or establish all Sony models' compatibility.

## Fujifilm FinePix Z33WP and 6900ZOOM

The unchanged LGPL-2.1-or-later Z33WP metadata capture is reused from the existing
libexif corpus; its notice is `libexif-COPYING.txt`.

`Fujifilm_FinePix6900ZOOM.jpg` is unchanged from ianare/exif-samples revision
`5332a9cf0220e9c6c93f88a187daa90808051e10`, original
[Hylidae cinerea.JPG](https://commons.wikimedia.org/wiki/File:Hylidae_cinerea.JPG),
photograph by Ianaré Sévi, [CC BY 3.0 Unported](https://creativecommons.org/licenses/by/3.0/)
([legal code](https://creativecommons.org/licenses/by/3.0/legalcode)). The upstream
repository resized the image with GIMP; MetaXtract makes no further pixel or metadata
changes. Attribution and modification information must accompany redistribution of
this test image. No endorsement is implied.

Only version `0130` is interpreted. Supported Fuji numeric identifiers are
cross-checked against Apache-2.0 metadata-extractor's Fujifilm directory and the
LGPL libexif capture's independent parsed report; those are format facts, not a copied
implementation or bulk dictionary. Original notices are retained as above.
