# Korean mapping provenance

`CP949.TXT` is the complete Microsoft CP949-to-Unicode table 2.01 dated
2000-01-07, downloaded without modification from:

<https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WINDOWS/CP949.TXT>

SHA-256: `f57e6fef9d1ed44f445e319a8e1b879ce6b6064520ab571c341e47b892e32abc`.
It contains 128 ASCII mappings and 17,048 assigned two-byte mappings. The
8,226 mappings whose two bytes are both A1–FE form the strict EUC-KR repertoire
used by this decoder. Unassigned positions remain errors.

`UNICODE-LICENSE.txt` is the full Unicode License V3 downloaded from
<https://www.unicode.org/license.txt>. SPDX identifier: `Unicode-3.0`.
The permission notice allows use, modification and redistribution, including
commercial redistribution, when the copyright and permission notice accompanies
the data/software or its associated documentation. Keep this license with the
source and the installed native notices; the derived table is not an exception.
No separately linked library, runtime download or executable is involved.

`conformance/generate_korean.py` verifies the source hash and generates
`src/korean_mapping.hpp` offline. Its complete source is retained so regeneration
and exhaustive decoder verification do not depend on a machine's locale/codecs.
