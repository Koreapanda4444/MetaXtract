# Korean text decoding

The C++ text decoder supports the complete reviewed Microsoft CP949 mapping and
strict EUC-KR in addition to the existing UTF-8, UTF-16, ASCII, ISO-8859-1 and
Windows-1252 paths. The same decoder serves RFC2047 email header words, text MIME
bodies, RFC2231 extended attachment filenames, and OLE property-set strings and
dictionary names. It runs in process on Windows, macOS and Linux, with a compiled
constant table and no locale, iconv, OS-codepage or subprocess dependency.

## Labels and scope

Labels are ASCII case insensitive; surrounding ASCII whitespace is ignored and
underscores normalize to hyphens. Original declarations remain separate evidence.

| Decoder | Accepted Korean labels |
| --- | --- |
| CP949 / Unified Hangul Code | `949`, `cp949`, `windows-949`, `windows949`, `x-windows-949`, `ms949`, `ms_949`, `uhc`, `ks_c_5601-1987`, `ks_c_5601-1989`, `ks_c_5601`, `ksc_5601`, `ksc5601`, `ksc5601-1987`, `csKSC56011987`, `iso-ir-149`, `korean` |
| Strict EUC-KR | `EUC-KR`, `euc_kr`, `euckr`, `csEUCKR`, `51949`, `cp51949` |

Microsoft assigns the MIME/.NET label `ks_c_5601-1987` to numeric codepage 949.
MetaXtract applies that compatibility convention consistently, including in mail.
An explicit EUC-KR declaration instead accepts ASCII and assigned A1–FE/A1–FE
pairs only; CP949 extension bytes are errors. This deliberately differs from the
WHATWG web decoder, whose EUC-KR label also accepts UHC extensions. There is no
retry with a different encoding, replacement character insertion, Unicode
normalization or character-set inference. IBM-949, Johab, ISO-2022-KR, private-use
extensions absent from the reviewed table, and an eight-byte composing Hangul
extension are unsupported. A4D4 maps directly to U+3164 as the source table states.

## Evidence and failures

Raw email headers, encoded bodies, transfer-decoded payloads and raw OLE
properties remain available. Encoded words additionally retain
`encoded_word_charset`, `encoded_word_payload`, `encoded_word_encoding` and
`encoded_word_decode_status`. RFC2231 names retain corresponding `parameter_*`
fields. Bodies retain `body_charset`, `body_payload`, `body_encoding` and
`body_decode_status`; successful Unicode is `body_text`. OLE text retains
`<property>_bytes` including its terminator, `<property>_code_page`,
`<property>_encoding` and `<property>_decode_status`, alongside the original
`declared_code_page` and `raw_property`. A successful property keeps its existing
name, such as `title` or `author`.

Decode states are `complete`, `invalid`, `truncated` and `unsupported`. For
supported failed decodes, `<prefix>_error_offset` identifies the beginning of the
first failing sequence in the decoded text byte payload. A terminal DBCS lead is
`truncated`; an illegal lead/trail or unassigned pair is `invalid`. OLE NUL
terminators are excluded before decoding so they do not hide a truncated final
lead. No partial string is returned after an encoding error. Invalid/truncated
text produces the existing `MalformedData` parser result, and an unknown
charset produces `UnsupportedParser`. Raw observations and other independently
parsed fields survive these failures; no new public parser status code is added.
Transfer-syntax failures (for example broken base64 or percent escapes) retain
their existing MIME diagnostics and original header/body bytes.

## Source, license and checks

The complete [Unicode/Microsoft CP949 table 2.01](https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WINDOWS/CP949.TXT)
is SHA-256 pinned and retained under `native/metaxtract-extract/data`. The
[Unicode License V3](../native/metaxtract-extract/data/UNICODE-LICENSE.txt) permits
redistribution with its copyright and permission notice. See the
[data provenance](../native/metaxtract-extract/data/README.md). Mapping generation
is an offline development operation; builds consume the checked-in table.

```sh
python3 conformance/generate_korean.py --check
g++ -std=c++20 -Wall -Wextra -Wpedantic -Werror -O1 \
  -Inative/metaxtract-extract/include conformance/korean_text.cpp \
  native/metaxtract-extract/src/text.cpp native/metaxtract-extract/src/mime.cpp \
  native/metaxtract-extract/src/email.cpp native/metaxtract-extract/src/ole_properties.cpp \
  native/metaxtract-extract/src/parser.cpp native/metaxtract-extract/src/budget.cpp \
  -o /tmp/metaxtract-korean-text
python3 conformance/korean.py --driver /tmp/metaxtract-korean-text
```

The standalone check verifies all 65,536 two-byte combinations in each Korean
mode, every single byte, empty input, aliases, UTF/Western preservation and
failure distinctions: 131,618 vectors total. Its 34 independent MIME/OLEPS
fixtures cover Korean author/title/body/filename, CP949 extended Hangul, Hanja,
Euro, Q/B words, a two-byte character crossing RFC2231 continuation segments,
invalid/unassigned/truncated/unsupported data and surviving valid OLE properties.
`native-korean.json` also contains CFB wrappers for the normal integrated native
conformance runner. The standalone check validates the property-set packets;
the integrated runner additionally validates their CFB containers. These checks
are separate from release/three-OS validation.

References: [Microsoft codepage identifiers](https://learn.microsoft.com/en-us/windows/win32/intl/code-page-identifiers),
[IANA charset registry](https://www.iana.org/assignments/character-sets/character-sets.xhtml),
[Oracle Korean codesets](https://docs.oracle.com/cd/E88353_01/html/E37853/iconv-ko-7.html),
[WHATWG Korean decoder](https://encoding.spec.whatwg.org/#euc-kr-decoder).
