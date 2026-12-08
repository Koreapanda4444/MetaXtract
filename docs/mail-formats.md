# Outlook MSG and MBOX

[English](mail-formats.md) | [한국어](mail-formats_KR.md)

`metaxtract inspect message.msg` and ordinary scans use the bundled worker's
bounded CFB reader for Outlook MSG. The same records feed search, field comparison,
CSV/JSONL exports, timeline, relationships and reports. No Outlook installation,
mail client, external link fetch or execution of a body/attachment is involved.

## Outlook MSG

The implemented mail class is `IPM.Note` and its explicit subtypes. Appointments,
contacts and other MSG object classes retain their raw properties and report an
unsupported object; they are not classified as email messages.

The parser retains CFB stream fragments and decoded stream identities, the complete
16-byte MAPI property records, flags, types and unknown property streams. It reads
Unicode strings, String8 with a declared message/internet code page, fixed values,
fixed/variable multiple-valued properties, named-property GUID/LID/string mappings,
senders, recipients, subject, message ID, transport headers, submitted/delivered
FILETIME values, declared body formats and attachment metadata. Unknown String8
code pages remain raw. Compressed RTF is identified and retained without inventing
plain text; HTML bytes retain their declared format.

A legacy producer variant that stores a terminating NUL within a single-value
string stream is accepted only when its exact length/terminator is consistent.
It is marked `legacy_terminated_stream`. Other mismatched lengths, missing streams,
invalid character encodings and zero-length string streams produce partial errors
while earlier valid fields survive. Multiple values and repeated properties remain
separate observations, including conflicting alternatives.

File attachments become recursive attachment sources. An embedded MSG storage is
also inspected in place and exported to a virtual standalone CFB for recursion:
its reachable subtree streams and named map are retained, the embedded property
header is converted to a top-level header, and FAT/miniFAT/directory links are
rebuilt. Rewritten bytes have a virtual packet identity, never a fabricated
contiguous range in the original MSG. Duplicate filenames retain distinct storage
identities. This bounded exporter supports ASCII CFB entry names and at most 109
FAT sectors; other layouts retain observations and return a specific unsupported
export result. Existing entry/depth/member/decoded/allocation/time limits apply.

## MBOX variants

| Input name | Interpretation |
|---|---|
| `archive.mboxrd` | Explicit mboxrd; remove exactly one `>` from body lines matching `>+From ` |
| `archive.mboxo` | Explicit mboxo; remove one `>` from body lines starting `>From `; preserve `>>From ` |
| `archive.mbox` or an undeclared `From ` envelope | Variant unconfirmed; retain original quoting and report that selection is required |

Use `metaxtract inspect archive.mboxrd` or scan files with these explicit suffixes.
For an original generic `.mbox`, retain that evidence unchanged and inspect a
byte-identical working copy named `.mboxo` or `.mboxrd`; record the original hash.
The public native parser IDs are `email.mboxrd` and `email.mboxo`; `email.mime`
handles EML and unconfirmed mailboxes. File extensions are an explicit user choice,
not evidence of the original writer's format.

The mailbox scanner reads bounded chunks and retains one message buffer at a time.
It recognizes ctime-shaped sender envelopes, checks message boundaries and routes
messages through the existing MIME parser. A non-envelope `From ` body line remains
data. Original envelope/message ranges, message ordinal and a stable virtual source
ID are retained. Quoting removal uses a virtual byte source. A missing final newline,
malformed later message or resource ceiling preserves earlier extracted results and
records the incomplete range. `Content-Length` framing is identified as a possible
mboxcl/mboxcl2 variant and refused rather than parsed as confirmed mboxo/mboxrd.

Decoded subject/sender/recipient/message ID fields have `email.*` claim keys.
Numeric-zone RFC 5322 dates and MSG FILETIME timestamps feed the timeline; an
unknown `-0000` zone remains unknown. A shared Message-ID is a metadata relationship,
not proof that two files or authors are identical.

## Validation sources

`conformance/corpus/native-msg-mbox.json` contains independently serialized CFB/MAPI
and mbox boundary cases plus unchanged real MSG samples from Apache POI at
`2e87c6f045a251a5687016b3d1726ff55996195b` and the five-message RLUG mailbox retained
by Apache James Mime4j at `55cad31f9d280f82c22c1f61d818f3cd79f096c3`.
Their source URLs, Git blob IDs, SHA-256 digests and Apache licenses/notices are
retained with the corpus. POI's independent subject/body/embedded-message test
expectations and Python's mailbox reader establish representative expectations.
These are bounded format samples, not claims to support every Outlook producer or
mailbox variation. Some real samples contain malformed zero-length MSG strings or
an unsupported mail-body charset and deliberately retain a partial status.

Format references: [MS-OXMSG 18.0](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxmsg/),
[variable property size rules](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxmsg/bac41dfb-c824-4e3c-9b5e-b61106f6739f),
[multiple-valued streams](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxmsg/c9acab01-8352-4b85-b54c-e080d0d27b07),
[RFC 4155](https://www.rfc-editor.org/rfc/rfc4155).
