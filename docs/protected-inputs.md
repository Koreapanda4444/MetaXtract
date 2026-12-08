# Password-supplied input analysis

[English](protected-inputs.md) | [한국어](protected-inputs_KR.md)

A session password opens supported protected inputs for metadata analysis. It does
not recover passwords, change the original, remove permissions or authenticate an
author. PDF behavior is retained alongside these ZIP and Office combinations:

| Input | Supported password/encryption combinations | Verification before internal results |
|---|---|---|
| ZIP | Traditional ZipCrypto; stored and deflate | Password header, declared sizes and CRC32; these are not cryptographic authenticity |
| ZIP | WinZip AE-1 and AE-2, AES-128 or AES-256; stored and deflate | Password verifier and HMAC-SHA1-80; AE-1 also requires its declared CRC32, while AE-2 uses its version-specific CRC rule |
| DOCX, XLSX, PPTX in encrypted CFB | ECMA-376 Standard AES-128/SHA-1 | Password verifier and ordinary decrypted-package checks; no authenticated package claim |
| DOCX, XLSX, PPTX in encrypted CFB | Agile AES-CBC AES-128/SHA-1 or AES-256/SHA-512 | Password verifier and package HMAC before publishing decrypted members |
| PDF | Existing qpdf-supported session-password subset | Existing PDF encryption, permission and separate signature-verification meanings |

Use the shared CLI operation:

```sh
metaxtract inspect protected.zip --input-password-stdin
metaxtract inspect protected.docx --input-password-stdin
metaxtract scan protected-folder --case investigation.mxcase --input-password-stdin
```

Supply the UTF-8 password on standard input; one final line ending is removed.
There is no password argument or environment variable. Use a secure stdin producer
when piping a credential. `--pdf-password-stdin` remains a compatibility alias;
do not combine the aliases. A supplied empty value explicitly attempts an empty
password and differs from omitting the option. Passwords containing NUL or longer
than 16,384 bytes are rejected.

In **Scan queue**, enable **PDF / ZIP / Office password (next scan roots only)**
and enter the masked value before starting. The opt-in checkbox allows an explicit
empty password. Submission consumes the credential. Its scope is the submitted
root input selection: it is never automatically forwarded to nested inputs or a
later queued scan. Enter a password again for another protected input operation.

The shared `SessionSecret` API retains the original `PdfPassword` compatibility
name. Rust buffers are zeroizing and diagnostic formatting is redacted. The secret
travels through a framed anonymous pipe to the matching bundled worker, outside
its JSON/control file. It is absent from arguments, environment, settings, case
records, cache keys, reports, receipts and task history. Authenticated operations
bypass the metadata cache and reject checkpoint resume/incremental reuse; start a
new scan and provide the password again. Extracted metadata that the user asks to
save remains ordinary case data and may contain sensitive document contents.

Native structure parsing, KDF, decryption, integrity checks and decompression run
inside the isolated worker. The same task deadline and cumulative recursive
budgets apply through these stages. Decrypted packages stay in bounded memory;
there is no plaintext file beside the original or in a persistent cache. KDF work
is capped at 1,000,000 iterations and excessive declared work produces
`CryptoWorkLimitExceeded`, separately from ordinary read, allocation, member,
decoded-output and deadline failures. Cancellation or timeout terminates and reaps
the active worker; a missing worker has no in-process fallback.

ZIP path, local/central-header, member-size, expansion and CRC checks still apply
after decryption. Office plaintext goes through the ordinary content-type,
relationship and package parsers. Password absence, unsupported methods, malformed
structures, verifier/integrity failure and exhausted resources remain distinct
where the available evidence permits. A wrong password and damaged verifier bytes
can be indistinguishable; diagnostics do not invent a cause or publish unauthenticated
internal payloads as completed results.

The ZIP and Office adapters use owned C++ format code with the reviewed bundled
qpdf native AES/SHA provider and owned SHA-1/HMAC/KDF support. They do not enable
implicit operating-system or libarchive crypto backends and do not execute Office,
7z, Python or a password service. See [dependency policy](dependencies.md).
Unsupported combinations include ZIP AES-192/other strong-encryption formats,
encrypted 7z/RAR, legacy Office RC4/XOR, other Office algorithms, certificate/IRM
protection and password recovery. ODF and HWP protection support is unchanged.

The [retained verification samples](../conformance/corpus/protected-input-samples.json)
include generated ZIP method/key/version combinations and encrypted DOCX/XLSX/PPTX,
plus identified unchanged upstream Office samples. Tests separate generated from
upstream inputs, correct/empty/absent credentials, wrong-password or damaged data,
tampered authentication, excessive KDF and parser budgets. Python cryptography and
Office document generators are verification-only tools, not product dependencies.
The format references are [MS-OFFCRYPTO](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-offcrypto/)
and [WinZip AES](https://www.winzip.com/en/support/aes-encryption/).
