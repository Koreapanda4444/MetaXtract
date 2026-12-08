# Dependency policy

CLI analysis cancellation uses pinned `ctrlc` 3.5.2 with `termination` enabled.
Its published source, MIT/Apache-2.0 notices and Rust 1.69 minimum were reviewed
against Rust 1.89. Unix `nix`, Apple `dispatch2` and Windows `windows-sys` already
exist in the lock; only the wrapper is added. Its one handler thread calls existing
cancellation controls for Ctrl+C and Unix SIGTERM/SIGHUP. No executable or parser
is added. Packaging includes original notices and Cargo sources.
See the [manifest](https://docs.rs/crate/ctrlc/3.5.2/source/Cargo.toml) and
[handler contract](https://docs.rs/ctrlc/3.5.2/ctrlc/fn.set_handler.html).

Scoped analysis jobs enable the existing pinned rusqlite 0.41.0 `hooks` feature
for cancellable SQLite progress callbacks. This adds no library or runtime program;
the existing MIT/Apache-2.0 license notices and three-platform SQLite build remain
unchanged. Jobs use private disk indexes and bounded per-connection page caches.

The desktop directly reuses egui's already locked `ab_glyph` 0.2.32 (Apache-2.0)
to validate installed font faces and Hangul coverage before selecting a fallback.
Its upstream LICENSE and pure-Rust parser were reviewed; it is already distributed
on Windows, macOS and Linux through egui, so this adds no new package or runtime tool.
Operating-system fonts remain on the user's machine and are not redistributed.

C2PA semantic display uses exact-pinned ciborium 0.2.2 with a depth-limited reader and
bounded packet/value counts. The Apache-2.0 LICENSE files for ciborium, ciborium-io and
ciborium-ll were reviewed and are collected by the existing Rust notice packager. Native
carrier/JUMBF extraction remains in C++; this dependency interprets retained CBOR claims.

PDF CMS verification statically bundles OpenSSL 3.6.3 through exact-pinned `openssl`
0.10.82 and checksummed `openssl-sys`/`openssl-src` packages. Their Apache-2.0/MIT notices
and the bundled OpenSSL LICENSE were reviewed; the existing recursive Rust notice collector
ships them with distributions. No system OpenSSL library or command-line executable is used.
Builds require Perl and a C compiler; the production worker performs CMS checks in process.

Rust case transport uses exact-pinned `zip` and `ed25519-dalek` releases with
checksummed transitive packages in `Cargo.lock`. The transitive `fiat-crypto`
MIT/Apache-2.0/BSD-1-Clause license files were reviewed; BSD-1-Clause permits
redistribution and requires retaining its source copyright and disclaimer.

[English](dependencies.md) | [한국어](dependencies_KR.md) | [Project README](../README.md)

[`third-party.lock.toml`](../third-party.lock.toml) is the reviewed source-of-truth for native and bridge dependencies. Every
entry has an exact release, tag, and peeled commit revision. `python conformance/validate.py --online`
checks the tag against that commit, including annotated tags. A dependency is not enabled merely because it is
listed; the format-specific commit must still add a minimal adapter, verify its build options, and
record the notices shipped with the application.

Copyleft libraries permitted by [`dependency-policy.toml`](../dependency-policy.toml) are bundled dynamically so their license
and replacement requirements remain practical. FFmpeg must be configured without GPL or nonfree
components. Codec plugins pulled by libheif require their own review before enabling decoding.

Exiv2 is intentionally not selected while the project has no GPL-compatible distribution policy.
The image plan instead starts from focused libraries and MetaXtract-owned adapters. ExifTool and
ffprobe are forbidden as production runtime dependencies. The retired Python application is
absent from the final product tree; build/verification scripts do not ship as runtime services.

Dependency updates must change the version and revision together, rerun license validation, and
pass the malformed-file conformance corpus before merging.

[`Cargo.lock`](../Cargo.lock) pins active Rust dependencies and registry checksums.
`python conformance/validate.py --cargo` checks their declared SPDX licenses, including transitive build dependencies. This is a
declaration check; the notices and native build configuration still need review when an adapter
actually enables a library. Cargo builds the extraction core through the same CMake target used
by standalone native builds, then links the generated `cxx` bridge against that archive.

Run dependency validation from the repository root:

The active image metadata adapter statically bundles reviewed pugixml 1.16 and zlib 1.3.2.
CMake fetches their exact commits into `target/native-sources/<name>-<commit>` and reuses
those sources across Cargo profiles and standalone builds. Each use checks the Git commit
and rejects changes to tracked files; compiled objects remain in each build's own directory.
Git is required for these checks. Concurrent source fetches are locked, and CI caches only
these reviewed sources separately from media build artifacts. Explicit CMake source overrides
remain available. No system-library fallback or runtime download is used.
Installed builds include their original license notices
under `share/metaxtract/licenses`. Build tools and source fetches are build-time requirements.

The active RAW adapter dynamically bundles LibRaw 0.22.2, with LGPL/CDDL notices and the
original copyright list. Its pinned source is built without optional RawSpeed, DNG SDK,
JPEG or color-management dependencies. Cargo launches resolve it from the installed native
library directory; packaging a standalone Rust application must include this library and its
notices. Libheif remains reviewed but inactive; HEIF metadata currently uses bounded native
box/item parsing, without third-party pixel decoders.

```bash
python conformance/validate.py --online
python conformance/validate.py --cargo
```

The online check requires network access. The Cargo check requires the pinned Rust toolchain
and dependency metadata. See [conformance](../conformance/README.md) for the build environment.

The active audio adapter dynamically bundles TagLib 2.3.2 and its explicitly pinned UTFcpp
4.2.0 headers (Boost Software License 1.0). Implicit Git submodule fetching is disabled.
TagLib uses the reviewed zlib target; system dependencies and installed UTFcpp packages are
not substituted. Original LGPL/MPL and UTFcpp notices are included in installed builds.

The media adapter bundles shared FFmpeg 9.0.2 avformat, avcodec, avutil, swscale and
swresample libraries. Its build-only Python driver configures pinned sources and reviewed zlib.
It requires GNU make and a shell; Windows uses MSVC with MSYS2 bash/make. The new runtime
requires neither Python nor metadata executables. Installed builds include the original LGPL
notice and actual configuration manifest. The build cache includes source/zlib revisions,
compiler, CRT and sanitizer settings and uses a stable source path across Cargo profiles.

The PDF adapter statically bundles qpdf's locked library/native-crypto source lists and reviewed
libjpeg-turbo, with JPEG SIMD, tools and TurboJPEG disabled. It does not discover system zlib,
JPEG, OpenSSL or GnuTLS packages. Original Apache, IJG and libjpeg notices are installed.
Generated qpdf buffer/string pipelines and warning retention add parser-local budget hooks;
their pinned source and modifications remain identified. Original source files remain unchanged.
This software is based in part on the work of the Independent JPEG Group.

The archive adapter additionally bundles libarchive 3.8.9, liblzma from XZ 5.8.4 (0BSD), and libbzip2 1.0.8 (bzip2-1.0.6 license). These are source-pinned library-only builds; command-line tools, scripts, upstream tests and implicit host-library discovery are disabled. This software includes libbzip2 by Julian R. Seward and XZ Utils by its authors and contributors. Allocation interception is a MetaXtract build modification, while the reviewed upstream source cache remains unchanged.

The Rust desktop pins eframe/egui 0.32.3 with native Glow, X11 and Wayland support; web backends
and bundled file-dialog executables are disabled. The reviewed `libloading` ISC license permits
redistribution with its notice. Egui's original Ubuntu, Noto Emoji, Hack and emoji-icon fonts retain
the Ubuntu Font License 1.0, SIL OFL 1.1 and MIT/Bitstream notices in
`crates/metaxtract-gui/assets/third-party-notices.txt`. These allow embedding and redistribution
with their notices; original names and unmodified font data are preserved. Korean glyphs are
loaded from an installed system font (or `METAXTRACT_FONT_PATH`), which is not redistributed.

Optional update checks use pinned ureq 3.1.2 with rustls and embedded Mozilla trust anchors from webpki-roots. The trust-anchor data uses CDLA-Permissive-2.0, which permits redistribution when its complete agreement is made available with the data. The package notice collector includes the original webpki-roots LICENSE under licenses/rust/. rustls/ring retain their original Apache/MIT/ISC notices. No system curl, browser automation or metadata subprocess is used for update requests.

Linux AppImages additionally contain the pinned type2-runtime 20251108 stub, with statically linked LGPL-2.1 libfuse 3.15.0 and permissive squashfuse/musl/zstd/zlib/mimalloc components. `licenses/appimage/` preserves their original notices. The Linux corresponding-source archive includes the unmodified runtime, its libfuse patch/build recipe, complete libfuse/squashfuse archives and replacement/relinking instructions under `distribution/AppImage/`. GPL libfuse utilities are not included in the runtime. Download inputs are SHA-256 pinned independently of the metadata engine dependencies.

The final distribution uses rusqlite 0.41.0 / SQLite 3.54.1, zip 9.0.5, url 2.5.9 and rustix 1.1.6 security updates. The curve25519 serial backend excludes the affected AVX-512 implementation. See the [dependency security review](security-review.md) for advisory IDs, the scoped exception and remaining maintenance warnings.

Protected ZIP and Office inputs reuse the already pinned qpdf 12.4.2 native AES
and SHA-512 provider by its explicit `native` name. No OpenSSL/CNG/system-library
backend is discovered for these C++ paths. The native libarchive build keeps its
crypto backends disabled; MetaXtract's own bounded ZIP reader performs ZipCrypto
and AE-1/AE-2 verification. Project-owned SHA-1, HMAC and PBKDF2 adapters implement
the algorithms prescribed by WinZip and MS-OFFCRYPTO; SHA-1 is not used for new
evidence signatures. The existing qpdf Apache-2.0 source/notices cover reused
primitives. No new product dependency or metadata subprocess is introduced.

`conformance/protected_inputs.py` is an optional fixture-generation tool, separate
from product and CI replay. It uses Python cryptography and python-pptx only when
regenerating retained inputs. Four unchanged encrypted reference inputs and two
plain DOCX/XLSX packages come from MIT-licensed msoffcrypto-tool at
`bdb71ea5dfbdee2f3cd86f8852e74be7a6f15667`; the corpus records exact bytes/hashes
and `conformance/licenses/msoffcrypto-MIT.txt` retains the original license.
