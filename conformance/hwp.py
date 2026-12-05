"""HWP/HWPX fixtures and regressions. Python only constructs test inputs.

Usage: python3 conformance/hwp.py /path/to/hwp-native-harness [--samples DIR]
The product parser is C++; no Python code is called by product extraction.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
END, FREE, FAT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD


def record(tag, data, level=0):
    if len(data) >= 4095:
        return struct.pack("<II", tag | level << 10 | 4095 << 20, len(data)) + data
    return struct.pack("<I", tag | level << 10 | len(data) << 20) + data


def deflate(data):
    encoder = zlib.compressobj(wbits=-15)
    return encoder.compress(data) + encoder.flush()


def compound(entries):
    """Serialize small independently generated CFB v3 trees, without a CFB library."""
    # Entries contain (name, kind, payload, child, next_sibling).
    directory_count = (len(entries) + 1 + 3) // 4
    mini = bytearray()
    mini_fat = []
    starts = []
    regular = []
    for _, kind, payload, _, _ in entries:
        if kind != 2 or not payload:
            starts.append(END)
        elif len(payload) < 4096:
            first = len(mini_fat)
            count = (len(payload) + 63) // 64
            starts.append(first)
            mini.extend(payload + bytes(count * 64 - len(payload)))
            mini_fat.extend(range(first + 1, first + count))
            mini_fat.append(END)
        else:
            starts.append(None)
            regular.append(payload)
    mini_fat_count = (len(mini_fat) * 4 + 511) // 512
    mini_sectors = (len(mini) + 511) // 512
    next_sector = 1 + directory_count + mini_fat_count + mini_sectors
    for index, (_, kind, payload, _, _) in enumerate(entries):
        if kind == 2 and len(payload) >= 4096:
            starts[index] = next_sector
            next_sector += (len(payload) + 511) // 512
    if next_sector > 128:
        raise ValueError("small synthetic CFB fixture exceeds one FAT sector")
    fat = [FREE] * 128
    fat[0] = FAT

    def chain(first, count):
        for at in range(count):
            fat[first + at] = first + at + 1 if at + 1 < count else END

    chain(1, directory_count)
    chain(1 + directory_count, mini_fat_count)
    chain(1 + directory_count + mini_fat_count, mini_sectors)
    for start, (_, kind, payload, _, _) in zip(starts, entries):
        if kind == 2 and len(payload) >= 4096:
            chain(start, (len(payload) + 511) // 512)
    header = bytearray(512)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<HHHHH", header, 24, 62, 3, 0xFFFE, 9, 6)
    struct.pack_into(
        "<IIIIIIIII",
        header,
        40,
        0,
        1,
        1,
        0,
        4096,
        1 + directory_count if mini_fat_count else END,
        mini_fat_count,
        END,
        0,
    )
    struct.pack_into("<109I", header, 76, 0, *([FREE] * 108))

    def entry(name, kind, start, size, child=FREE, right=FREE):
        result = bytearray(128)
        encoded = (name + "\0").encode("utf-16le")
        result[: len(encoded)] = encoded
        struct.pack_into(
            "<HBBIII", result, 64, len(encoded), kind, 1, FREE, right, child
        )
        struct.pack_into("<IQ", result, 116, start, size)
        return result

    directory = entry(
        "Root Entry",
        5,
        1 + directory_count + mini_fat_count if mini else END,
        len(mini),
        1,
    )
    for start, (name, kind, payload, child, sibling) in zip(starts, entries):
        directory += entry(name, kind, start or 0, len(payload), child, sibling)
    directory += bytes(directory_count * 512 - len(directory))
    mini_table = struct.pack(
        "<" + "I" * (mini_fat_count * 128),
        *(mini_fat + [FREE] * (mini_fat_count * 128 - len(mini_fat))),
    )
    return (
        bytes(header)
        + struct.pack("<128I", *fat)
        + directory
        + mini_table
        + bytes(mini)
        + bytes(mini_sectors * 512 - len(mini))
        + b"".join(data + bytes((-len(data)) % 512) for data in regular)
    )


def summary():
    values = [(2, "검증 문서"), (4, "MetaXtract Fixture"), (20, "2026-01-01")]
    bodies, offsets = b"", []
    for tag, text in values:
        encoded = (text + "\0").encode("utf-16le")
        offsets.append((tag, 8 + 8 * len(values) + len(bodies)))
        value = struct.pack("<II", 31, len(encoded) // 2) + encoded
        bodies += value + bytes((-len(value)) % 4)
    section = (
        struct.pack("<II", 8 + 8 * len(values) + len(bodies), len(values))
        + b"".join(struct.pack("<II", *value) for value in offsets)
        + bodies
    )
    return (
        struct.pack("<HHI", 0xFFFE, 0, 0)
        + bytes(16)
        + struct.pack("<I", 1)
        + bytes.fromhex("60b6a29f6110d411b4c6006097c09d8c")
        + struct.pack("<I", 48)
        + section
    )


def hwp(
    flags=0,
    version=0x05000304,
    bad_deflate=False,
    missing_binary=False,
    nested=None,
    unknown=True,
    unknown_size=18,
    section_name="Section0",
    duplicate_properties=False,
):
    header = (
        b"HWP Document File"
        + bytes(15)
        + struct.pack("<IIII", version, flags, 0, 0)
        + bytes(208)
    )
    properties = record(16, struct.pack("<7H3I", 1, 1, 1, 1, 1, 1, 1, 0, 0, 0))
    binary = nested if nested else b"raw embedded fixture"
    info = properties + record(
        18, struct.pack("<HHH", 0x21, 1, 3) + "ole".encode("utf-16le"), 1
    )
    if duplicate_properties:
        info += properties
    if unknown:
        info += record(0x3FE, b"UNKNOWN_HWP_RECORD".ljust(unknown_size, b"X"), 0)
    body = record(66, b"paragraph-header") + record(
        67, "검증용 본문".encode("utf-16le"), 1
    )
    if flags & 1:
        info, body = deflate(info), deflate(body)
    if bad_deflate:
        info = b"bad deflate"
    entries = [
        ("FileHeader", 2, header, FREE, 2),
        ("DocInfo", 2, info, FREE, 3),
        ("BodyText", 1, b"", 4, 5),
        (section_name, 2, body, FREE, FREE),
        ("BinData", 1, b"", FREE if missing_binary else 6, 6 if missing_binary else 7),
    ]
    if not missing_binary:
        entries.append(("BIN0001.ole", 2, binary, FREE, FREE))
    entries.append(("\5HwpSummaryInformation", 2, summary(), FREE, FREE))
    return compound(entries)


def hwpx(
    *,
    missing=None,
    version="5",
    encrypted=False,
    broken_link=False,
    fake_namespace=False,
    bad_deflate=False,
    nested=None,
):
    ns = "http://www.hancom.co.kr/hwpml/2011/"
    payloads = {
        "mimetype": b"application/hwp+zip",
        "version.xml": f'<hv:HCFVersion xmlns:hv="{ns if not fake_namespace else "urn:fake/"}version" major="{version}" minor="0" micro="5" buildNumber="0" xmlVersion="1.4" application="MetaXtract Fixture" appVersion="1"/>'.encode(),
        "Contents/header.xml": f'<hh:head xmlns:hh="{ns}head" secCnt="1"/>'.encode(),
        "Contents/section0.xml": f'<hs:sec xmlns:hs="{ns}section" xmlns:hp="{ns}paragraph"><hp:p><hp:run><hp:t>검증용 본문</hp:t></hp:run></hp:p></hs:sec>'.encode(),
        "META-INF/container.xml": b'<ocf:container xmlns:ocf="urn:oasis:names:tc:opendocument:xmlns:container"><ocf:rootfiles><ocf:rootfile full-path="Contents/content.hpf"/></ocf:rootfiles></ocf:container>',
        "META-INF/manifest.xml": b'<odf:manifest xmlns:odf="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"/>',
    }
    href = "Contents/missing.xml" if broken_link else "Contents/header.xml"
    manifest = f'<opf:item id="header" href="{href}"/><opf:item id="section0" href="Contents/section0.xml"/>'
    if nested:
        payloads["BinData/object.ole"] = struct.pack("<I", len(nested)) + nested
        manifest += '<opf:item id="object" href="BinData/object.ole"/>'
    payloads["Contents/content.hpf"] = (
        f'<opf:package xmlns:opf="http://www.idpf.org/2007/opf/"><opf:metadata><opf:title>검증 문서</opf:title><opf:meta name="creator">MetaXtract Fixture</opf:meta></opf:metadata><opf:manifest>{manifest}</opf:manifest><opf:spine><opf:itemref idref="header"/><opf:itemref idref="section0"/></opf:spine></opf:package>'.encode()
    )
    if encrypted:
        payloads["Contents/section0.xml"] = b"opaque encrypted fixture"
        payloads["META-INF/manifest.xml"] = (
            b'<odf:manifest xmlns:odf="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><odf:file-entry odf:full-path="Contents/section0.xml"><odf:encryption-data/></odf:file-entry></odf:manifest>'
        )
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as out:
        for name, data in payloads.items():
            if name != missing:
                out.writestr(
                    name,
                    data,
                    compress_type=zipfile.ZIP_STORED
                    if name == "mimetype"
                    else zipfile.ZIP_DEFLATED,
                )
    result = bytearray(stream.getvalue())
    if bad_deflate:
        with zipfile.ZipFile(io.BytesIO(result)) as package:
            at = package.getinfo("Contents/header.xml").header_offset
        length, extra = struct.unpack_from("<HH", result, at + 26)
        result[at + 30 + length + extra] ^= 0xFF
    return bytes(result)


def cases():
    valid = hwp()
    return [
        (
            "hwp-independent-records-summary",
            "hwp",
            valid,
            0,
            {
                "title": "검증 문서",
                "author": "MetaXtract Fixture",
                "validated_document_family": "HWP",
            },
            {},
        ),
        ("hwp-raw-deflate", "hwp", hwp(flags=1), 0, {"compressed": "1"}, {}),
        ("hwp-unknown-record", "hwp", valid, 0, {"tag_id": "1022"}, {}),
        (
            "hwp-extended-record",
            "hwp",
            hwp(unknown_size=5000),
            0,
            {"record_size": "5000"},
            {},
        ),
        (
            "hwp-expansion-member-limit",
            "hwp",
            hwp(flags=1, unknown_size=10000),
            19,
            {},
            {"member": 500},
        ),
        (
            "hwp-expansion-ratio-limit",
            "hwp",
            hwp(flags=1, unknown_size=10000),
            20,
            {},
            {"ratio": 2},
        ),
        (
            "hwp-noncanonical-section-name",
            "hwp",
            hwp(section_name="SectionX"),
            18,
            {},
            {},
        ),
        ("hwp-nonzero-first-section", "hwp", hwp(section_name="Section1"), 18, {}, {}),
        ("hwp-duplicate-properties", "hwp", hwp(duplicate_properties=True), 18, {}, {}),
        ("hwp-bad-deflate", "hwp", hwp(flags=1, bad_deflate=True), 18, {}, {}),
        ("hwp-missing-binary-link", "hwp", hwp(missing_binary=True), 18, {}, {}),
        (
            "hwp-encrypted-opaque",
            "hwp",
            hwp(flags=2),
            7,
            {"password_required": "1", "content_state": "protected_unsupported"},
            {},
        ),
        (
            "hwp-distribution-opaque",
            "hwp",
            hwp(flags=4),
            7,
            {"distribution_document": "1"},
            {},
        ),
        (
            "hwp-unsupported-version",
            "hwp",
            hwp(version=0x06000000),
            7,
            {"content_state": "unsupported_version"},
            {},
        ),
        (
            "hwp-nested-compound",
            "hwp",
            hwp(nested=valid),
            0,
            {"validated_document_family": "HWP"},
            {},
        ),
        ("hwp-nested-depth-limit", "hwp", hwp(nested=valid), 14, {}, {"depth": 2}),
        ("hwp-member-limit", "hwp", valid, 19, {}, {"member": 128}),
        ("hwp-decoded-limit", "hwp", hwp(flags=1), 13, {}, {"decoded": 16}),
        ("hwp-extension-disguise", "hwp", valid, 0, {"title": "검증 문서"}, {}),
        (
            "plain-text-hwp-extension",
            "hwp",
            b"ordinary text disguised as .hwp".ljust(512, b" "),
            7,
            {},
            {},
        ),
        (
            "hwpx-independent-properties-links",
            "hwpx",
            hwpx(),
            0,
            {
                "validated_document_family": "HWPX",
                "property_value": "MetaXtract Fixture",
            },
            {},
        ),
        (
            "hwpx-missing-section",
            "hwpx",
            hwpx(missing="Contents/section0.xml"),
            18,
            {},
            {},
        ),
        ("hwpx-missing-linked-member", "hwpx", hwpx(broken_link=True), 18, {}, {}),
        ("hwpx-bad-deflate", "hwpx", hwpx(bad_deflate=True), 18, {}, {}),
        (
            "hwpx-encrypted-opaque",
            "hwpx",
            hwpx(encrypted=True),
            7,
            {"password_required": "1", "content_state": "encrypted_unsupported"},
            {},
        ),
        (
            "hwpx-unsupported-version",
            "hwpx",
            hwpx(version="6"),
            7,
            {"version_state": "unsupported_version_raw_retained"},
            {},
        ),
        (
            "hwpx-spoofed-version-namespace",
            "hwpx",
            hwpx(fake_namespace=True),
            18,
            {"version_state": "unsupported_version_namespace_raw_retained"},
            {},
        ),
        (
            "hwpx-nested-compound",
            "hwpx",
            hwpx(nested=valid),
            0,
            {"ole_wrapper_length": str(len(valid))},
            {},
        ),
        (
            "hwpx-extension-disguise",
            "hwpx",
            hwpx(),
            0,
            {"validated_document_family": "HWPX"},
            {},
        ),
        ("hwpx-member-limit", "hwpx", hwpx(), 19, {}, {"member": 100}),
    ]


def run(binary, directory, sample_dir=None):
    count = 0
    for name, parser, data, expected, fields, limits in cases():
        path = directory / (name + (".bin" if "disguise" in name else "." + parser))
        path.write_bytes(data)
        args = [str(binary), parser, str(path)]
        for key, value in limits.items():
            args += [key, str(value)]
        output = subprocess.check_output(args, text=True)
        lines = output.splitlines()
        status = next(int(line[7:]) for line in lines if line.startswith("status="))
        if status != expected:
            raise AssertionError(
                f"{name}: status {status} != {expected}\n{output[-3000:]}"
            )
        found = {}
        for line in lines:
            parts = line.split("\t")
            if len(parts) >= 2:
                found.setdefault(parts[0], []).append(
                    bytes.fromhex(parts[1]).decode("utf-8", errors="replace")
                )
        for key, value in fields.items():
            if value not in found.get(key, []):
                raise AssertionError(f"{name}: missing {key}={value}")
        if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(data).digest():
            raise AssertionError(f"{name}: parser modified original")
        if (
            name == "hwpx-spoofed-version-namespace"
            and "validated_document_family" in found
        ):
            raise AssertionError(
                "fake HWPX version namespace incorrectly established validated family"
            )
        if "encrypted" in name and "record_count" in found and parser == "hwp":
            raise AssertionError(f"{name}: parsed opaque encrypted content")
        count += 1
    if sample_dir:
        identities = {
            item["filename"]: item["sha256"]
            for item in json.loads((ROOT / "conformance/hwp-sources.json").read_text())[
                "sources"
            ]
        }
        for filename, parser, expected in [
            ("hwplib-blank.hwp", "hwp", 0),
            ("hwplib-ole.hwp", "hwp", 0),
            ("hwpxlib-blank.hwpx", "hwpx", 0),
            ("hwpxlib-SimpleOLE.hwpx", "hwpx", 0),
            ("hancom-format-5.0-r1.3.hwp", "hwp", 7),
        ]:
            if (
                hashlib.sha256((sample_dir / filename).read_bytes()).hexdigest()
                != identities[filename]
            ):
                raise AssertionError(
                    f"{filename}: source hash differs from pinned identity"
                )
            output = subprocess.check_output(
                [str(binary), parser, str(sample_dir / filename)], text=True
            )
            status = next(
                int(line[7:])
                for line in output.splitlines()
                if line.startswith("status=")
            )
            if status != expected:
                raise AssertionError(
                    f"{filename}: actual sample status {status} != {expected}"
                )
            count += 1
    return count


def write_corpus():
    records = []
    for name, parser, data, status, fields, limits in cases():
        status_names = {
            0: "OK",
            7: "UnsupportedParser",
            13: "DecodeBudgetExceeded",
            14: "ContainerDepthExceeded",
            18: "MalformedData",
            19: "MemberSizeExceeded",
            20: "ExpansionRatioExceeded",
        }
        expected = {}
        if name == "hwp-independent-records-summary":
            expected = {key: [value.encode().hex()] for key, value in fields.items()}
        elif name == "hwpx-independent-properties-links":
            expected = {
                "validated_document_family": ["HWPX".encode().hex()],
                "property_value": [
                    "검증 문서".encode().hex(),
                    "MetaXtract Fixture".encode().hex(),
                ],
            }
        item = {
            "name": name,
            "parser": "document.ole" if parser == "hwp" else "document.hwpx",
            "base64": base64.b64encode(data).decode(),
            "status": status_names[status],
            "fields": expected,
            "read_max": 33554432,
            "observation_max": 100000,
        }
        names = {
            "member": "member_max",
            "ratio": "ratio_max",
            "depth": "depth_max",
            "decoded": "decoded_max",
            "allocation": "allocation_max",
            "entries": "entries_max",
            "observations": "observation_max",
        }
        item.update({names[key]: value for key, value in limits.items()})
        records.append(item)
    (ROOT / "conformance/corpus/native-hwp.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "provenance": "Independent synthetic CFB/HWP record and HWPX XML/ZIP inputs containing fictional metadata only. No downloaded document bytes.",
                "cases": records,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("harness", nargs="?", type=Path)
    args.add_argument("--samples", type=Path)
    args.add_argument("--write-corpus", action="store_true")
    config = args.parse_args()
    if config.write_corpus:
        write_corpus()
    if config.harness:
        with tempfile.TemporaryDirectory(prefix="metaxtract-hwp-") as name:
            print(
                "HWP/HWPX conformance:",
                run(config.harness.resolve(), Path(name), config.samples),
                "checks",
            )
