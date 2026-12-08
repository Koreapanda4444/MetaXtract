"""Actual CLI/batch selective-copy checks using original CC0 packets and retained image pixels."""
import base64
import hashlib
import json
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
XMP = b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description xmlns:exif="http://ns.adobe.com/exif/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/" exif:GPSLatitude="PRIVATE_XMP_LOCATION" exif:DateTimeOriginal="KEEP_XMP_DATE"><dc:rights>KEEP_COPYRIGHT</dc:rights></rdf:Description></rdf:RDF></x:xmpmeta>'


def tiff():
    data = bytearray(512)
    data[:8] = b"II*\0\x08\0\0\0"

    def directory(at, fields):
        struct.pack_into("<H", data, at, len(fields))
        for index, (tag, kind, count, value) in enumerate(fields):
            pos = at + 2 + index * 12
            struct.pack_into("<HHI", data, pos, tag, kind, count)
            if len(value) <= 4:
                data[pos + 8:pos + 8 + len(value)] = value
            else:
                struct.pack_into("<I", data, pos + 8, len(data))
                data.extend(value)

    def text(tag, value):
        return tag, 2, len(value), value

    directory(8, [text(0x010f, b"KnownCamera\0"), text(0x0110, b"Model-X\0"), (0x0112, 3, 1, b"\x06\0"), text(0x8298, b"KEEP_COPYRIGHT\0"), (0x8769, 4, 1, struct.pack("<I", 128)), (0x8825, 4, 1, struct.pack("<I", 256))])
    directory(128, [text(0x9003, b"2026:12:08 10:11:12\0"), (0x829a, 5, 1, struct.pack("<II", 1, 125)), (0x8827, 3, 1, b"\xc8\0"), text(0xa431, b"PRIVATE_SERIAL\0")])
    directory(256, [text(1, b"N\0"), (2, 5, 3, struct.pack("<6I", 37, 1, 22, 1, 13, 1)), text(29, b"PRIVATE_GPS_DATE\0")])
    return bytes(data)


def fixture(name):
    cases = json.loads((ROOT / "conformance/corpus/native-sanitize.json").read_text())["cases"]
    return base64.b64decode(next(row["base64"] for row in cases if row["name"] == name))


def chunk(kind, data):
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


def segment(marker, data):
    return bytes([255, marker]) + struct.pack(">H", len(data) + 2) + data


def fixtures():
    original = fixture("sanitize-rendering-jpeg")
    jpeg = b"\xff\xd8" + segment(0xe1, b"Exif\0\0" + tiff()) + segment(0xe1, b"http://ns.adobe.com/xap/1.0/\0" + XMP)
    at = 2
    while at < len(original):
        marker = original[at + 1]
        if marker in (0xda, 0xd9):
            jpeg += original[at:]
            break
        size = struct.unpack_from(">H", original, at + 2)[0] + 2
        if marker != 0xe1:
            jpeg += original[at:at + size]
        at += size
    original = fixture("sanitize-rendering-png")
    png = original[:8]
    at = 8
    while at < len(original):
        size = struct.unpack_from(">I", original, at)[0] + 12
        kind = original[at + 4:at + 8]
        if kind == b"IDAT":
            png += chunk(b"eXIf", tiff()) + chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0" + XMP)
        if kind != b"eXIf":
            png += original[at:at + size]
        at += size
    original = fixture("sanitize-rendering-webp")
    webp = original[:12]
    at = 12
    while at < len(original):
        size = struct.unpack_from("<I", original, at + 4)[0]
        if original[at:at + 4] not in (b"EXIF", b"XMP "):
            webp += original[at:at + 8 + size + size % 2]
        at += 8 + size + size % 2
    for kind, body in [(b"EXIF", tiff()), (b"XMP ", XMP)]:
        webp += kind + struct.pack("<I", len(body)) + body + b"\0" * (len(body) % 2)
    webp = webp[:4] + struct.pack("<I", len(webp) - 8) + webp[8:]
    return {"jpg": jpeg, "png": png, "webp": webp}


def regression(invoke, directory):
    root = directory / "selective-image-regressions"
    root.mkdir()
    sources = []
    checks = 0
    for extension, original in fixtures().items():
        source, output = root / f"source.{extension}", root / f"location-removed.{extension}"
        source.write_bytes(original)
        sources.append(source)
        preview = invoke("sanitize", source, output, "--image-remove", "location", "--preview")
        assert not output.exists() and preview["image_policy"] == {"version": 1, "mask": 1}
        assert preview["verification"]["removed_or_changed_fields"]
        receipt = invoke("sanitize", source, output, "--image-remove", "location")
        result = output.read_bytes()
        assert source.read_bytes() == original
        assert b"PRIVATE_GPS_DATE" not in result and b"PRIVATE_XMP_LOCATION" not in result
        assert all(value in result for value in [b"KnownCamera", b"Model-X", b"KEEP_COPYRIGHT", b"2026:12:08", b"PRIVATE_SERIAL", b"KEEP_XMP_DATE"])
        assert receipt["image_policy"] == {"version": 1, "mask": 1}
        assert receipt["output_sha256"] == hashlib.sha256(result).hexdigest()
        assert receipt["rendering_sha256"] and receipt["verification"]["retained_fields"]
        invoke("sanitize", source, output, "--image-remove", "location", code=2)
        assert output.read_bytes() == result
        invoke("sanitize", source, root / f"invalid.{extension}", "--image-remove", "all,location", code=2)
        checks += 5
    job, out = root / "job", root / "batch"
    created = invoke("sanitize-batch", "create", job, out, *sources, "--image-remove", "location")
    assert created["manifest"]["options"]["sanitize_image_mask"] == 1
    invoke("sanitize-batch", "run", job, "--stop-after-files", "1", code=6)
    status = invoke("sanitize-batch", "status", job, code=6)
    assert status["manifest"]["options"]["sanitize_image_mask"] == 1
    completed = invoke("sanitize-batch", "resume", job)
    assert completed["summary"]["succeeded"] == 3
    for index in range(3):
        receipt = json.loads((job / f"receipts/{index:06}.json").read_text())
        assert receipt["copy"]["image_policy"] == {"version": 1, "mask": 1}
    return checks + 4
