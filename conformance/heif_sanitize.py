"""Independent static-HEIF copy checks; system libheif is verification-only.

The runtime is the bundled worker. This test's parser and decoder are deliberately
independent of the C++ rewrite model, and never substitute for the product parser.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.util
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def atoms(data: bytes):
    at = 0
    while at < len(data):
        if len(data) - at < 8:
            raise ValueError("independent BMFF parser: incomplete box")
        size, kind = struct.unpack_from(">I4s", data, at)
        head = 8
        if size == 1:
            size = int.from_bytes(data[at + 8:at + 16], "big")
            head = 16
        elif size == 0:
            size = len(data) - at
        if size < head or size > len(data) - at:
            raise ValueError("independent BMFF parser: bad length")
        yield kind, data[at + head:at + size], data[at:at + size], at + head
        at += size


def model(data: bytes):
    top = {kind: (body, raw, offset) for kind, body, raw, offset in atoms(data)}
    children = {kind: (body, raw, offset + top[b"meta"][2] + 4)
                for kind, body, raw, offset in atoms(top[b"meta"][0][4:])}
    iinf = children[b"iinf"][0]
    info = {}
    for kind, body, raw, _ in atoms(iinf[6 if iinf[0] == 0 else 8:]):
        assert kind == b"infe"
        width = 4 if body[0] == 3 else 2
        identity = int.from_bytes(body[4:4 + width], "big")
        item_type = body[6 + width:10 + width]
        info[identity] = (item_type, raw)
    loc = children[b"iloc"][0]
    p = 6
    version = loc[0]
    offset_width, length_width = loc[4] >> 4, loc[4] & 15
    base_width, index_width = loc[5] >> 4, (loc[5] & 15 if version else 0)

    def number(width):
        nonlocal p
        value = int.from_bytes(loc[p:p + width], "big")
        p += width
        return value

    count = number(4 if version >= 2 else 2)
    payloads = {}
    ranges = {}
    for _ in range(count):
        identity = number(4 if version >= 2 else 2)
        method = number(2) & 15 if version else 0
        assert number(2) == 0
        base = number(base_width)
        segments = []
        actual_ranges = []
        for _ in range(number(2)):
            if index_width:
                number(index_width)
            start, length = base + number(offset_width), number(length_width)
            if method == 1:
                start += children[b"idat"][2]
            assert start + length <= len(data)
            segments.append(data[start:start + length])
            actual_ranges.append((start, length))
        payloads[identity] = b"".join(segments)
        ranges[identity] = actual_ranges
    assert p == len(loc)
    iprp = {kind: body for kind, body, _, _ in atoms(children[b"iprp"][0])}
    properties = [raw for _, _, raw, _ in atoms(iprp[b"ipco"])]
    a = iprp[b"ipma"]
    p = 4

    def assoc_number(width):
        nonlocal p
        value = int.from_bytes(a[p:p + width], "big")
        p += width
        return value

    associations = {}
    for _ in range(assoc_number(4)):
        identity = assoc_number(4 if a[0] else 2)
        values = []
        for _ in range(assoc_number(1)):
            wide = (a[3] & 1) != 0
            value = assoc_number(2 if wide else 1)
            index = value & (0x7fff if wide else 0x7f)
            essential = bool(value & (0x8000 if wide else 0x80))
            values.append((essential, properties[index - 1] if index else b""))
        associations[identity] = values
    refs = []
    if b"iref" in children:
        r = children[b"iref"][0]
        width = 4 if r[0] else 2
        for kind, body, _, _ in atoms(r[4:]):
            source = int.from_bytes(body[:width], "big")
            count = int.from_bytes(body[width:width + 2], "big")
            targets = [int.from_bytes(body[width + 2 + width * i:width + 2 + width * (i + 1)], "big") for i in range(count)]
            refs.append((kind, source, targets))
    pitm = children[b"pitm"][0]
    primary = int.from_bytes(pitm[4:8 if pitm[0] else 6], "big")
    protected = {identity: (value[1], payloads[identity], associations.get(identity, []))
                 for identity, value in info.items() if value[0] not in (b"Exif", b"mime")}
    rendering_refs = [ref for ref in refs if ref[0] != b"cdsc"]
    return {"ftyp": top[b"ftyp"][1], "primary": primary,
            "protected": protected, "references": rendering_refs,
            "info": info, "payloads": payloads, "ranges": ranges,
            "top": top, "children": children}


class DecodeError(ctypes.Structure):
    _fields_ = [("code", ctypes.c_int), ("subcode", ctypes.c_int), ("message", ctypes.c_char_p)]


class Decoder:
    def __init__(self):
        path = ctypes.util.find_library("heif")
        if not path:
            raise RuntimeError("test-only libheif decoder unavailable")
        self.lib = ctypes.CDLL(path)
        signatures = {
            "heif_context_alloc": (ctypes.c_void_p, []),
            "heif_context_read_from_memory_without_copy": (DecodeError, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]),
            "heif_context_get_primary_image_handle": (DecodeError, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]),
            "heif_decode_image": (DecodeError, [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_int, ctypes.c_void_p]),
            "heif_image_get_plane_readonly": (ctypes.POINTER(ctypes.c_uint8), [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]),
            "heif_image_get_width": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_int]),
            "heif_image_get_height": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_int]),
            "heif_context_free": (None, [ctypes.c_void_p]),
            "heif_image_handle_release": (None, [ctypes.c_void_p]),
            "heif_image_release": (None, [ctypes.c_void_p]),
            "heif_get_version": (ctypes.c_char_p, []),
        }
        for name, (result, arguments) in signatures.items():
            fn = getattr(self.lib, name)
            fn.restype, fn.argtypes = result, arguments
        self.version = self.lib.heif_get_version().decode("ascii")

    def pixels(self, data):
        lib = self.lib
        source = ctypes.create_string_buffer(data)
        context = lib.heif_context_alloc()
        handle, image = ctypes.c_void_p(), ctypes.c_void_p()
        try:
            for operation in (
                lambda: lib.heif_context_read_from_memory_without_copy(context, source, len(data), None),
                lambda: lib.heif_context_get_primary_image_handle(context, ctypes.byref(handle)),
                lambda: lib.heif_decode_image(handle, ctypes.byref(image), 1, 11, None),
            ):
                error = operation()
                if error.code:
                    raise RuntimeError(f"independent libheif decode: {error.code}/{error.subcode}: {error.message!r}")
            width, height = lib.heif_image_get_width(image, 10), lib.heif_image_get_height(image, 10)
            stride = ctypes.c_int()
            plane = lib.heif_image_get_plane_readonly(image, 10, ctypes.byref(stride))
            if width <= 0 or height <= 0 or not plane or stride.value < width * 4:
                raise RuntimeError("independent libheif decoder returned invalid RGBA plane")
            start = ctypes.cast(plane, ctypes.c_void_p).value
            pixels = b"".join(ctypes.string_at(start + y * stride.value, width * 4) for y in range(height))
            return width, height, hashlib.sha256(pixels).hexdigest()
        finally:
            if image:
                lib.heif_image_release(image)
            if handle:
                lib.heif_image_handle_release(handle)
            lib.heif_context_free(context)


def fixtures():
    return json.loads((ROOT / "conformance/corpus/heif-sanitize-samples.json").read_text(encoding="utf-8"))["cases"]



def negative_cases():
    original = base64.b64decode(fixtures()[0]["base64"], validate=True)
    location = original.index(b"iloc") + 4
    def replace(at, value):
        changed = bytearray(original)
        changed[at:at + len(value)] = value
        return bytes(changed)
    auxiliary = base64.b64decode(fixtures()[3]["base64"], validate=True)
    return [
        ("unsupported-auxiliary-gain-map", auxiliary.replace(b"auxiliary:alpha", b"auxiliary:gainm"), "UnsupportedParser"),
        ("image-sequence-brand", original.replace(b"avif", b"avis", 1), "UnsupportedParser"),
        ("external-data-reference", replace(location + 12, b"\0\1"), "UnsupportedParser"),
        ("item-offset-construction", replace(location + 10, b"\0\2"), "UnsupportedParser"),
        ("overlapping-image-and-metadata", replace(location + 32, original[location + 16:location + 20]), "MalformedData"),
        ("unknown-essential-property", replace(original.index(b"av1C"), b"zzzz"), "UnsupportedParser"),
        ("unsupported-derived-item", replace(original.index(b"av01Color"), b"tmap"), "UnsupportedParser"),
        ("protected-item", replace(original.index(b"infe") + 10, b"\0\1"), "UnsupportedParser"),
        ("unknown-item-reference", replace(original.index(b"cdsc"), b"zzzz"), "UnsupportedParser"),
        ("truncated-last-payload", original[:-1], "MalformedData"),
        ("extent-outside-data-box", replace(location + 16, b"\0\0\0\0"), "MalformedData"),
        ("dangling-content-description", replace(original.index(b"cdsc") + 8, b"\xff\xff"), "MalformedData"),
    ]


def regression(executable: Path, decode: bool = False, env: dict | None = None):
    decoder = Decoder() if decode else None
    verified = []
    with tempfile.TemporaryDirectory(prefix="metaxtract-heif-") as temporary:
        root = Path(temporary)
        for case in fixtures():
            original = base64.b64decode(case["base64"], validate=True)
            before = model(original)
            input_path = root / (case["name"] + "." + case["codec"])
            input_path.write_bytes(original)
            before_pixels = decoder.pixels(original) if decoder else None
            for policy in ("location", "all"):
                output_path = root / (case["name"] + "-" + policy + "." + case["codec"])
                run = subprocess.run([str(executable), "sanitize", str(input_path), str(output_path), "--image-remove", policy], capture_output=True, text=True, encoding="utf-8", timeout=90, env=env)
                if run.returncode:
                    raise RuntimeError(f"{case['name']} {policy} failed: {run.stderr} {run.stdout}")
                receipt = json.loads(run.stdout)
                receipt = receipt.get("result", receipt)
                output = output_path.read_bytes()
                after = model(output)
                if input_path.read_bytes() != original or not receipt["original_unchanged"]:
                    raise ValueError("HEIF source changed")
                for key in ("ftyp", "primary", "protected", "references"):
                    if before[key] != after[key]:
                        raise ValueError(f"HEIF protected {key} changed: {case['name']}")
                if b"37,30N" in output or struct.pack("<IIIIII", 37, 1, 30, 1, 0, 1) in output:
                    raise ValueError("HEIF removed XMP location payload remains physically present")
                if policy == "location":
                    for marker in (b"Test Camera", b"Keep Copyright", b"2026:12:08 10:00:00", b"2026-12-08T10:00:00"):
                        if marker not in output:
                            raise ValueError(f"HEIF unselected metadata lost: {marker!r}")
                else:
                    for marker in (b"Test Camera", b"Keep Copyright", b"2026:12:08", b"2026-12-08"):
                        if marker in output:
                            raise ValueError(f"HEIF full-policy metadata payload remains: {marker!r}")
                if any(item[0] == b"mime" for item in after["info"].values()) and policy == "all":
                    raise ValueError("HEIF full removal retained XMP item")
                if decoder and decoder.pixels(output) != before_pixels:
                    raise ValueError("HEIF independent decoded RGBA pixels changed")
                if not receipt["verification"]["scope"].startswith("Independent normal-parser re-extraction") or receipt["verification"]["before_observations"] == 0 or receipt["verification"]["after_observations"] == 0:
                    raise ValueError("HEIF copy lacks independent re-extraction")
                overwritten = subprocess.run([str(executable), "sanitize", str(input_path), str(output_path)], capture_output=True, timeout=90, env=env)
                if overwritten.returncode == 0 or output_path.read_bytes() != output:
                    raise ValueError("HEIF existing destination was overwritten")
                verified.append({"case": case["name"], "policy": policy, "original_bytes": len(original), "output_bytes": len(output), "pixels": before_pixels})
        for name, data, _ in negative_cases():
            bad_input = root / (name + ".avif")
            bad_output = root / (name + "-copy.avif")
            bad_input.write_bytes(data)
            result = subprocess.run([str(executable), "sanitize", str(bad_input), str(bad_output)], capture_output=True, timeout=90, env=env)
            if result.returncode == 0 or bad_output.exists() or bad_input.read_bytes() != data:
                raise ValueError("HEIF invalid/unsupported input was published: " + name)
        if list(root.glob(".metaxtract-sanitize-*")):
            raise ValueError("HEIF operation leaked temporary output")
    return {"copies": len(verified), "refusals": len(negative_cases()), "decoder": decoder.version if decoder else None, "results": verified}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--metaxtract", type=Path)
    parser.add_argument("--decode", action="store_true", help="require installed test-only libheif and compare RGBA pixels")
    parser.add_argument("--fixtures-only", action="store_true")
    args = parser.parse_args()
    if args.fixtures_only:
        decoder = Decoder() if args.decode else None
        for case in fixtures():
            data = base64.b64decode(case["base64"], validate=True)
            model(data)
            print(case["name"], decoder.pixels(data) if decoder else "structure verified")
    elif args.metaxtract:
        print(json.dumps(regression(args.metaxtract.resolve(), args.decode), ensure_ascii=False))
    else:
        parser.error("--metaxtract or --fixtures-only is required")


if __name__ == "__main__":
    main()
