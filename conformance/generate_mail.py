"""Independent MS-OXMSG/CFB and mboxo/mboxrd boundary fixture serializer.

No product parser is used to derive bytes or expected projections. Real MSG
captures in native-msg-mbox.json are retained separately with upstream identity.
"""
from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "conformance/corpus/native-msg-mbox.json"
FREE, END, FAT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def compound(streams: dict[str, bytes]) -> bytes:
    paths = {""}
    for path in streams:
        parts = path.split("/")
        paths.update("/".join(parts[:i]) for i in range(1, len(parts)))
    nodes = [{"name": "Root Entry", "path": "", "kind": 5, "parent": None, "data": b""}]
    ids = {"": 0}
    for path in sorted(paths - {""}):
        ids[path] = len(nodes)
        nodes.append({"name": path.rsplit("/", 1)[-1], "path": path, "kind": 1, "parent": ids[path.rpartition("/")[0]], "data": b""})
    for path, data in sorted(streams.items()):
        ids[path] = len(nodes)
        nodes.append({"name": path.rsplit("/", 1)[-1], "path": path, "kind": 2, "parent": ids[path.rpartition("/")[0]], "data": data})
    for node in nodes:
        node.update(left=FREE, right=FREE, child=FREE, start=END, color=1)
    for parent, node in enumerate(nodes):
        if node["kind"] == 2:
            continue
        children = [i for i, n in enumerate(nodes) if n["parent"] == parent]
        children.sort(key=lambda i: (len(nodes[i]["name"]), nodes[i]["name"].upper()))
        deepest = max(0, len(children).bit_length() - 1)
        def tree(start: int, end: int, depth: int) -> int:
            if start == end:
                return FREE
            mid = (start + end) // 2
            n = nodes[children[mid]]
            n["left"], n["right"] = tree(start, mid, depth + 1), tree(mid + 1, end, depth + 1)
            n["color"] = 0 if depth and depth == deepest else 1
            return children[mid]
        node["child"] = tree(0, len(children), 0)
    mini, minifat = bytearray(), []
    sectors = [bytearray(512) for _ in range((len(nodes) + 3) // 4)]
    fat = []
    def add(data: bytes) -> int:
        if not data:
            return END
        first = len(sectors)
        n = (len(data) + 511) // 512
        sectors.extend(bytearray(data[i*512:(i+1)*512]).ljust(512, b"\0") for i in range(n))
        return first
    ranges = [(0, len(sectors))]
    for node in nodes:
        if node["kind"] != 2 or not node["data"]:
            continue
        data = node["data"]
        if len(data) >= 4096:
            node["start"] = add(data)
            ranges.append((node["start"], (len(data) + 511) // 512))
        else:
            first = len(minifat)
            n = (len(data) + 63) // 64
            node["start"] = first
            minifat.extend(first + i + 1 if i + 1 < n else END for i in range(n))
            mini.extend(data)
            mini.extend(bytes(n * 64 - len(data)))
    nodes[0]["start"] = add(mini)
    nodes[0]["data"] = bytes(mini)
    if mini:
        ranges.append((nodes[0]["start"], (len(mini) + 511) // 512))
    minifat_start = add(struct.pack("<" + "I" * len(minifat), *minifat))
    minifat_count = (len(minifat) + 127) // 128
    if minifat_count:
        ranges.append((minifat_start, minifat_count))
        for i in range(len(minifat), minifat_count * 128):
            struct.pack_into("<I", sectors[minifat_start + i // 128], i % 128 * 4, FREE)
    fats = 1
    while fats * 128 < len(sectors) + fats:
        fats += 1
    assert fats <= 109
    fat_start = len(sectors)
    sectors.extend(bytearray(512) for _ in range(fats))
    fat = [FREE] * (128 * fats)
    for first, n in ranges:
        for i in range(n):
            fat[first + i] = END if i + 1 == n else first + i + 1
    for i in range(fats):
        fat[fat_start + i] = FAT
    for i, value in enumerate(fat):
        struct.pack_into("<I", sectors[fat_start + i // 128], i % 128 * 4, value)
    for i, node in enumerate(nodes):
        data = sectors[i // 4]
        at = i % 4 * 128
        name = (node["name"] + "\0").encode("utf-16le")
        assert len(name) <= 64
        data[at:at+len(name)] = name
        struct.pack_into("<HBBIII", data, at + 64, len(name), node["kind"], node["color"], node["left"], node["right"], node["child"])
        struct.pack_into("<IQ", data, at + 116, node["start"], len(node["data"]))
    header = bytearray(512)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", header, 40, 0, fats, 0, 0, 4096, minifat_start, minifat_count, END, 0)
    struct.pack_into("<109I", header, 76, *(list(range(fat_start, fat_start+fats)) + [FREE] * (109-fats)))
    return bytes(header) + b"".join(sectors)


def msg(properties: list[tuple[int, bytes | int]], prefix: str = "", embedded: bool = False) -> dict[str, bytes]:
    entries, streams = bytearray(24 if embedded else 32), {}
    for tag, value in properties:
        kind = tag & 0xFFFF
        if isinstance(value, int):
            entries.extend(struct.pack("<IIQ", tag, 6, value))
        else:
            size = len(value) + (2 if kind == 0x1F else 1 if kind == 0x1E else 0)
            entries.extend(struct.pack("<IIII", tag, 6, size, 0))
            streams[prefix + f"__substg1.0_{tag:08X}"] = value
    streams[prefix + "__properties_version1.0"] = bytes(entries)
    return streams


def fixture(name: str, data: bytes, fields: dict[str, list[str | int]], parser: str = "document.ole", status: str = "OK", **budgets) -> dict:
    return {"name": name, "parser": parser, "base64": base64.b64encode(data).decode(), "read_max": 33554432, "observation_max": 100000, "status": status,
            "fields": {k: [str(v) if isinstance(v, int) else v.encode().hex() for v in vs] for k, vs in fields.items()}, **budgets}


def generated() -> list[dict]:
    def u(value):
        return value.encode("utf-16le")
    props = [(0x001A001F, u("IPM.Note")), (0x0037001F, u("한글 subject")), (0x1035001F, u("<same@example.invalid>")),
             (0x0C1F001F, u("sender@example.invalid")), (0x1000001F, u("Body")), (0x00390040, 134096688000000000), (0x3FFD0003, 1252)]
    base = msg(props)
    cases = [fixture("msg-unicode-claims-and-filetime", compound(base), {"message_class": ["IPM.Note"], "header.subject": ["한글 subject"], "body_text": ["Body"], "submitted_filetime": [134096688000000000], "object_kind": ["mail_message"], "msg_message_count": [1]})]
    damaged = dict(base)
    damaged.pop("__substg1.0_0037001F")
    cases.append(fixture("msg-missing-variable-stream", compound(damaged), {"body_text": ["Body"], "msg_message_count": [1]}, status="MalformedData"))
    damaged = dict(base)
    damaged["__substg1.0_0037001F"] += b"x"
    cases.append(fixture("msg-declared-length-mismatch", compound(damaged), {"body_text": ["Body"]}, status="MalformedData"))
    cases.append(fixture("msg-nonmail-object", compound(msg([(0x001A001F, u("IPM.Contact")), (0x0037001F, u("A contact"))])), {"message_class": ["IPM.Contact"], "object_kind": ["unsupported_msg_object"]}, status="UnsupportedParser"))
    cases.append(fixture("msg-string8-explicit-codepage", compound(msg([(0x001A001E, b"IPM.Note"), (0x0037001E, "Résumé".encode("cp1252")), (0x3FFD0003, 1252)])), {"header.subject": ["Résumé"], "object_kind": ["mail_message"]}))
    cases.append(fixture("msg-string8-missing-codepage", compound(msg([(0x001A001E, b"IPM.Note"), (0x0037001E, b"Unresolved")])), {"object_kind": ["unsupported_msg_object"]}, status="UnsupportedParser"))
    multi = msg(props + [(0x80011003, struct.pack("<iii", -1, 0, 2147483647))])
    cases.append(fixture("msg-multiple-fixed-values", compound(multi), {"tag_0x8001": [-1, 0, 2147483647], "value_count": [3]}))
    multi = msg(props + [(0x8001101F, struct.pack("<II", 4, 4))])
    multi["__substg1.0_8001101F-00000000"] = u("A\0")
    multi["__substg1.0_8001101F-00000001"] = u("B\0")
    cases.append(fixture("msg-multiple-string-values", compound(multi), {"tag_0x8001": ["A", "B"], "value_count": [2]}))
    named = dict(base)
    prefix = "__nameid_version1.0/"
    named[prefix + "__substg1.0_00030102"] = struct.pack("<IHH", 0, 5, 1)
    named[prefix + "__substg1.0_00040102"] = struct.pack("<I", 8) + u("Name")
    cases.append(fixture("msg-named-string-mapping", compound(named), {"named_property_name": ["Name"], "property_set": ["PS_PUBLIC_STRINGS"]}))
    attached = dict(base)
    for index, payload in enumerate([b"A", b"B"]):
        path = f"__attach_version1.0_#{index:08X}/"
        streams = msg([(0x37050003, 1), (0x3707001F, u("same.txt")), (0x37010102, payload)])
        streams["__properties_version1.0"] = streams["__properties_version1.0"][24:]
        attached.update({path+k: v for k, v in streams.items()})
    cases.append(fixture("msg-duplicate-filenames-distinct-attachments", compound(attached), {"attachment_filename": ["same.txt", "same.txt", "same.txt", "same.txt"], "attachment_payload": ["A", "B"], "msg_attachment_count": [2]}))
    embedded = dict(base)
    path = "__attach_version1.0_#00000000/"
    streams = msg([(0x37050003, 5), (0x3701000D, 0xFFFFFFFF)])
    streams["__properties_version1.0"] = streams["__properties_version1.0"][24:]
    embedded.update({path+k: v for k, v in streams.items()})
    embedded.update(msg([(0x001A001F, u("IPM.Note")), (0x0037001F, u("Inner message"))], path + "__substg1.0_3701000D/", True))
    cases.append(fixture("msg-embedded-message-storage", compound(embedded), {"header.subject": ["Inner message", "한글 subject"], "msg_message_count": [2], "msg_attachment_count": [1]}))
    mailbox = b"From a@example.invalid Mon Dec  7 12:00:00 2026\nSubject: First\nMessage-ID: <same@example.invalid>\n\n>From body\n>>From quoted\n\nFrom b@example.invalid Tue Dec  8 01:02:03 2026\nSubject: Second\n\nEnd\n"
    cases.append(fixture("mboxrd-quoted-from-two-messages", mailbox, {"header.subject": ["First", "Second"], "body_text": ["From body\n>From quoted\n\n", "End\n"], "mailbox_message_count": [2]}, "email.mboxrd"))
    cases.append(fixture("mboxo-preserves-double-quoted-from", mailbox, {"body_text": ["From body\n>>From quoted\n\n", "End\n"], "mailbox_message_count": [2]}, "email.mboxo"))
    cases.append(fixture("mbox-auto-does-not-infer-quoting", mailbox, {"mbox_variant": ["unconfirmed"], "body_text": [">From body\n>>From quoted\n\n", "End\n"]}, "email.mime", "UnsupportedParser"))
    cases.append(fixture("mbox-final-line-truncated", mailbox[:-1], {"mailbox_message_count": [2]}, "email.mboxrd", "MalformedData"))
    cases.append(fixture("mbox-non-envelope-from-line", b"From a@example.invalid Mon Dec  7 12:00:00 2026\nSubject: From body\n\nFrom a line in body\n", {"body_text": ["From a line in body\n"], "mailbox_message_count": [1]}, "email.mboxrd"))
    cases.append(fixture("mboxcl-content-length-refused", b"From a@example.invalid Mon Dec  7 12:00:00 2026\nSubject: Length\nContent-Length: 5\n\nHello\n", {"mbox_variant_hint": ["mboxcl_or_mboxcl2_content_length"], "mailbox_message_count": [1]}, "email.mboxrd", "UnsupportedParser"))
    cases.append(fixture("mbox-member-limit", mailbox, {}, "email.mboxrd", "MemberSizeExceeded", member_max=16))
    return cases


if __name__ == "__main__":
    existing = json.loads(CORPUS.read_text()) if CORPUS.exists() else {}
    actual = [c for c in existing.get("cases", []) if "upstream_blob" in c]
    output = {"schema": 1, "provenance": "Generated MS-OXMSG 18.0 / CFB v3 cases and mboxo/mboxrd messages with independent expected fields; unchanged Apache POI real MSG captures are separately identified by source revision/blob/SHA-256 and original notices.", "cases": generated()+actual}
    CORPUS.write_text(json.dumps(output, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
