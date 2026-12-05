"""Verify every Korean mapping and retained MIME/OLE fixtures using korean_text.cpp.

Build the small driver (no native library dependencies) as documented in
../docs/korean-encodings.md, then pass --driver PATH. --write-corpus regenerates
only the independent fixtures; it never derives expected values from the driver.
"""

from __future__ import annotations

import argparse
import base64
import json
import struct
import subprocess
from pathlib import Path

from generate_korean import TARGET, generated, mapping

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "conformance/corpus/native-korean.json"


def prop_stream(page: int, title: bytes, author: bytes | None = None) -> bytes:
    properties = [
        (1, struct.pack("<IHH", 2, page, 0)),
        (2, struct.pack("<II", 30, len(title) + 1) + title + b"\0"),
    ]
    if author is not None:
        properties.append((4, struct.pack("<II", 30, len(author) + 1) + author + b"\0"))
    values = bytearray()
    table = bytearray()
    for ident, value in properties:
        table.extend(struct.pack("<II", ident, 8 + 8 * len(properties) + len(values)))
        values.extend(value + bytes((-len(value)) % 4))
    section = (
        struct.pack("<II", 8 + len(table) + len(values), len(properties))
        + table
        + values
    )
    return (
        struct.pack("<HHI", 0xFFFE, 0, 0x20006)
        + bytes(16)
        + struct.pack("<I", 1)
        + bytes.fromhex("e0859ff2f94f6810ab9108002b27b3d9")
        + struct.pack("<I", 48)
        + section
    )


def cfb(stream: bytes) -> bytes:
    # Independent CFB v3: directory, FAT, eight normal stream sectors. A 4096
    # byte stream exercises ordinary FAT storage without a mini-stream guess.
    header = bytearray(512)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into(
        "<IIIIIIIII", header, 40, 0, 1, 0, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0
    )
    struct.pack_into("<109I", header, 76, 1, *([0xFFFFFFFF] * 108))
    directory = bytearray(512)
    for index, name, kind, start, size in [
        (0, "Root Entry", 5, 0xFFFFFFFE, 0),
        (1, "\x05SummaryInformation", 2, 2, 4096),
    ]:
        at = index * 128
        encoded = (name + "\0").encode("utf-16le")
        directory[at : at + len(encoded)] = encoded
        struct.pack_into(
            "<HBBIII",
            directory,
            at + 64,
            len(encoded),
            kind,
            1,
            0xFFFFFFFF,
            0xFFFFFFFF,
            1 if index == 0 else 0xFFFFFFFF,
        )
        struct.pack_into("<IQ", directory, at + 116, start, size)
    fat = struct.pack(
        "<128I",
        0xFFFFFFFE,
        0xFFFFFFFD,
        *range(3, 10),
        0xFFFFFFFE,
        *([0xFFFFFFFF] * 118),
    )
    return bytes(header + directory + fat + stream + bytes(4096 - len(stream)))


def hx(text: str) -> str:
    return text.encode().hex()


def cases() -> list[dict]:
    out = []

    def add(name, data, fields, status="OK", parser="email.mime", **extra):
        out.append(
            dict(
                name=name,
                parser=parser,
                base64=base64.b64encode(data).decode(),
                read_max=33554432,
                observation_max=100000,
                status=status,
                fields=fields,
                **extra,
            )
        )

    def body(label, data, text=None, state="complete", **extra):
        fields = {
            "body_charset": [label.encode().hex()],
            "body_payload": [data.hex()],
            "body_decode_status": [hx(state)],
            "body_text": [] if text is None else [hx(text)],
        }
        if state != "unsupported":
            fields["body_encoding"] = [
                hx(
                    "EUC-KR"
                    if label.lower() in ("euc-kr", "51949", "cseuckr")
                    else "windows-949"
                )
            ]
        add(
            "korean-body-" + extra.pop("name", label.lower()),
            b"Subject: Korean\r\nContent-Type: text/plain; charset="
            + label.encode()
            + b"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            + base64.b64encode(data),
            fields,
            "OK"
            if state == "complete"
            else "UnsupportedParser"
            if state == "unsupported"
            else "MalformedData",
            **extra,
        )

    for label in ["CP949", "windows-949", "MS949", "949", "ks_c_5601-1987"]:
        body(label, "한글 본문 뷁".encode("cp949"), "한글 본문 뷁")
    for label in ["EUC-KR", "csEUCKR", "51949"]:
        body(label, "한글 본문 漢字 €".encode("euc_kr"), "한글 본문 漢字 €")
    for label, data, state, name in [
        ("cp949", b"\x80", "invalid", "illegal-single"),
        ("cp949", b"A\x81", "truncated", "dangling-lead"),
        ("cp949", b"\x81\x40", "invalid", "illegal-trail"),
        ("cp949", b"\xa2\xe8", "invalid", "unassigned"),
        ("EUC-KR", b"\x81\x41", "invalid", "strict-extension-rejected"),
        ("EUC-KR", b"\xa1", "truncated", "strict-dangling-lead"),
        ("EUC-KR", b"\xfe\xfe", "invalid", "strict-unassigned-last"),
        ("x-unknown-korean", b"\xb0\xa1", "unsupported", "unsupported"),
    ]:
        body(label, data, state=state, name=name)
    title, author = "제목 뷁", "김철수"
    def encoded(text, charset):
        return (b"=?" + charset.encode() + b"?B?"
                + base64.b64encode(text.encode("cp949")) + b"?=")
    message = (
        b"From: "
        + encoded(author, "ks_c_5601-1987")
        + b" <author@example.invalid>\r\nSubject: "
        + encoded(title, "cp949")
        + b"\r\n\r\nASCII"
    )
    add(
        "korean-rfc2047-author-and-title",
        message,
        {
            "header.subject": [hx(title)],
            "header.from": [hx(author + " <author@example.invalid>")],
            "encoded_word_charset": [hx("ks_c_5601-1987"), hx("cp949")],
            "encoded_word_payload": [
                author.encode("cp949").hex(),
                title.encode("cp949").hex(),
            ],
            "encoded_word_decode_status": [hx("complete"), hx("complete")],
        },
    )
    for charset, data, state in [
        ("cp949", b"\x81", "truncated"),
        ("euc-kr", b"\x81\x41", "invalid"),
        ("x-unknown", b"\xb0\xa1", "unsupported"),
    ]:
        add(
            "korean-rfc2047-" + state,
            b"Subject: =?"
            + charset.encode()
            + b"?B?"
            + base64.b64encode(data)
            + b"?=\r\n\r\n",
            {
                "encoded_word_charset": [hx(charset)],
                "encoded_word_payload": [data.hex()],
                "encoded_word_decode_status": [hx(state)],
                "header.subject": [],
            },
            "UnsupportedParser" if state == "unsupported" else "MalformedData",
        )
    for charset, text, encoding in [
        ("cp949", "첨부 뷁.txt", "cp949"),
        ("euc-kr", "첨부 문서.txt", "euc_kr"),
    ]:
        data = text.encode(encoding)
        percent = "".join(f"%{byte:02X}" for byte in data).encode()
        add(
            "korean-rfc2231-filename-" + charset,
            b"Subject: attachment\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*="
            + charset.encode()
            + b"'ko'"
            + percent
            + b"\r\n\r\nDATA",
            {
                "filename": [hx(text)],
                "parameter_charset": [hx(charset)],
                "parameter_payload": [data.hex()],
                "parameter_decode_status": [hx("complete")],
                "attachment_count": ["1"],
            },
        )
    for charset, data, state in [
        ("cp949", b"\x81", "truncated"),
        ("euc-kr", b"\x81\x41", "invalid"),
        ("cp949", b"\xa2\xe8", "invalid"),
        ("x-unknown", b"\xb0\xa1", "unsupported"),
    ]:
        percent = "".join(f"%{byte:02X}" for byte in data).encode()
        add(
            "korean-rfc2231-filename-" + state + "-" + charset,
            b"Subject: attachment\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*="
            + charset.encode()
            + b"'ko'"
            + percent
            + b"\r\n\r\nDATA",
            {
                "filename": [],
                "parameter_charset": [hx(charset)],
                "parameter_payload": [data.hex()],
                "parameter_decode_status": [hx(state)],
                "attachment_count": ["1"],
            },
            "UnsupportedParser" if state == "unsupported" else "MalformedData",
        )
    add(
        "korean-rfc2231-pair-crosses-continuation",
        b"Subject: attachment\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*0*=cp949'ko'%81; filename*1*=%41.txt\r\n\r\nDATA",
        {
            "filename": [hx("갂.txt")],
            "parameter_payload": ["81412e747874"],
            "parameter_decode_status": [hx("complete")],
        },
    )
    add(
        "korean-rfc2047-q-euc-kr",
        b"Subject: =?EUC-KR?Q?=C7=D1=B1=DB_=C1=A6=B8=F1?=\r\n\r\nASCII",
        {
            "header.subject": [hx("한글 제목")],
            "encoded_word_payload": ["c7d1b1db20c1a6b8f1"],
            "encoded_word_decode_status": [hx("complete")],
        },
    )
    for page, content, state, text in [
        (949, "제목 뷁".encode("cp949"), "complete", "제목 뷁"),
        (51949, "한글 제목".encode("euc_kr"), "complete", "한글 제목"),
        (949, b"\x81", "truncated", None),
        (949, b"\xa2\xe8", "invalid", None),
        (51949, b"\x81\x41", "invalid", None),
        (1361, b"\xb0\xa1", "unsupported", None),
    ]:
        stream = prop_stream(
            page, content, author.encode("cp949") if page == 949 else None
        )
        fields = {
            "declared_code_page": [str(page)],
            "title_bytes": [(content + b"\0").hex()],
            "title_code_page": [str(page)],
            "title_decode_status": [hx(state)],
            "title": [] if text is None else [hx(text)],
        }
        if page == 949:
            fields["author"] = [hx(author)]
        add(
            f"korean-ole-{page}-{state}",
            cfb(stream),
            fields,
            "OK"
            if state == "complete"
            else "UnsupportedParser"
            if state == "unsupported"
            else "MalformedData",
            "document.ole",
            property_set_base64=base64.b64encode(stream).decode(),
        )
    return out


def verify(driver: Path) -> None:
    if TARGET.read_text(encoding="ascii") != generated():
        raise AssertionError("stale generated mapping")
    maps = mapping()
    requests, expected = [], []
    for charset in ["CP949", "EUC-KR"]:
        strict = charset == "EUC-KR"
        for code in range(65536):
            data = code.to_bytes(2, "big")
            a, b = data
            if a < 128:
                if b < 128:
                    state, text, offset = "complete", chr(a) + chr(b), 0
                elif (0xA1 if strict else 0x81) <= b <= 0xFE:
                    state, text, offset = "truncated", "", 1
                else:
                    state, text, offset = "invalid", "", 1
            elif (
                (0xA1 if strict else 0x81) <= a <= 0xFE
                and (0xA1 if strict else 0x41) <= b <= 0xFE
                and code in maps
            ):
                state, text, offset = "complete", chr(maps[code]), 0
            else:
                state, text, offset = "invalid", "", 0
            requests.append(f"TEXT\t{charset}\t{data.hex()}")
            expected.append(
                f"{state}\t{offset}\t{hx(text)}\t{'EUC-KR' if strict else 'windows-949'}"
            )
    for charset in ["CP949", "EUC-KR"]:
        strict = charset == "EUC-KR"
        for byte in range(256):
            state = (
                "complete"
                if byte < 128
                else "truncated"
                if (0xA1 if strict else 0x81) <= byte <= 0xFE
                else "invalid"
            )
            text = chr(byte) if byte < 128 else ""
            requests.append(f"TEXT\t{charset}\t{byte:02x}")
            expected.append(
                f"{state}\t0\t{hx(text)}\t{'EUC-KR' if strict else 'windows-949'}"
            )
        requests.append(f"TEXT\t{charset}\t")
        expected.append("complete\t0\t\t" + ("EUC-KR" if strict else "windows-949"))
    for charset in [
        "cp949",
        "WINDOWS-949",
        "windows949",
        "x-windows-949",
        "ms949",
        "ms_949",
        "uhc",
        "949",
        "ks_c_5601-1987",
        "KS_C_5601-1989",
        "ksc5601",
        "csKSC56011987",
        "iso-ir-149",
        "korean",
    ]:
        requests.append(f"TEXT\t{charset}\t8141")
        expected.append("complete\t0\t" + hx("갂") + "\twindows-949")
    for charset in ["euc-kr", "EUC_KR", "euckr", "csEUCKR", "51949", "cp51949"]:
        requests.append(f"TEXT\t{charset}\t8141")
        expected.append("invalid\t0\t\tEUC-KR")
    vectors = [
        ("utf-8", "한글 😀".encode(), "complete", "한글 😀"),
        ("utf-16le", "한글 😀".encode("utf-16le"), "complete", "한글 😀"),
        ("utf-16be", "한글 😀".encode("utf-16be"), "complete", "한글 😀"),
        ("UTF-16", b"\xff\xfe" + "한글".encode("utf-16le"), "complete", "한글"),
        ("windows-1252", b"R\xe9sum\xe9 \x80", "complete", "Résumé €"),
        ("iso-8859-1", b"\x80\xff", "complete", "\x80ÿ"),
        ("us-ascii", b"ASCII", "complete", "ASCII"),
        ("utf-8", b"\xf0\x9f", "truncated", ""),
        ("utf-8", b"\xe0\x80", "invalid", ""),
        ("utf-16le", b"\x00\xd8", "truncated", ""),
        ("utf-16le", b"\x00\xdc", "invalid", ""),
        ("ibm949", b"\xb0\xa1", "unsupported", ""),
    ]
    encodings = {
        "utf-8": "UTF-8",
        "utf-16le": "UTF-16LE",
        "utf-16be": "UTF-16BE",
        "UTF-16": "UTF-16",
        "windows-1252": "windows-1252",
        "iso-8859-1": "ISO-8859-1",
        "us-ascii": "US-ASCII",
        "ibm949": "",
    }
    for charset, data, state, text in vectors:
        requests.append(f"TEXT\t{charset}\t{data.hex()}")
        expected.append(f"{state}\t0\t{hx(text)}\t{encodings[charset]}")
    result = subprocess.run(
        [str(driver)],
        input="\n".join(requests) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    actual = result.stdout.splitlines()
    assert len(actual) == len(expected), (len(actual), len(expected), result.stderr)
    for request, wanted, got in zip(requests, expected, actual):
        assert got == wanted, (request, wanted, got)
    fixture_cases = json.loads(CORPUS.read_text())["cases"]
    assert fixture_cases == cases(), "fixture generation differs"
    lines = []
    for case in fixture_cases:
        data = base64.b64decode(case.get("property_set_base64", case["base64"]))
        lines.append(
            ("PROPERTY" if "property_set_base64" in case else "EMAIL")
            + "\t-\t"
            + data.hex()
        )
    result = subprocess.run(
        [str(driver)],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    for case, line in zip(fixture_cases, result.stdout.splitlines()):
        words = line.split("\t")
        status = {"OK": "0", "UnsupportedParser": "7", "MalformedData": "18"}[
            case["status"]
        ]
        assert words[0] == status, (case["name"], words[0], status)
        fields = {}
        for word in words[1:]:
            key, value = word.split("=", 1)
            fields.setdefault(key, []).append(value)
        for key, wanted in case["fields"].items():
            assert fields.get(key, []) == wanted, (
                case["name"],
                key,
                wanted,
                fields.get(key),
            )
    print(
        f"Korean regression: {len(expected)} decoder vectors (all 65,536 pairs in both modes), {len(fixture_cases)} MIME/OLE fixtures passed"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path)
    parser.add_argument("--write-corpus", action="store_true")
    args = parser.parse_args()
    if args.write_corpus:
        CORPUS.write_text(
            json.dumps(
                dict(
                    schema=1,
                    provenance="Independent MIME/OLEPS/CFB packets; Korean bytes generated with Python standard codecs, expected Unicode values specified independently. Complete decoder verification uses the SHA-256 pinned Unicode/Microsoft CP949 table 2.01.",
                    cases=cases(),
                ),
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        )
    if args.driver:
        verify(args.driver.resolve())
    if not args.driver and not args.write_corpus:
        parser.error("supply --driver PATH or --write-corpus")
