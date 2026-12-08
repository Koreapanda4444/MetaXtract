"""Generate retained protected-input fixtures; never loaded by the product.

Optional regeneration needs cryptography, python-pptx, and an explicit checkout of
nolze/msoffcrypto-tool at the revision recorded below. Product/CI replay only reads
the retained JSON and needs none of these Python packages.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import importlib.metadata
import io
import json
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path

from hwp import FREE, compound

ROOT = Path(__file__).resolve().parents[1]
REFERENCE_REVISION = "bdb71ea5dfbdee2f3cd86f8852e74be7a6f15667"
PASSWORD = "Password1234_"


def raw_deflate(data):
    stream = zlib.compressobj(wbits=-15)
    return stream.compress(data) + stream.flush()


def aes(data, key, iv=None):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    transform = Cipher(algorithms.AES(key), modes.ECB() if iv is None else modes.CBC(iv)).encryptor()
    return transform.update(data) + transform.finalize()


def pad(data):
    return data + bytes((-len(data)) % 16)


def zip_fixture(password, method, version=0, bits=128):
    payload = "Protected 메타데이터\n".encode()
    data = raw_deflate(payload) if method == 8 else payload
    crc = zlib.crc32(payload)
    extra = b""
    compression = method
    if version:
        strength = 1 if bits == 128 else 3
        salt = bytes(range(bits // 16))
        material = hashlib.pbkdf2_hmac("sha1", password.encode(), salt, 1000, bits // 4 + 2)
        key = material[:bits // 8]
        encrypted = bytearray()
        for at in range(0, len(data), 16):
            counter = (at // 16 + 1).to_bytes(16, "little")
            mask = aes(counter, key)
            encrypted.extend(a ^ b for a, b in zip(data[at:at + 16], mask))
        data = salt + material[-2:] + encrypted + hmac.digest(material[bits // 8:bits // 4], encrypted, "sha1")[:10]
        extra = struct.pack("<HHH2sBH", 0x9901, 7, version, b"AE", strength, method)
        compression = 99
        if version == 2:
            crc = 0
    else:
        keys = [0x12345678, 0x23456789, 0x34567890]
        def crc_byte(value, byte):
            value ^= byte
            for _ in range(8):
                value = (value >> 1) ^ (0xedb88320 if value & 1 else 0)
            return value
        def update(byte):
            keys[0] = crc_byte(keys[0], byte)
            keys[1] = ((keys[1] + (keys[0] & 255)) * 134775813 + 1) & 0xffffffff
            keys[2] = crc_byte(keys[2], keys[1] >> 24)
        for byte in password.encode():
            update(byte)
        encrypted = bytearray()
        for byte in bytes(range(11)) + bytes([crc >> 24]) + data:
            temporary = (keys[2] & 0xffff) | 2
            encrypted.append(byte ^ ((temporary * (temporary ^ 1) >> 8) & 255))
            update(byte)
        data = bytes(encrypted)
    name = b"evidence.txt"
    local = struct.pack("<4s5H3I2H", b"PK\3\4", 20, 1 | 0x800, compression, 0, 0, crc, len(data), len(payload), len(name), len(extra)) + name + extra + data
    central = struct.pack("<4s6H3I5H2I", b"PK\1\2", 20, 20, 1 | 0x800, compression, 0, 0, crc, len(data), len(payload), len(name), len(extra), 0, 0, 0, 0, 0) + name + extra
    end = struct.pack("<4s4H2IH", b"PK\5\6", 0, 0, 1, 1, len(central), len(local), 0)
    return local + central + end, payload


def iterated(password, salt, rounds, algorithm):
    value = hashlib.new(algorithm, salt + password.encode("utf-16le")).digest()
    for index in range(rounds):
        value = hashlib.new(algorithm, struct.pack("<I", index) + value).digest()
    return value


def cfb(info, package):
    return compound([
        ("EncryptionInfo", 2, info, FREE, 2),
        ("EncryptedPackage", 2, package, FREE, FREE),
    ])


def office_standard(payload, password):
    salt, verifier = bytes(range(16)), bytes(range(16, 32))
    digest = hashlib.sha1(iterated(password, salt, 50000, "sha1") + bytes(4)).digest()
    first = bytes(a ^ b for a, b in zip(bytes([0x36] * 64), digest + bytes(44)))
    second = bytes(a ^ b for a, b in zip(bytes([0x5c] * 64), digest + bytes(44)))
    key = (hashlib.sha1(first).digest() + hashlib.sha1(second).digest())[:16]
    provider = "Microsoft Enhanced RSA and AES Cryptographic Provider\0".encode("utf-16le")
    header = struct.pack("<8I", 0x24, 0, 0x660e, 0x8004, 128, 0x18, 0, 0) + provider
    check = struct.pack("<I", 16) + salt + aes(verifier, key) + struct.pack("<I", 20) + aes(pad(hashlib.sha1(verifier).digest()), key)
    info = struct.pack("<HHII", 4, 2, 0x24, len(header)) + header + check
    package = struct.pack("<Q", len(payload)) + aes(pad(payload), key)
    return cfb(info, package)


def office_agile(payload, password, bits, spins=1000, declared_spins=None):
    algorithm = "sha1" if bits == 128 else "sha512"
    hash_size = hashlib.new(algorithm).digest_size
    salt, data_salt = bytes(range(16)), bytes(range(16, 32))
    key, verifier = bytes(range(bits // 8)), bytes(range(32, 48))
    value = iterated(password, salt, spins, algorithm)
    def digest(data):
        return hashlib.new(algorithm, data).digest()
    def derive(block):
        return (digest(value + bytes.fromhex(block)) + bytes([0x36] * 32))[:bits // 8]
    def b64(data):
        return base64.b64encode(data).decode()
    enc_verifier = aes(verifier, derive("fea7d2763b4b9e79"), salt)
    enc_hash = aes(pad(digest(verifier)), derive("d7aa0f6d3061344e"), salt)
    enc_key = aes(key, derive("146e0be7abacd0d6"), salt)
    package = struct.pack("<Q", len(payload))
    for at in range(0, len(payload), 4096):
        iv = digest(data_salt + struct.pack("<I", at // 4096))[:16]
        package += aes(pad(payload[at:at + 4096]), key, iv)
    hmac_key = bytes(range(hash_size))
    enc_hmac_key = aes(pad(hmac_key), key, digest(data_salt + bytes.fromhex("5fb2ad010cb9e1f6"))[:16])
    enc_hmac_value = aes(pad(hmac.digest(hmac_key, package, algorithm)), key, digest(data_salt + bytes.fromhex("a0677f02b22c8433"))[:16])
    common = f'saltSize="16" blockSize="16" keyBits="{bits}" hashSize="{hash_size}" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="{algorithm.upper()}"'
    xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
<keyData {common} saltValue="{b64(data_salt)}"/>
<dataIntegrity encryptedHmacKey="{b64(enc_hmac_key)}" encryptedHmacValue="{b64(enc_hmac_value)}"/>
<keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
<p:encryptedKey {common} spinCount="{spins if declared_spins is None else declared_spins}" saltValue="{b64(salt)}" encryptedVerifierHashInput="{b64(enc_verifier)}" encryptedVerifierHashValue="{b64(enc_hash)}" encryptedKeyValue="{b64(enc_key)}"/>
</keyEncryptor></keyEncryptors></encryption>'''.encode()
    return cfb(struct.pack("<HHI", 4, 4, 0x40) + xml, package)


def record(name, data, parser, password, payload, key, provenance):
    return {"name": name, "parser": parser, "password": password,
            "base64": base64.b64encode(data).decode(), "sha256": hashlib.sha256(data).hexdigest(),
            "payload_key": key, "payload_sha256": hashlib.sha256(payload).hexdigest(), "payload_size": len(payload),
            "provenance": provenance}


def write(reference):
    actual = subprocess.check_output(["git", "-C", str(reference), "rev-parse", "HEAD"], text=True).strip()
    if actual != REFERENCE_REVISION:
        raise SystemExit("Reference checkout revision differs; review fixture provenance before updating")
    samples = []
    for method in [0, 8]:
        for version, bits in [(0, 128), (1, 128), (1, 256), (2, 128), (2, 256)]:
            data, payload = zip_fixture(PASSWORD, method, version, bits)
            samples.append(record(f"zip-{'zipcrypto' if not version else f'ae{version}-{bits}'}-{'stored' if not method else 'deflate'}", data, "container.archive", PASSWORD, payload, "member_payload", "independent synthetic ZIP serializer; hashlib and cryptography verification-only"))
    for version in [0, 1, 2]:
        data, payload = zip_fixture("", 8, version, 256)
        samples.append(record(f"zip-empty-password-{version}", data, "container.archive", "", payload, "member_payload", "independent synthetic ZIP serializer"))
    from pptx import Presentation
    from pptx.util import Inches
    presentation = Presentation()
    presentation.core_properties.title = "MetaXtract Protected Fixture"
    presentation.core_properties.author = "MetaXtract conformance"
    presentation.core_properties.created = datetime.datetime(2026, 1, 1)
    presentation.core_properties.modified = datetime.datetime(2026, 1, 1)
    slide = presentation.slides.add_slide(presentation.slide_layouts[6])
    slide.shapes.add_textbox(Inches(1), Inches(1), Inches(6), Inches(1)).text = "Protected presentation 메타데이터"
    output = io.BytesIO()
    presentation.save(output)
    normalized = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(output.getvalue())) as produced, zipfile.ZipFile(normalized, "w") as archive:
        for entry in produced.infolist():
            fixed = zipfile.ZipInfo(entry.filename, (2026, 1, 1, 0, 0, 0))
            fixed.compress_type = entry.compress_type
            archive.writestr(fixed, produced.read(entry.filename))
    payloads = {
        "docx": (reference / "tests/outputs/example.docx").read_bytes(),
        "xlsx": (reference / "tests/outputs/example.xlsx").read_bytes(),
        "pptx": normalized.getvalue(),
    }
    for extension, payload in payloads.items():
        for mode, encoder in [("standard-128", office_standard), ("agile-128-sha1", lambda p,w: office_agile(p,w,128)), ("agile-256-sha512", lambda p,w: office_agile(p,w,256))]:
            data = encoder(payload, PASSWORD)
            samples.append(record(f"office-{mode}-{extension}", data, "document.ole", PASSWORD, payload, "decrypted_package_payload", f"independent MS-OFFCRYPTO generator; {extension} package {'created by python-pptx' if extension == 'pptx' else 'from MIT reference outputs'}"))
    for extension, payload in payloads.items():
        for mode, encoder in [("standard-128", office_standard), ("agile-128-sha1", lambda p,w: office_agile(p,w,128)), ("agile-256-sha512", lambda p,w: office_agile(p,w,256))]:
            data = encoder(payload, "")
            samples.append(record(f"office-empty-{mode}-{extension}", data, "document.ole", "", payload, "decrypted_package_payload", "independent MS-OFFCRYPTO empty-password policy fixture"))
    failures = []
    for bits in [128, 256]:
        for extension, payload in payloads.items():
            data = office_agile(payload, PASSWORD, bits, declared_spins=9999999)
            failures.append({"name": f"office-kdf-over-limit-{bits}-{extension}", "base64": base64.b64encode(data).decode(), "parser": "document.ole", "password": PASSWORD, "error": "CryptoWorkLimitExceeded"})
    for name, plain in [("ecma376standard_password.docx", "ecma376standard_password_plain.docx"), ("ecma376agile_sha1_password.xlsx", "example.xlsx"), ("example_password.xlsx", "example.xlsx"), ("example_password.docx", "example.docx")]:
        data = (reference / "tests/inputs" / name).read_bytes()
        payload = (reference / "tests/outputs" / plain).read_bytes()
        samples.append(record("upstream-" + name, data, "document.ole", PASSWORD, payload, "decrypted_package_payload", f"https://github.com/nolze/msoffcrypto-tool/blob/{REFERENCE_REVISION}/tests/inputs/{name}; MIT, unchanged file"))
    # Corrupt a non-metadata Office member while retaining its original ZIP CRC.
    # The Standard password verifier still passes, so every inner member must be
    # checked rather than accepting only the metadata-bearing XML subset.
    compact = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(payloads["pptx"])) as original, zipfile.ZipFile(compact, "w", zipfile.ZIP_STORED) as archive:
        for name in ["[Content_Types].xml", "_rels/.rels", "ppt/presentation.xml"]:
            archive.writestr(name, original.read(name))
        archive.writestr("ppt/media/opaque.bin", b"Opaque protected Office rendering payload")
    opaque = bytearray(compact.getvalue())
    with zipfile.ZipFile(io.BytesIO(opaque)) as archive:
        entry = archive.getinfo("ppt/media/opaque.bin")
        at = entry.header_offset
        name_length, extra_length = struct.unpack_from("<HH", opaque, at + 26)
        opaque[at + 30 + name_length + extra_length] ^= 1
    damaged = office_standard(bytes(opaque), PASSWORD)
    failures.append({"name": "office-standard-corrupt-opaque-member-crc", "base64": base64.b64encode(damaged).decode(), "parser": "document.ole", "password": PASSWORD, "error": "MalformedData"})
    corpus = {"version": 1, "reference_revision": REFERENCE_REVISION,
              "verification_only_producers": {name: importlib.metadata.version(name) for name in ["cryptography", "python-pptx"]},
              "cases": samples, "failure_cases": failures}
    path = ROOT / "conformance/corpus/protected-input-samples.json"
    path.write_text(json.dumps(corpus, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    nested = []
    for case in samples:
        if case["name"] in ["office-standard-128-docx", "office-agile-128-sha1-xlsx", "office-agile-256-sha512-pptx"]:
            outer = compound([("NestedProtectedInput", 2, base64.b64decode(case["base64"]), FREE, FREE)])
            nested.append({"name": "nested-" + case["name"], "parser": "document.ole", "password": case["password"],
                           "base64": base64.b64encode(outer).decode(), "inner_base64": case["base64"], "expected_flags": 2})
    (ROOT / "conformance/corpus/protected-nested-cfb-samples.json").write_text(json.dumps({"version": 1, "cases": nested}, indent=2) + "\n")
    (ROOT / "conformance/licenses/msoffcrypto-MIT.txt").write_bytes((reference / "LICENSE.txt").read_bytes())
    print(f"Wrote {len(samples)} protected-input fixtures")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path)
    write(parser.parse_args().reference)
