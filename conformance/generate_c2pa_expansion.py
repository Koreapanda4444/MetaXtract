"""Create independent bounded C2PA regressions; signing keys exist only in memory.

Uses Python cryptography for signatures, independently of the OpenSSL verifier.
Official captures are immutable Apache-2.0 c2pa-rs fixtures, verified by Git blob ID.
This generator is a developer tool, never part of runtime extraction.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent
REV = "6b5b65343232de3cc50a1ca4254c4a27bfcafb26"
UUID = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
TAIL = bytes.fromhex("00110010800000aa00389b71")
TIME = 1_800_000_000


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def cbor(value):
    def head(major, size):
        if size < 24:
            return bytes([(major << 5) | size])
        for additional, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if size < 1 << (width * 8):
                return bytes([(major << 5) | additional]) + size.to_bytes(width, "big")
        raise ValueError("CBOR integer overflow")

    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(
            cbor(k) + cbor(v) for k, v in value.items()
        )
    raise TypeError(type(value))


def box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I4s", len(payload) + 8, kind) + payload


def jumb(uuid: bytes, label: str, payload: bytes) -> bytes:
    return box(
        b"jumb", box(b"jumd", uuid + TAIL + b"\x03" + label.encode() + b"\0") + payload
    )


def assertion(label, value):
    return jumb(b"cbor", label, box(b"cbor", cbor(value)))


def certificate(name, key, issuer_name, issuer_key, ca):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2040, 1, 1, tzinfo=timezone.utc))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=1 if ca else None), True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            False,
        )
    )
    return builder.sign(issuer_key, hashes.SHA256())


root_key = ec.generate_private_key(ec.SECP256R1())
root_name = x509.Name(
    [x509.NameAttribute(NameOID.COMMON_NAME, "MetaXtract explicit test anchor")]
)
root_cert = certificate(
    "MetaXtract explicit test anchor", root_key, root_name, root_key, True
)
leaf_key = ec.generate_private_key(ec.SECP256R1())
leaf_cert = certificate(
    "MetaXtract scoped test signer", leaf_key, root_cert.subject, root_key, False
)
root_der = root_cert.public_bytes(serialization.Encoding.DER)
leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)


def manifest(label, assertions, broken=False):
    refs = [
        {
            "url": "self#jumbf=c2pa.assertions/" + name,
            "hash": hashlib.sha256(data[8:]).digest(),
        }
        for name, data in assertions
    ]
    claim = cbor(
        {
            "instanceID": label,
            "claim_generator_info": {"name": "Independent Python C2PA fixture"},
            "signature": "self#jumbf=c2pa.signature",
            "created_assertions": refs,
            "alg": "sha256",
        }
    )
    protected = cbor({1: -7, 33: [leaf_der]})
    structure = cbor(["Signature1", protected, b"", claim])
    r, s = decode_dss_signature(leaf_key.sign(structure, ec.ECDSA(hashes.SHA256())))
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    if broken:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    cose = b"\xd2" + cbor([protected, {}, None, signature])
    return jumb(
        b"c2ma",
        label,
        jumb(b"c2as", "c2pa.assertions", b"".join(a for _, a in assertions))
        + jumb(b"c2cl", "c2pa.claim.v2", box(b"cbor", claim))
        + jumb(b"c2cs", "c2pa.signature", box(b"cbor", cose)),
    )


def store(manifests):
    return jumb(b"c2pa", "c2pa", b"".join(manifests))


def data_assertions(asset, ingredient=None):
    entries = [
        (
            "c2pa.actions",
            assertion("c2pa.actions", {"actions": [{"action": "c2pa.created"}]}),
        ),
        (
            "c2pa.hash.data",
            assertion(
                "c2pa.hash.data",
                {"alg": "sha256", "hash": hashlib.sha256(asset).digest()},
            ),
        ),
    ]
    if ingredient:
        entries.append(
            ("c2pa.ingredient.v3", assertion("c2pa.ingredient.v3", ingredient))
        )
    return entries


def case(name, data, expected=None, asset=None, trust=False):
    item = {
        "name": name,
        "parser": "c2pa.manifest",
        "base64": b64(data),
        "status": "OK",
        "fields": {"store_count": ["1"]},
        "read_max": 67108864,
        "observation_max": 10000,
        "payload_sha256": hashlib.sha256(data).hexdigest(),
    }
    if expected:
        item["expected_assessment"] = expected
    if asset is not None:
        item["external_asset_base64"] = b64(asset)
    if trust:
        item["policy"] = {
            "id": "conformance.explicit-anchor.v1",
            "anchors_der": [list(root_der)],
            "evaluation_time_unix": TIME,
        }
    return item


def synthetic():
    asset = b"Explicitly selected standalone C2PA original asset.\n"
    main = manifest("urn:c2pa:synthetic-external", data_assertions(asset))
    detached = store([main])
    common = {
        "signature_integrity": "valid_for_claim_bytes",
        "assertion_integrity": "valid_referenced_assertion_hashes",
        "content_binding": "valid_for_supported_asset_ranges",
    }
    cases = [
        case(
            "c2pa-external-explicit-normal",
            detached,
            {
                **common,
                "certificate_trust": "chain_valid_for_explicit_anchors_at_evaluation_time",
            },
            asset,
            True,
        ),
        case(
            "c2pa-external-wrong-original",
            detached,
            {**common, "content_binding": "invalid"},
            asset + b"wrong",
        ),
        case(
            "c2pa-external-original-required",
            detached,
            {**common, "content_binding": "external_asset_required"},
        ),
        case(
            "c2pa-external-no-implicit-trust",
            detached,
            {**common, "certificate_trust": "unknown_no_C2PA_trust_policy"},
            asset,
        ),
    ]
    parent_label = "urn:c2pa:synthetic-parent"
    parent = manifest(parent_label, data_assertions(asset))
    # Locate the complete signature superbox, including its description and CBOR box.
    signature_at = parent.index(b"c2pa.signature\0")
    signature_start = parent.rfind(b"jumb", 0, signature_at) - 4
    signature = parent[signature_start:]
    ingredient = {
        "relationship": "parentOf",
        "activeManifest": {
            "url": "self#jumbf=/c2pa/" + parent_label,
            "hash": hashlib.sha256(parent[8:]).digest(),
        },
        "claimSignature": {
            "url": "self#jumbf=/c2pa/" + parent_label + "/c2pa.signature",
            "hash": hashlib.sha256(signature[8:]).digest(),
        },
    }
    child = manifest("urn:c2pa:synthetic-child", data_assertions(asset, ingredient))
    cases.append(
        case(
            "c2pa-local-ingredient-reference-normal",
            store([parent, child]),
            {
                **common,
                "ingredient_integrity": "valid_supported_local_ingredient_reference_hashes",
                "provenance_integrity": "valid_supported_local_manifest_links",
            },
            asset,
        )
    )
    ingredient["activeManifest"]["hash"] = bytes(32)
    bad = manifest("urn:c2pa:synthetic-child", data_assertions(asset, ingredient))
    cases.append(
        case(
            "c2pa-local-ingredient-reference-broken",
            store([parent, bad]),
            {
                **common,
                "ingredient_integrity": "invalid_ingredient_reference_hash",
                "provenance_integrity": "unverified_ingredient_references",
            },
            asset,
        )
    )
    exclusions = [
        {"xpath": "/uuid", "data": [{"offset": 8, "data": UUID}]},
        {"xpath": "/ftyp"},
        {"xpath": "/mfra"},
    ]
    for brand, suffix in [(b"isom", "mp4"), (b"qt  ", "mov"), (b"mif1", "heif")]:
        ftyp = box(b"ftyp", brand + bytes(4) + brand)
        media = box(b"moov", b"") + box(b"mdat", b"bounded synthetic media payload")

        def make(digest):
            assertions = [
                (
                    "c2pa.hash.bmff.v3",
                    assertion(
                        "c2pa.hash.bmff.v3",
                        {"exclusions": exclusions, "alg": "sha256", "hash": digest},
                    ),
                )
            ]
            packet = store([manifest("urn:c2pa:synthetic-" + suffix, assertions)])
            return box(b"uuid", UUID + bytes(4) + b"manifest\0" + bytes(8) + packet)

        carrier = make(bytes(32))
        offset = len(ftyp) + len(carrier)
        digest = hashlib.sha256(
            offset.to_bytes(8, "big")
            + media[:8]
            + (offset + 8).to_bytes(8, "big")
            + media[8:]
        ).digest()
        carrier = make(digest)
        data = ftyp + carrier + media
        cases.append(case("c2pa-bmff-v3-" + suffix, data, common))
        changed = bytearray(data)
        changed[-1] ^= 1
        cases.append(
            case(
                "c2pa-bmff-v3-" + suffix + "-tampered",
                bytes(changed),
                {**common, "content_binding": "invalid"},
            )
        )
    return cases


def main():
    cases = synthetic()
    for name, blob in [
        ("video1.mp4", "5802d5d210b5fde8e33249f87a63065de5f127f5"),
        ("c.mov", "9d2627d8d7591ea4ad5a52a4ad04a6820278206b"),
        ("sample1.heif", "00cc549c037e4241d6e3c739a409fb318e82dd9a"),
    ]:
        source = f"https://raw.githubusercontent.com/contentauth/c2pa-rs/{REV}/sdk/tests/fixtures/{name}"
        data = urllib.request.urlopen(source, timeout=40).read()
        assert (
            hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            == blob
        )
        item = case("c2pa-official-" + name, data)
        item.update(
            source=source, sha256=hashlib.sha256(data).hexdigest(), upstream_blob=blob
        )
        if name != "video1.mp4":
            item["fields"]["store_count"] = ["0"]
        cases.append(item)
        # Independently signed, detached v3 binding against real unchanged media.
        hasher = hashlib.sha256()
        offset = 0
        while offset < len(data):
            size, kind = struct.unpack_from(">I4s", data, offset)
            header = 8
            if size == 1:
                size = struct.unpack_from(">Q", data, offset + 8)[0]
                header = 16
            if size == 0:
                size = len(data) - offset
            excluded = kind in (b"ftyp", b"mfra") or (
                kind == b"uuid"
                and header == 8
                and data[offset + 8 : offset + 24] == UUID
            )
            if not excluded:
                hasher.update(offset.to_bytes(8, "big"))
                hasher.update(data[offset : offset + size])
            offset += size
        exclusions = [
            {"xpath": "/uuid", "data": [{"offset": 8, "data": UUID}]},
            {"xpath": "/ftyp"},
            {"xpath": "/mfra"},
        ]
        binding = assertion(
            "c2pa.hash.bmff.v3",
            {"exclusions": exclusions, "alg": "sha256", "hash": hasher.digest()},
        )
        detached = store(
            [
                manifest(
                    "urn:c2pa:explicit-official-" + name,
                    [("c2pa.hash.bmff.v3", binding)],
                )
            ]
        )
        associated = case(
            "c2pa-explicit-official-" + name,
            detached,
            {
                "signature_integrity": "valid_for_claim_bytes",
                "assertion_integrity": "valid_referenced_assertion_hashes",
                "content_binding": "valid_for_supported_asset_ranges",
            },
        )
        associated["external_asset_case"] = item["name"]
        cases.append(associated)
    output = {
        "schema": "metaxtract.c2pa.expansion-corpus.v1",
        "specification": "https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html",
        "synthetic_origin": "Project-generated regression data; no upstream media or implementation copied",
        "cases": cases,
    }
    destination = ROOT / "corpus/native-c2pa-expanded.json"
    temporary = destination.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    temporary.replace(destination)


if __name__ == "__main__":
    main()
