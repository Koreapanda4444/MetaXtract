"""Public CLI regressions for isolated explicit C2PA assessments."""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def regression(invoke, directory: Path) -> int:
    root = directory / "c2pa-worker-cli"
    root.mkdir()
    fixture = json.loads((ROOT / "conformance/corpus/gui-c2pa-standalone.json").read_text(encoding="utf-8"))
    manifest, original, wrong = root / "selected.c2pa", root / "original.bin", root / "wrong.bin"
    manifest.write_bytes(base64.b64decode(fixture["base64"]))
    original.write_bytes(base64.b64decode(fixture["external_asset_base64"]))
    wrong.write_bytes(b"wrong explicitly selected original")
    sources = [manifest, original, wrong]
    before = {path: sha(path) for path in sources}
    case = root / "case.mxcase"
    invoke("case", "create", case, "Isolated C2PA CLI")
    count = 0
    for source, binding in [(None, "external_asset_required"), (original, "valid_for_supported_asset_ranges"), (wrong, "invalid")]:
        args = ["c2pa", "verify", manifest, "--case", case]
        if source is not None:
            args.extend(["--original", source])
        assessment = invoke(*args)
        report = assessment["reports"][0]
        assert report["content_binding"] == binding
        assert report["signature_integrity"] == "valid_for_claim_bytes"
        assert report["assertion_integrity"] == "valid_referenced_assertion_hashes"
        assert report["certificate_trust"] == "unknown_no_C2PA_trust_policy"
        stored = invoke("analyze", case, assessment["scan_id"], "--view", "c2pa")
        assert stored == assessment["reports"]
        count += 1
    expanded = json.loads((ROOT / "conformance/corpus/native-c2pa-expanded.json").read_text(encoding="utf-8"))["cases"][0]
    manifest.write_bytes(base64.b64decode(expanded["base64"]))
    original.write_bytes(base64.b64decode(expanded["external_asset_base64"]))
    before = {path: sha(path) for path in sources}
    policy = expanded["policy"]
    anchors = root / "anchors.pem"
    der = bytes(policy["anchors_der"][0])
    for damaged in [False, True]:
        selected = der[:-1] + bytes([der[-1] ^ 1]) if damaged else der
        anchors.write_text(ssl.DER_cert_to_PEM_cert(selected), encoding="ascii")
        anchor_before = sha(anchors)
        assessment = invoke("c2pa", "verify", manifest, "--case", case, "--original", original,
                            "--trust-roots", anchors, "--policy-id", policy["id"],
                            "--verification-time", policy["evaluation_time_unix"])
        report = assessment["reports"][0]
        assert report["signature_integrity"] == "valid_for_claim_bytes"
        assert report["content_binding"] == "valid_for_supported_asset_ranges"
        assert (report["certificate_trust"] == "chain_valid_for_explicit_anchors_at_evaluation_time") == (not damaged)
        assert sha(anchors) == anchor_before
        if not damaged:
            output = root / "report.json"
            invoke("report", case, assessment["scan_id"], output, "--format", "json", "--language", "en")
            exported = json.loads(output.read_text(encoding="utf-8"))
            assert exported["advanced_verification"]
            text = json.dumps(exported["advanced_verification"])
            assert report["signature_integrity"] in text and report["content_binding"] in text
            assert report["certificate_trust"] in text
        count += 1
    assert before == {path: sha(path) for path in sources}
    return count
