"""Replay actual camera captures and malformed variants through the packaged worker.

This verifier uses only Python's standard library. It is not a product dependency.
GUI interaction and pixel/camera authenticity are outside this check's scope.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def rendered(value: dict) -> str:
    if "Text" in value:
        return value["Text"]["text"].encode("utf-8").hex()
    if "Bytes" in value:
        return bytes(value["Bytes"]).hex()
    if "Rational" in value:
        ratio = value["Rational"]
        return f"{ratio['numerator']}/{ratio['denominator']}"
    for kind in ("Unsigned", "Signed", "Float"):
        if kind in value:
            return str(value[kind])
    if "Sequence" in value:
        return ",".join(map(rendered, value["Sequence"]))
    raise ValueError(f"Unexpected selected value type: {value.keys()}")


def replay(cli: Path, env: dict[str, str] | None = None) -> dict:
    return replay_command([str(cli)], env)


def replay_command(command: list[str], env: dict[str, str] | None = None) -> dict:
    started = time.monotonic()
    results = []
    for corpus_path in sorted((ROOT / "conformance/corpus").glob("native-vendor-*.json")):
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        for case in corpus["cases"]:
            data = base64.b64decode(case["base64"], validate=True)
            digest = hashlib.sha256(data).hexdigest()
            assert digest == case.get("sha256", case.get("fixture_sha256", digest)), case["name"]
            if case.get("source_path", "").endswith(".app1"):
                source = b"Exif\0\0" + data
                assert hashlib.sha256(source).hexdigest() == case["source_sha256"], case["name"]
                blob = hashlib.sha1(b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest()
                assert blob == case["source_blob"], case["name"]
            with tempfile.TemporaryDirectory(prefix="metaxtract-vendor-") as directory:
                root = Path(directory)
                source_path = root / ("camera.tiff" if data[:2] in (b"II", b"MM") else "camera.jpg")
                source_path.write_bytes(data)
                run = subprocess.run([*command, "inspect", str(source_path)],
                                     capture_output=True, text=True, encoding="utf-8", timeout=75, env=env)
                assert run.returncode == 0, (case["name"], run.stderr)
                response = json.loads(run.stdout)
                assert response["ok"], (case["name"], response)
                records = response["result"]["records"]
                assert len(records) == 1, (case["name"], len(records))
                record = records[0]
                observations = [o for o in record["observations"]
                                if o["provenance"]["parser"]["id"] == "images.metadata"]
                for key, expected in case["fields"].items():
                    values = [rendered(o.get("interpreted_value") or o["raw_value"])
                              for o in observations if o["tag"].get("name") == key]
                    # The native corpus protocol represents an absent field as
                    # an empty rendered list; a present empty string is retained.
                    assert values == expected or (values == [] and expected == [""]), (
                        case["name"], key, values, expected)
                located = 0
                for observation in observations:
                    provenance = observation["provenance"]
                    byte_range = provenance["source_range"]
                    if byte_range is not None:
                        offset, length = byte_range["offset"], byte_range["length"]
                        assert 0 <= offset <= len(data) and 0 <= length <= len(data) - offset
                        # Zero-length diagnostic locations are anchors, not
                        # claims that generated diagnostic text came from a file.
                        if length:
                            assert bytes(observation["raw_value"]["Bytes"]) == data[offset:offset + length], (case["name"], observation["tag"], byte_range)
                            located += 1
                    elif provenance["method"] in ("DecodedPayload", "NativeLibrary"):
                        assert provenance["stream_id"] is not None, case["name"]
                assert hashlib.sha256(source_path.read_bytes()).hexdigest() == digest
                assert sorted(p.name for p in root.iterdir()) == [source_path.name]
                results.append({"case": case["name"], "input_sha256": digest,
                                "input_bytes": len(data), "record_status": record["status"],
                                "selected_parser_observations": len(observations),
                                "verified_source_ranges": located,
                                "source_unchanged": True})
    return {"schema": 1, "check": "vendor-product-worker-workflows", "command": command,
            "cases": results, "case_count": len(results),
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "scope": "CLI and bundled-worker metadata/provenance only; no GUI or camera authenticity claim"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = replay(args.cli.resolve(strict=True))
    output = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    print(f"Vendor product-worker workflows passed: {result['case_count']} cases in {result['elapsed_seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
