"""Replay actual CLI session-secret, scope, persistence and source-preservation checks.

This standard-library-only verifier is never part of the product runtime.
Usage: python conformance/protected_session.py --metaxtract /path/to/metaxtract
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cli: Path, env=None):
    corpus = json.loads((ROOT / "conformance/corpus/protected-input-samples.json").read_text(encoding="utf-8"))
    sample = next(case for case in corpus["cases"] if case["name"] == "zip-ae2-256-deflate")
    secret = sample["password"]
    checks = 0
    with tempfile.TemporaryDirectory(prefix="metaxtract-session-") as temporary:
        directory = Path(temporary)
        source = directory / "protected.zip"
        source.write_bytes(base64.b64decode(sample["base64"]))
        original = hashlib.sha256(source.read_bytes()).digest()

        def call(arguments, password=None):
            result = subprocess.run(
                [str(cli), *map(str, arguments)],
                input=None if password is None else password + "\n",
                text=True,
                encoding="utf-8",
                capture_output=True,
                env=env,
                timeout=60,
                check=False,
            )
            assert secret not in result.stdout + result.stderr, "CLI diagnostics leaked the session secret"
            assert result.stdout, (arguments, result.returncode, result.stderr)
            return result, json.loads(result.stdout)

        def payloads(value):
            assert isinstance(value["result"]["records"], list)
            return [observation for record in value["result"]["records"]
                    for observation in record["observations"]
                    if observation["tag"]["name"] == "member_payload"]

        for password, expected in [(secret, True), ("wrong-protected-secret", False), (None, False)]:
            arguments = ["inspect", source] + ([] if password is None else ["--input-password-stdin"])
            result, value = call(arguments, password)
            assert result.returncode == 0 and value["ok"] is True
            assert bool(payloads(value)) == expected
            checks += 1

        outer = directory / "outer.zip"
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("nested.zip", source.read_bytes())
        result, value = call(["inspect", outer, "--input-password-stdin"], secret)
        assert result.returncode == 0 and len(payloads(value)) == 1, "root credential leaked into a nested input"
        checks += 1

        case = directory / "session.mxcase"
        journal = directory / "session.mxscan"
        result, value = call(["scan", source, "--case", case, "--journal", journal, "--cache", "on", "--input-password-stdin"], secret)
        assert result.returncode == 0 and value["ok"]
        scan_id = value["result"]["scan_id"]
        checks += 1
        exported = directory / "records.jsonl"
        result, _ = call(["export", case, scan_id, exported, "--format", "jsonl"])
        assert result.returncode == 0 and exported.is_file()
        records = [json.loads(line) for line in exported.read_text(encoding="utf-8").splitlines()]
        assert any(observation["tag"]["name"] == "member_payload" for record in records for observation in record["observations"])
        checks += 1
        result, _ = call(["report", case, scan_id, directory / "report.json", "--format", "json"])
        assert result.returncode == 0
        checks += 1

        for path in directory.rglob("*"):
            if path.is_file():
                assert secret.encode() not in path.read_bytes(), f"session secret persisted in {path.name}"
        assert not list(directory.rglob("*cache*")), "authenticated inputs unexpectedly populated a persistent cache"
        checks += 1

        result, value = call(["scan", source, "--case", case, "--journal", directory / "new.mxscan", "--cache", "off"])
        assert result.returncode == 0
        second_id = value["result"]["scan_id"]
        second_export = directory / "records-without-secret.jsonl"
        result, _ = call(["export", case, second_id, second_export, "--format", "jsonl"])
        assert result.returncode == 0
        second_records = [json.loads(line) for line in second_export.read_text(encoding="utf-8").splitlines()]
        assert second_records and not any(observation["tag"]["name"] == "member_payload" for record in second_records for observation in record["observations"]), "another scan inherited an earlier session secret"
        checks += 1
        assert hashlib.sha256(source.read_bytes()).digest() == original
        checks += 1

    report = {"schema": "metaxtract.protected-session-conformance.v1", "checks": checks,
              "root_scope_preserved": True, "another_scan_requires_reentry": True,
              "case_journal_export_report_secret_free": True,
              "credential_cache_created": False, "source_unchanged": True}
    print(json.dumps(report))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metaxtract", required=True, type=Path)
    run(parser.parse_args().metaxtract.resolve())
