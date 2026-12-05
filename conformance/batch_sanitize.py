"""Real mixed-format batch-copy regressions through the public CLI.

`regression(invoke, directory)` is reusable by conformance/run.py. --cli runs the
same checks standalone; --driver accepts batch_sanitize_driver.rs for local
checks without rebuilding the workspace (search selection requires --cli).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def fixture(name: str, case: str) -> bytes:
    cases = json.loads((ROOT / "conformance/corpus" / name).read_text())["cases"]
    return base64.b64decode(next(row for row in cases if row["name"] == case)["base64"])


def native_path(value: dict) -> Path:
    if "Unix" in value:
        return Path(os.fsdecode(bytes(value["Unix"])))
    return Path(
        bytes(b for unit in value["Windows"] for b in (unit & 255, unit >> 8)).decode(
            "utf-16le"
        )
    )


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def minimal_pdf() -> bytes:
    stream = b"q 0 0 10 10 re f Q"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>",
        b"<< /Length "
        + str(len(stream)).encode()
        + b" >>\nstream\n"
        + stream
        + b"\nendstream",
        b"<< /Author (PRIVATE_AUTHOR) /Title (PRIVATE_TITLE) >>",
    ]
    data = bytearray(b"%PDF-1.7\n")
    offsets = []
    for number, value in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{number} 0 obj\n".encode() + value + b"\nendobj\n")
    xref = len(data)
    data.extend(b"xref\n0 6\n0000000000 65535 f \n")
    for offset in offsets:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(
        b"trailer\n<< /Size 6 /Root 1 0 R /Info 5 0 R >>\nstartxref\n"
        + str(xref).encode()
        + b"\n%%EOF\n"
    )
    return bytes(data)


def regression(invoke, directory: Path, *, search: bool = True) -> int:
    root = directory / "batch-sanitize-regressions"
    root.mkdir()
    sources = root / "sources"
    sources.mkdir()
    originals = []
    for ext, name in [
        ("jpg", "sanitize-rendering-jpeg"),
        ("png", "sanitize-rendering-png"),
        ("webp", "sanitize-rendering-webp"),
    ]:
        path = sources / ("sample." + ext)
        path.write_bytes(fixture("native-sanitize.json", name))
        originals.append(path)
    odt = sources / "properties.odt"
    body = b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:p>VISIBLE BODY</text:p></office:text></office:body></office:document-content>'
    props = b'<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta><dc:creator>PRIVATE_AUTHOR</dc:creator></office:meta></office:document-meta>'
    with zipfile.ZipFile(odt, "w") as package:
        package.writestr(
            "mimetype",
            "application/vnd.oasis.opendocument.text",
            compress_type=zipfile.ZIP_STORED,
        )
        package.writestr("content.xml", body, compress_type=zipfile.ZIP_DEFLATED)
        package.writestr("meta.xml", props, compress_type=zipfile.ZIP_DEFLATED)
    originals.append(odt)
    pdf = sources / "properties.pdf"
    pdf.write_bytes(minimal_pdf())
    originals.append(pdf)
    unsupported = sources / "unsupported.txt"
    unsupported.write_text("Not a sanitizable format")
    originals.append(unsupported)
    damaged = sources / "damaged.png"
    damaged.write_bytes(originals[1].read_bytes()[:24])
    originals.append(damaged)
    signed = sources / "signed.pdf"
    signed_cases = json.loads(
        (ROOT / "conformance/corpus/native-pdf-crypto.json").read_text()
    )["cases"]
    signed.write_bytes(base64.b64decode(signed_cases[0]["base64"]))
    originals.append(signed)
    before = {path: sha(path) for path in originals}
    job, output = root / "mixed-job", root / "mixed-output"
    created = invoke("sanitize-batch", "create", job, output, *originals)
    assert (
        created["summary"]["pending"] == 8
        and created["manifest"]["allow_signature_invalidation"] is False
    )
    first = invoke("sanitize-batch", "run", job, "--stop-after-files", "1", code=6)
    assert (
        first["summary"]["succeeded"] == 1
        and first["summary"]["pending"] == 7
        and first["summary"]["stopped"] == "Paused"
    ), first["summary"]
    first_item = first["manifest"]["items"][0]
    first_output = native_path(first_item["output"])
    first_hash = sha(first_output)
    first_receipt = (job / "receipts/000000.json").read_bytes()
    reopened = invoke("sanitize-batch", "status", job, code=6)
    assert reopened["summary"]["succeeded"] == 1 and reopened["summary"]["pending"] == 7
    done = invoke("sanitize-batch", "resume", job, code=5)
    assert (
        done["summary"]["succeeded"] == 5
        and done["summary"]["failed"] == 3
        and done["summary"]["pending"] == 0
    ), done["summary"]
    assert (job / "receipts/000000.json").read_bytes() == first_receipt and sha(
        first_output
    ) == first_hash
    attempts = [row["attempts"] for row in done["manifest"]["items"]]
    retry = invoke("sanitize-batch", "run", job, "--retry-failed", code=5)
    assert retry["summary"]["succeeded"] == 5 and retry["summary"]["failed"] == 3
    assert [row["attempts"] for row in retry["manifest"]["items"]] == [
        n + (1 if index >= 5 else 0) for index, n in enumerate(attempts)
    ]
    assert all(sha(path) == old for path, old in before.items())
    for item in retry["manifest"]["items"][:5]:
        result = native_path(item["output"])
        receipt = json.loads((job / f"receipts/{item['id']:06}.json").read_text())
        assert (
            receipt["copy"]["original_unchanged"]
            and sha(result) == receipt["copy"]["output_sha256"]
        )
        assert receipt["copy"]["verification"]["scope"]
        if result.suffix == ".odt":
            with zipfile.ZipFile(result) as package:
                assert package.read(
                    "content.xml"
                ) == body and b"PRIVATE_AUTHOR" not in package.read("meta.xml")
        if result.suffix == ".pdf":
            assert (
                b"PRIVATE_AUTHOR" not in result.read_bytes()
                and b"q 0 0 10 10 re f Q" in result.read_bytes()
            )
    checks = 10
    # Signed inputs require consent fixed in a separate new job; retry never escalates it.
    signed_job, signed_out = root / "signed-job", root / "signed-output"
    invoke(
        "sanitize-batch",
        "create",
        signed_job,
        signed_out,
        signed,
        "--allow-signature-invalidation",
    )
    result = invoke("sanitize-batch", "run", signed_job)
    assert result["summary"]["succeeded"] == 1, result
    receipt = json.loads((signed_job / "receipts/000000.json").read_text())
    assert (
        any("invalidated" in warning for warning in receipt["copy"]["warnings"])
        and sha(signed) == before[signed]
    )
    checks += 1
    # Existing names and duplicate original selections remain explicit; no overwrite.
    collision_out = root / "collision-output"
    collision_out.mkdir()
    existing = collision_out / "sample-sanitized.png"
    existing.write_bytes(b"KEEP")
    collision_job = root / "collision-job"
    result = invoke(
        "sanitize-batch",
        "create",
        collision_job,
        collision_out,
        originals[1],
        originals[1],
    )
    assert result["summary"]["pending"] == 1 and result["summary"]["skipped"] == 1
    assert (
        native_path(result["manifest"]["items"][0]["output"]).name
        == "sample-sanitized-2.png"
    )
    result = invoke("sanitize-batch", "run", collision_job)
    assert result["summary"]["succeeded"] == 1 and existing.read_bytes() == b"KEEP"
    skip_job = root / "skip-job"
    result = invoke(
        "sanitize-batch",
        "create",
        skip_job,
        collision_out,
        originals[1],
        "--collision",
        "skip",
    )
    assert result["summary"]["skipped"] == 1 and result["summary"]["pending"] == 0
    checks += 2
    # A complete receipt that changed is rejected even when its JSON remains valid.
    path = signed_job / "receipts/000000.json"
    saved_copy = signed_out / "signed-sanitized.pdf"
    output_hash = sha(saved_copy)
    path.write_bytes(path.read_bytes() + b"\n")
    result = invoke("sanitize-batch", "status", signed_job, code=5)
    assert (
        result["summary"]["succeeded"] == 0
        and result["summary"]["failed"] == 1
        and sha(saved_copy) == output_hash
    )
    # Missing completed copy is a failure; later retry does not silently recreate it.
    copy = native_path(done["manifest"]["items"][1]["output"])
    copy.unlink()
    result = invoke("sanitize-batch", "status", job, code=5)
    assert result["summary"]["succeeded"] == 4 and result["summary"]["failed"] == 4
    checks += 2
    # Folder discovery snapshots the selection; subsequent files are not silently added.
    folder = root / "folder"
    folder.mkdir()
    (folder / "a.png").write_bytes(originals[1].read_bytes())
    folder_job = root / "folder-job"
    result = invoke(
        "sanitize-batch",
        "create",
        folder_job,
        root / "folder-output",
        "--folder",
        folder,
    )
    assert result["summary"]["pending"] == 1
    (folder / "later.png").write_bytes(originals[1].read_bytes())
    result = invoke("sanitize-batch", "run", folder_job)
    assert result["summary"]["total"] == 1 and result["summary"]["succeeded"] == 1
    checks += 1
    if search:
        case = root / "search.mxcase"
        scan = invoke("scan", folder, "--case", case)["scan_id"]
        search_job = root / "search-job"
        selected = invoke(
            "sanitize-batch",
            "create",
            search_job,
            root / "search-output",
            "--case",
            case,
            "--scan",
            scan,
            "--source-root",
            folder,
        )
        assert selected["summary"]["pending"] == 2 and all(
            item["source"]["expected_sha256"] for item in selected["manifest"]["items"]
        )
        # Same-size source tampering after planning must never use stale search metadata.
        source = folder / "a.png"
        data = bytearray(source.read_bytes())
        data[-1] ^= 1
        source.write_bytes(data)
        result = invoke("sanitize-batch", "run", search_job, code=5)
        assert result["summary"]["succeeded"] == 1 and result["summary"]["failed"] == 1
        checks += 2
    return checks


def main() -> None:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--cli", type=Path)
    group.add_argument("--driver", type=Path)
    args = parser.parse_args()
    binary = (args.cli or args.driver).resolve()

    def invoke(*arguments, code=0):
        if args.driver:
            words = list(map(str, arguments))
            assert words.pop(0) == "sanitize-batch"
            action = words.pop(0)
            request = dict(action=action, job=words.pop(0))
            if action == "create":
                request["output"] = words.pop(0)
                request["sources"] = []
            while words:
                word = words.pop(0)
                if word == "--allow-signature-invalidation":
                    request["allow"] = True
                elif word == "--retry-failed":
                    request["retry"] = True
                elif word == "--stop-after-files":
                    request["stop_after"] = int(words.pop(0))
                elif word in ("--folder", "--collision"):
                    request[word[2:]] = words.pop(0)
                else:
                    request["sources"].append(word)
            result = subprocess.run(
                [str(binary)], input=json.dumps(request), text=True, capture_output=True
            )
        else:
            result = subprocess.run(
                [str(binary), *map(str, arguments)], text=True, capture_output=True
            )
        expected_code = 0 if args.driver else code
        if result.returncode != expected_code:
            raise RuntimeError(
                f"Expected exit {expected_code}, got {result.returncode}: {result.stderr} {result.stdout[:1000]}"
            )
        envelope = json.loads(result.stdout)
        return envelope.get("result", envelope)

    with tempfile.TemporaryDirectory(prefix="metaxtract-batch-regression-") as path:
        count = regression(invoke, Path(path), search=bool(args.cli))
    print(
        f"Batch sanitizer: {count} real workflow checks passed"
        + (
            " (driver; public CLI/search integration remains separate)"
            if args.driver
            else ""
        )
    )


if __name__ == "__main__":
    main()
