"""Measure the 10,050-record synthetic API analysis separately from file/GUI scans."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "ten_thousand_records_include_tail_visual_geo_diff_and_streamed_report"


def source_digest():
    sources = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "rust-toolchain.toml"]
    for crate in ("metaxtract-analysis", "metaxtract-storage", "metaxtract-schema"):
        sources.extend(p for p in (ROOT / "crates" / crate).rglob("*") if p.is_file() and p.suffix in (".rs", ".toml"))
    value = hashlib.sha256()
    for path in sorted(set(sources)):
        value.update(str(path.relative_to(ROOT)).encode())
        value.update(b"\0")
        value.update(hashlib.sha256(path.read_bytes()).digest())
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))
    inputs = source_digest()
    build = subprocess.run(["cargo", "test", "--locked", "-p", "metaxtract-analysis", "--test", "large_workflows", "--no-run", "--message-format=json"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True)
    executable = None
    for line in build.stdout.splitlines():
        value = json.loads(line)
        if value.get("reason") == "compiler-artifact" and value["target"]["name"] == "large_workflows" and value.get("executable"):
            executable = value["executable"]
    if executable is None:
        raise RuntimeError("large-case test executable not found")
    started = time.monotonic()
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen([executable, "--exact", NAME, "--nocapture"], stdout=output, stderr=subprocess.STDOUT, cwd=ROOT)
        usage = None
        if hasattr(os, "wait4"):
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
        else:
            process.wait()
        output.seek(0)
        result = output.read().decode("utf-8")
    if process.returncode:
        raise RuntimeError(result)
    metrics = next(json.loads(line.removeprefix("METAXTRACT_SCALE ")) for line in result.splitlines() if line.startswith("METAXTRACT_SCALE "))
    peak_rss = None if usage is None else usage.ru_maxrss * (1 if platform.system() == "Darwin" else 1024)
    if source_digest() != inputs:
        raise RuntimeError("analysis source inputs changed during the measurement")
    metrics.update({"analysis_inputs_sha256": inputs, "source_head_after_measurement": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(), "kind":"synthetic_paged_api_not_file_or_gui_scan", "source_commit": revision, "source_dirty": dirty, "platform":platform.platform(), "rustc":subprocess.check_output(["rustc","--version"],text=True).strip(), "build_profile":"debug", "wall_seconds":time.monotonic()-started, "peak_process_rss_bytes":peak_rss, "rss_scope":"test executable including fixture construction, two case scans and all analyses; declared working budget is not total process RSS", "reference_visual_all_pairs":4100*4099//2})
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(metrics,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    print(json.dumps({"report":str(args.report),"records":metrics["input_records"],"elapsed_ms":metrics["elapsed_ms"],"peak_rss_bytes":peak_rss}))


if __name__ == "__main__":
    main()
