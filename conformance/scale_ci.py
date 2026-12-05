"""Run the production paged-scan acceptance and retain exact-commit metrics."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    command = [
        "cargo",
        "build",
        "--locked",
        "-p",
        "metaxtract-core",
        "--example",
        "scale",
        "--message-format=json",
    ]
    process = subprocess.Popen(
        command, cwd=ROOT, stdout=subprocess.PIPE, text=True, encoding="utf-8"
    )
    executable = None
    libraries: set[Path] = set()
    assert process.stdout is not None
    for line in process.stdout:
        message = json.loads(line)
        if message["reason"] == "compiler-message":
            print(message["message"].get("rendered", ""), file=sys.stderr, end="")
        if message["reason"] == "build-script-executed":
            for value in message["linked_paths"]:
                directory = Path(value.removeprefix("native="))
                if directory.is_dir():
                    libraries.add(directory.resolve())
        if (
            message["reason"] == "compiler-artifact"
            and message["target"]["name"] == "scale"
            and message.get("executable")
        ):
            executable = Path(message["executable"])
    if process.wait() or executable is None:
        raise RuntimeError("production scale example build failed")
    environment = os.environ.copy()
    loader = (
        "PATH"
        if os.name == "nt"
        else ("DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH")
    )
    environment[loader] = os.pathsep.join(
        [str(path) for path in sorted(libraries)] + [environment.get(loader, "")]
    )
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "conformance/scale.py"),
            "--driver",
            str(executable),
            "--report",
            str(args.report.resolve()),
        ],
        cwd=ROOT,
        env=environment,
        check=True,
        timeout=600,
    )
    report = json.loads(args.report.read_text(encoding="utf-8"))
    if not (
        report.get("complete")
        and report["permission"]["executed"]
        and len(report["steps"]) == 19
        and report["fixture"]["media_kind"] == "valid RIFF PCM WAV silence"
    ):
        raise RuntimeError(
            "scale acceptance or actual permission-denied coverage incomplete"
        )
    report["source_commit"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()
    report["rustc"] = subprocess.check_output(["rustc", "--version"], text=True).strip()
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
