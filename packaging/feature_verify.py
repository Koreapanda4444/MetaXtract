"""Installed-runtime acceptance for expanded metadata workflows and v0.4.1 data.

Verification-only Python; no part of this module is a product runtime dependency.
All children use the caller's empty-PATH, private-profile package environment.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tagged_raw(observation: dict, variant: str):
    raw = observation.get("raw_value")
    return raw.get(variant) if isinstance(raw, dict) else None


def tagged_value(observation: dict, variant: str):
    interpreted = observation.get("interpreted_value")
    if isinstance(interpreted, dict) and variant in interpreted:
        return interpreted[variant]
    return tagged_raw(observation, variant)


def desktop_path(env: dict) -> Path:
    base = Path(env["HOME"]) / "Library/Application Support" if sys.platform == "darwin" else Path(env["APPDATA"] if os.name == "nt" else env["XDG_CONFIG_HOME"])
    return base / "MetaXtract/desktop.json"


def legacy_preset() -> dict:
    profile = {"name": "upgrade-fixture", "rules": [], "strip_encoded_payloads": False,
               "omit_unstructured_context": False, "hide_paths": False,
               "omit_digests": False, "omit_filesystem_times": False}
    return {"name": "v0.4.1 retained CSV / 보존", "query": None, "case_id": None,
            "action": 0, "format": 1, "scope": 1, "profile": json.dumps(profile),
            "redact": False, "radius": 100.0}


def assert_preset_preserved(path: Path, expected: dict) -> dict:
    values = json.loads(path.read_text(encoding="utf-8"))
    found = next((p for p in values.get("presets", []) if p.get("name") == expected["name"]), None)
    if found is None or any(found.get(k) != v for k, v in expected.items()):
        raise ValueError("desktop upgrade lost or changed the preexisting export preset")
    # New versions may explicitly write null; it must not activate custom columns.
    if found.get("csv_columns") is not None:
        raise ValueError("legacy desktop preset silently acquired custom CSV columns")
    return values


def prepare_previous(invoke, root: Path, env: dict, evidence: Path, *, gui: bool) -> dict:
    preset = legacy_preset()
    settings = desktop_path(env)
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps({"presets": [preset]}, ensure_ascii=False), encoding="utf-8")
    job = root / "previous-version-batch"
    output = root / "previous-version-copies"
    output.mkdir()
    planned = invoke("sanitize-batch", "create", job, output, evidence)
    if planned["summary"]["pending"] != 1:
        raise ValueError("previous package did not persist its pending batch job")
    return {"preset": preset, "settings": settings, "job": job,
            "options": planned["manifest"]["options"], "source_sha256": sha(evidence),
            "gui_seeded": gui}


def resume_previous(invoke, previous: dict, evidence: Path, *, gui: bool) -> dict:
    opened = invoke("sanitize-batch", "status", previous["job"])
    if opened["summary"]["pending"] != 1:
        raise ValueError("upgrade lost the pending legacy batch item")
    options = opened["manifest"]["options"]
    if any(options.get(key) != value for key, value in previous["options"].items()):
        raise ValueError("upgrade changed stored batch option meanings")
    finished = invoke("sanitize-batch", "resume", previous["job"])
    if finished["summary"]["succeeded"] != 1 or finished["summary"]["failed"] != 0:
        raise ValueError("upgraded application could not resume the legacy batch job")
    if sha(evidence) != previous["source_sha256"]:
        raise ValueError("legacy batch resume changed original evidence")
    return {"pending_batch_reopened": True, "legacy_policy_preserved": True,
            "pending_batch_resumed": True, "gui_seeded": gui}


def load_checker(name: str):
    path = ROOT / "conformance" / (name + ".py")
    spec = importlib.util.spec_from_file_location("metaxtract_installed_" + name, path)
    if spec is None or spec.loader is None:
        raise ValueError("missing installed-workflow verifier: " + name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_configured_csv(path: Path, labels: list[str], records: int) -> list[list[dict]]:
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.reader(stream))
    if not rows or rows[0] != labels or len(rows) != records + 1:
        raise ValueError("configured CSV header or complete row count differs")
    result = []
    for row in rows[1:]:
        if len(row) != len(labels):
            raise ValueError("configured CSV column count differs")
        cells = [json.loads(cell) for cell in row]
        if any(not isinstance(c, dict) or c.get("state") not in {"present", "missing", "null", "conflict", "unresolved", "redacted"} or not isinstance(c.get("values"), list) for c in cells):
            raise ValueError("configured CSV lost its typed state envelope")
        result.append(cells)
    return result


def csv_and_analysis(invoke, root: Path, case: Path, scan: str, records: Path) -> dict:
    record = json.loads(records.read_text(encoding="utf-8").splitlines()[0])
    observation = next((o for o in record["observations"] if isinstance(tagged_value(o, "Text"), dict) and tagged_value(o, "Text").get("text") == "MetaXtract isolated package"), None)
    if observation is None or not observation["tag"].get("name"):
        raise ValueError("installed PNG metadata has no selectable raw software field")
    tag = observation["tag"]
    config = {"version": 1, "columns": [
        {"label": "path", "source": {"kind": "file", "field": "path"}},
        {"label": "size", "source": {"kind": "file", "field": "size_bytes"}},
        {"label": "software", "source": {"kind": "raw", "namespace": tag["namespace"], "name": tag["name"]}},
        {"label": "missing", "source": {"kind": "claim", "key": "fixture.unavailable"}},
    ]}
    columns = root / "installed-columns.json"
    columns.write_text(json.dumps(config), encoding="utf-8")
    output = root / "installed-configured.csv"
    receipt = invoke("export", case, scan, output, "--format", "csv", "--columns", columns)
    cells = read_configured_csv(output, [c["label"] for c in config["columns"]], 1)[0]
    if cells[0]["state"] != "present" or cells[1]["values"] != [{"unsigned_decimal": str(record["source"]["identity"]["size_bytes"])}] or cells[2]["state"] != "present" or cells[3]["state"] != "missing":
        raise ValueError("configured CSV field values/states differ")
    if "MetaXtract isolated package" not in json.dumps(cells[2]):
        raise ValueError("configured raw CSV lost retained metadata")
    if receipt["sha256"] != sha(output) or receipt["records"] != 1 or not receipt["case_integrity_verified"]:
        raise ValueError("configured CSV receipt differs from its bytes")
    before = sha(output)
    invoke("export", case, scan, output, "--format", "csv", "--columns", columns, success=False)
    if sha(output) != before:
        raise ValueError("configured CSV overwrote an existing output")
    profile = legacy_preset()
    profile = json.loads(profile["profile"])
    profile["rules"] = [{"selector": {"RawNamespacePrefix": tag["namespace"]}, "action": "Remove"}]
    profile_path = root / "installed-redaction.json"
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    redacted = root / "installed-redacted.csv"
    invoke("redact", case, scan, redacted, "--format", "csv", "--columns", columns, "--profile", profile_path)
    hidden = read_configured_csv(redacted, [c["label"] for c in config["columns"]], 1)[0]
    if hidden[2]["state"] != "redacted" or "MetaXtract isolated package" in redacted.read_text(encoding="utf-8"):
        raise ValueError("raw CSV reintroduced a redacted value")
    view = invoke("analyze", case, scan, "--view", "timeline", "--offset", 0, "--limit", 1)
    if view.get("format") != "metaxtract.analysis-page.v1" or view.get("summary", {}).get("status") != "Complete":
        raise ValueError("installed independent analysis path did not complete")
    return {"configured_csv": True, "typed_states": True, "raw_redaction": True,
            "no_overwrite": True, "receipt_sha256": receipt["sha256"], "scoped_analysis": True}


def vendor_metadata(invoke, root: Path) -> list[dict]:
    samples = []
    selections = [("canon", "canon-ixus400-actual-jpeg", ".jpg"),
                  ("sony", "sony-DSC-G1-actual-tiff-metadata", ".tiff"),
                  ("fujifilm", "fujifilm-6900zoom-actual-jpeg", ".jpg")]
    for vendor, name, extension in selections:
        corpus = json.loads((ROOT / "conformance/corpus" / ("native-vendor-" + vendor + ".json")).read_text(encoding="utf-8"))
        sample = next(c for c in corpus["cases"] if c["name"] == name)
        path = root / ("installed-" + vendor + extension)
        path.write_bytes(base64.b64decode(sample["base64"], validate=True))
        expected = sample.get("sha256", sample.get("fixture_sha256"))
        if expected is None or sha(path) != expected:
            raise ValueError("installed vendor capture identity differs: " + name)
        result = invoke("inspect", path)
        observations = [o for r in result["records"] for o in r["observations"] if o["provenance"]["parser"]["id"] == "images.metadata"]
        actual = {o["tag"].get("name") for o in observations}
        required = set(sample["fields"])
        if not required.issubset(actual):
            raise ValueError("installed vendor fields are missing: " + name + ": " + str(sorted(required - actual)))
        values = {o["tag"].get("name"): o for o in observations}
        expected_values = {
            "canon": {"image_type": ("Text", "IMG:DIGITAL IXUS 400 JPEG"), "device_model_id": ("Unsigned", 19333120)},
            "sony": {"color_mode": ("Text", "Standard"), "anti_blur_code": ("Unsigned", 2)},
            "fujifilm": {"format_version": ("Text", "0130"), "flash_mode_code": ("Unsigned", 2)},
        }[vendor]
        for field, (variant, expected_value) in expected_values.items():
            value = tagged_value(values[field], variant)
            if variant == "Text" and isinstance(value, dict):
                value = value.get("text")
            if value != expected_value:
                raise ValueError("installed vendor interpreted value differs: " + vendor + "/" + field)
        if not any(o["tag"].get("name") == "maker_note" and isinstance(tagged_raw(o, "Bytes"), list) and tagged_raw(o, "Bytes") for o in observations):
            raise ValueError("installed vendor extraction lost original MakerNote bytes: " + name)
        if sha(path) != expected:
            raise ValueError("installed vendor extraction changed its capture")
        samples.append({"vendor": vendor, "capture": name, "sha256": expected,
                        "fields": sorted(required), "scope": sample.get("scope", "actual JPEG camera sample")})
    return samples


def payload_present(result: dict, key: str, expected: str) -> bool:
    for record in result.get("records", []):
        for observation in record.get("observations", []):
            if observation["tag"].get("name") == key:
                raw = tagged_raw(observation, "Bytes")
                if isinstance(raw, list) and hashlib.sha256(bytes(raw)).hexdigest() == expected:
                    return True
    return False


def protected_inputs(invoke, root: Path) -> dict:
    corpus = json.loads((ROOT / "conformance/corpus/protected-input-samples.json").read_text(encoding="utf-8"))
    checks = []
    for sample in corpus["cases"]:
        path = root / (sample["name"] + (".zip" if sample["name"].startswith("zip-") else ".ole"))
        path.write_bytes(base64.b64decode(sample["base64"], validate=True))
        if sha(path) != sample["sha256"]:
            raise ValueError("protected fixture checksum differs")
        unlocked = invoke("inspect", path, "--input-password-stdin", input_text=sample["password"] + "\n")
        if not payload_present(unlocked, sample["payload_key"], sample["payload_sha256"]):
            raise ValueError("installed password supplied input did not recover verified plaintext: " + sample["name"])
        wrong = invoke("inspect", path, "--input-password-stdin", input_text="never-persist-installed-wrong-secret\n", code=(0, 5))
        if payload_present(wrong, sample["payload_key"], sample["payload_sha256"]):
            raise ValueError("wrong password published protected payload: " + sample["name"])
        wrong_roots = [r for r in wrong.get("records", []) if not r["source"]["path"]["nested"]]
        if not wrong_roots or any(r["status"] == "Complete" for r in wrong_roots):
            raise ValueError("wrong password was displayed as complete: " + sample["name"])
        missing = invoke("inspect", path, code=(0, 5))
        if sample["password"] and payload_present(missing, sample["payload_key"], sample["payload_sha256"]):
            raise ValueError("previous input secret leaked to the next inspection")
        if sha(path) != sample["sha256"]:
            raise ValueError("protected inspection changed its source")
        checks.append({"name": sample["name"], "source_sha256": sample["sha256"],
                       "verified_plaintext_sha256": sample["payload_sha256"],
                       "correct": True, "wrong_refused": True, "no_secret_inheritance": True})
    if len(checks) < 35:
        raise ValueError("installed protected-input success matrix is incomplete")
    refusals = []
    for sample in corpus.get("failure_cases", []):
        path = root / (sample["name"] + ".ole")
        path.write_bytes(base64.b64decode(sample["base64"], validate=True))
        before = sha(path)
        result = invoke("inspect", path, "--input-password-stdin", input_text=sample["password"] + "\n", code=(0, 5, 6))
        states = json.dumps(result)
        if sample["error"] not in states and "cryptographic work limit" not in states.lower():
            raise ValueError("over-budget KDF lost its explicit work-limit state: " + sample["name"])
        if any(o["tag"].get("name") == "decrypted_package_payload" for r in result.get("records", []) for o in r["observations"]):
            raise ValueError("over-budget KDF published a plaintext payload")
        if sha(path) != before:
            raise ValueError("over-budget KDF changed source bytes")
        refusals.append({"name": sample["name"], "expected": sample["error"], "no_plaintext_payload": True})
    if len(refusals) < 6:
        raise ValueError("installed protected-input KDF-limit matrix is incomplete")
    return {"cases": checks, "checks": len(checks) * 3, "kdf_limit_refusals": refusals,
            "secret_transport": "explicit stdin; neither arguments nor environment; output checked for secret"}


def mail_metadata(invoke, root: Path) -> dict:
    corpus = json.loads((ROOT / "conformance/corpus/native-msg-mbox.json").read_text(encoding="utf-8"))
    results = []
    selections = [("poi-simple-msg", ".msg", {"test message"}),
                  ("mboxrd-quoted-from-two-messages", ".mboxrd", {"First", "Second"})]
    for name, extension, expected in selections:
        sample = next(c for c in corpus["cases"] if c["name"] == name)
        source = root / ("installed-" + name + extension)
        source.write_bytes(base64.b64decode(sample["base64"], validate=True))
        before = sha(source)
        result = invoke("inspect", source)
        observations = [o for r in result["records"] for o in r["observations"]]
        subjects = set()
        for observation in observations:
            text = tagged_value(observation, "Text")
            if observation["tag"].get("name") == "header.subject" and isinstance(text, dict):
                subjects.add(text["text"])
        if not expected.issubset(subjects):
            raise ValueError("installed mail subjects differ: " + name)
        if extension == ".mboxrd":
            bodies = {tagged_value(o, "Text").get("text") for o in observations if o["tag"].get("name") == "body_text" and isinstance(tagged_value(o, "Text"), dict)}
            if not {"From body\n>From quoted\n\n", "End\n"}.issubset(bodies):
                raise ValueError("installed MBOX dequoting or boundaries differ")
            if sum(bool(r["source"]["path"]["nested"]) for r in result["records"]) < 2:
                raise ValueError("installed MBOX messages have no virtual identities")
        if sha(source) != before:
            raise ValueError("installed mail extraction changed source bytes")
        results.append({"name": name, "sha256": before, "subjects": sorted(expected),
                        "scope": "actual Apache POI MSG" if extension == ".msg" else "independent synthetic mboxrd quoting/boundaries"})
    return {"samples": results, "source_preserved": True}


def regression(invoke, root: Path, app: Path, env: dict, manifest: dict, case: Path, scan: str, records: Path, *, require_heif_decoder: bool = False) -> dict:
    result = {"csv_and_analysis": csv_and_analysis(invoke, root, case, scan, records)}
    result["vendor_metadata"] = vendor_metadata(invoke, root)
    result["protected_inputs"] = protected_inputs(invoke, root)
    result["protected_session"] = load_checker("protected_session").run(app / manifest["executables"]["cli"], env=env)
    if result["protected_session"]["checks"] < 10:
        raise ValueError("installed session-secret persistence/scope coverage is incomplete")
    result["mail_metadata"] = mail_metadata(invoke, root)
    result["selective_images"] = {"checks": load_checker("image_selective").regression(invoke, root)}
    heif = load_checker("heif_sanitize").regression(app / manifest["executables"]["cli"], require_heif_decoder, env=env)
    if heif["copies"] != 24 or heif["refusals"] != 12:
        raise ValueError("installed HEIC/AVIF workflow coverage is incomplete")
    result["heic_avif"] = heif
    result["environment"] = "isolated profile; empty PATH; bundled worker and libraries"
    return result
