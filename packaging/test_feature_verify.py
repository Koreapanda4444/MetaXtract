"""Negative controls for installed-workflow receipts, preset preservation and CSV cells."""
from __future__ import annotations

import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import feature_verify as f


class FeatureVerification(unittest.TestCase):
    def test_legacy_presets_cannot_be_reset_or_silently_migrated_to_custom_columns(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "desktop.json"
            preset = f.legacy_preset()
            for changed in [None, dict(preset, format=0), dict(preset, csv_columns={"version": 1, "columns": []})]:
                path.write_text(json.dumps({"presets": [] if changed is None else [changed]}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    f.assert_preset_preserved(path, preset)
            path.write_text(json.dumps({"presets": [dict(preset, csv_columns=None)]}), encoding="utf-8")
            self.assertEqual(f.assert_preset_preserved(path, preset)["presets"][0]["name"], preset["name"])

    def test_real_csv_reader_checks_quoted_unicode_cells_all_rows_and_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "metadata.csv"
            cell = {"state": "present", "values": ["=SUM(1,2),한글\n\"quote\""]}
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(["name"])
                writer.writerow([json.dumps(cell, ensure_ascii=False)])
            self.assertEqual(f.read_configured_csv(path, ["name"], 1), [[cell]])
            with self.assertRaises(ValueError):
                f.read_configured_csv(path, ["name"], 2)
            with self.assertRaises(ValueError):
                f.read_configured_csv(path, ["different"], 1)
            path.write_text('name\n"{""state"":""unknown"",""values"":[]}"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                f.read_configured_csv(path, ["name"], 1)

    def test_payload_verification_requires_exact_original_bytes_and_handles_missing_null(self):
        payload = b"Known independent plaintext"
        digest = hashlib.sha256(payload).hexdigest()
        sample = {"records": [{"observations": [{"tag": {"name": "member_payload"}, "raw_value": {"Bytes": list(payload)}}]}]}
        self.assertTrue(f.payload_present(sample, "member_payload", digest))
        self.assertFalse(f.payload_present(sample, "member_payload", "0" * 64))
        self.assertFalse(f.payload_present(sample, "decrypted_package_payload", digest))
        sample["records"][0]["observations"][0]["raw_value"] = "Null"
        self.assertFalse(f.payload_present(sample, "member_payload", digest))

    def test_batch_upgrade_rejects_reinterpreted_options_before_execution(self):
        previous = {"job": Path("job"), "options": {"sanitize_property_mask": 63}, "source_sha256": "unused"}
        def changed(*args):
            self.assertEqual(args[:2], ("sanitize-batch", "status"))
            return {"summary": {"pending": 1}, "manifest": {"options": {"sanitize_property_mask": 1}}}
        with self.assertRaisesRegex(ValueError, "option meanings"):
            f.resume_previous(changed, previous, Path("unused"), gui=False)


if __name__ == "__main__":
    unittest.main()
