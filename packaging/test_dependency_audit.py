"""Ensure the crypto workaround cannot conceal unrelated security findings."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dependency_audit


class DependencyAudit(unittest.TestCase):
    def evaluate(self, findings, warnings=None, backend='serial'):
        report = {'vulnerabilities': {'list': [{'advisory': {'id': value}} for value in findings]}, 'warnings': warnings or {}}
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / 'audit.json'
            argv = ['audit', '--audit-executable', 'audit', '--database', 'database', '--report', str(destination)]
            with patch.object(sys, 'argv', argv), patch.object(dependency_audit.tomllib, 'loads', return_value={'build': {'rustflags': ['--cfg', f'curve25519_dalek_backend="{backend}"']}}), patch.object(dependency_audit.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1, json.dumps(report), '')), patch.object(dependency_audit.subprocess, 'check_output', return_value='a' * 40):
                result = dependency_audit.main()
            return result, json.loads(destination.read_text())

    def test_scoped_workaround_retains_original_finding(self):
        result, report = self.evaluate(['RUSTSEC-2026-0620'])
        self.assertEqual(result, 0)
        self.assertEqual(len(report['vulnerabilities']['list']), 1)
        self.assertIn('RUSTSEC-2026-0620', report['review']['not_affected'])

    def test_unrelated_finding_and_unsoundness_block_distribution(self):
        self.assertEqual(self.evaluate(['RUSTSEC-2026-0620', 'RUSTSEC-2026-0459'])[0], 1)
        self.assertEqual(self.evaluate([], {'unsound': [{'advisory': {'id': 'RUSTSEC-2026-0486'}}]})[0], 1)
        with self.assertRaisesRegex(ValueError, 'mitigation'):
            self.evaluate(['RUSTSEC-2026-0620'], backend='avx512')


if __name__ == '__main__':
    unittest.main()
