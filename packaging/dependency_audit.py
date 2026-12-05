"""Check the unchanged RustSec snapshot with the distributed crypto backend policy."""
from __future__ import annotations

import argparse
import json
import subprocess
import tomllib
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-executable', type=Path, required=True)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    config = tomllib.loads(Path('.cargo/config.toml').read_text())
    if config.get('build', {}).get('rustflags') != ['--cfg', 'curve25519_dalek_backend="serial"']:
        raise ValueError('The reviewed crypto backend mitigation is absent')
    result = subprocess.run([str(args.audit_executable.resolve()), 'audit', '--db', str(args.database.resolve()),
                             '--no-fetch', '--json'], capture_output=True, text=True, timeout=120)
    if result.returncode not in (0, 1) or not result.stdout:
        raise ValueError('RustSec audit could not produce a report: ' + result.stderr[-2000:])
    report = json.loads(result.stdout)
    if not isinstance(report.get('vulnerabilities', {}).get('list'), list):
        raise ValueError('Unsupported RustSec report')
    revision = subprocess.check_output(['git', '-C', str(args.database), 'rev-parse', 'HEAD'], text=True).strip()
    exceptions = {'RUSTSEC-2026-0620': 'Not affected: .cargo/config.toml forces the serial curve25519 backend; affected AVX-512 code is excluded.'}
    findings = [v['advisory']['id'] for v in report['vulnerabilities']['list']]
    actionable = [v for v in findings if v not in exceptions]
    unsound = [v['advisory']['id'] for v in report.get('warnings', {}).get('unsound', [])]
    report['review'] = {'database_commit': revision, 'not_affected': {v: exceptions[v] for v in findings if v in exceptions},
                        'actionable': actionable, 'unsound': unsound}
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report['review']))
    return int(bool(actionable or unsound))


if __name__ == '__main__':
    raise SystemExit(main())
