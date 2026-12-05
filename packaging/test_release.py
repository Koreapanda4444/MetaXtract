"""Release gate regressions using small, real package/source archives."""
from __future__ import annotations

import io
import json
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import release
import signing
from verify import digest


class ReleaseGate(unittest.TestCase):
    def fixture(self, directory: Path, *, dirty=False, version='0.3.0', missing_license=False, backend='serial', crlf=False, changed_lock=False):
        targets = ['x86_64-pc-windows-msvc', 'aarch64-apple-darwin', 'x86_64-unknown-linux-gnu']
        lock = Path('Cargo.lock').read_bytes().replace(b'\r\n', b'\n')
        if crlf:
            lock = lock.replace(b'\n', b'\r\n')
        if changed_lock:
            lock = lock.replace(b'checksum = "', b'checksum = "changed-', 1)
        for target in targets:
            source = directory / f'MetaXtract-sources-0.3.0-{target}.tar.gz'
            provenance = {'git_commit': 'a' * 40, 'source_dirty': dirty, 'native_sources': [], 'distribution_sources': []}
            with tarfile.open(source, 'w:gz') as archive:
                entries = {'provenance.json': json.dumps(provenance).encode(),
                           'application/Cargo.toml': b'[workspace.package]\nversion="0.3.0"\n',
                           'application/Cargo.lock': lock,
                           'application/.cargo/config.toml': ('[build]\nrustflags = [\'--cfg\', \'curve25519_dalek_backend="' + backend + '"\']\n').encode()}
                for name, content in entries.items():
                    item = tarfile.TarInfo('MetaXtract-sources/' + name)
                    item.size = len(content)
                    archive.addfile(item, io.BytesIO(content))
            app = directory / target / 'MetaXtract'
            app.mkdir(parents=True)
            entries = {'bin/metaxtract': b'runtime fixture', 'licenses/native/notice.txt': b'native notice',
                       'licenses/rust/notice.txt': b'Rust notice', 'licenses/Cargo.lock': lock,
                       'licenses/third-party.lock.toml': b'locked', 'licenses/dependency-policy.toml': b'policy',
                       'licenses/rust-dependencies.json': b'[]'}
            if missing_license:
                del entries['licenses/rust-dependencies.json']
            for name, content in entries.items():
                path = app / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            manifest = dict(provenance, schema=1, target=target, version=version,
                            executables={'cli': 'bin/metaxtract'}, source_archive=source.name,
                            source_sha256=digest(source), windows_signing='unsigned', macos_signing='ad-hoc',
                            directories=[p.relative_to(app).as_posix() for p in app.rglob('*') if p.is_dir()],
                            files={p.relative_to(app).as_posix(): {'bytes': p.stat().st_size, 'sha256': digest(p)} for p in app.rglob('*') if p.is_file()})
            (app / 'package.json').write_text(json.dumps(manifest))
            if 'windows' in target:
                with zipfile.ZipFile(directory / f'MetaXtract-0.3.0-{target}.zip', 'w') as archive:
                    for p in app.rglob('*'):
                        archive.write(p, p.relative_to(app.parent))
            else:
                with tarfile.open(directory / f'MetaXtract-0.3.0-{target}.tar.gz', 'w:gz') as archive:
                    archive.add(app, 'MetaXtract')
            report = dict(version='0.3.0', target=target, git_commit='a' * 40, windows_signing='unsigned', macos_signing='ad-hoc', notarization='not-notarized')
            (directory / f'MetaXtract-signing-0.3.0-{target}.json').write_text(json.dumps(report))
        for suffix in ('Windows-Setup.exe', 'macOS.dmg', 'x86_64.AppImage', 'amd64.deb'):
            (directory / ('MetaXtract-0.3.0-' + suffix)).write_bytes(b'installer fixture')
        # Runtime trees are outside the downloaded artifact inventory.
        import shutil
        for target in targets:
            shutil.rmtree(directory / target)
        for p in directory.iterdir():
            p.with_name(p.name + '.sha256').write_text(digest(p) + '  ' + p.name + '\n')

    def test_valid_source_and_package_pair_and_wrong_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root)
            assets, reports = release.validate_assets(root, '0.3.0', 'a' * 40)
            self.assertEqual((len(assets), len(reports)), (13, 3))
            with self.assertRaisesRegex(ValueError, 'commit/version'):
                release.validate_assets(root, '0.3.0', 'b' * 40)
            assets[0].write_bytes(b'transport corruption')
            with self.assertRaisesRegex(ValueError, 'checksum'):
                release.validate_assets(root, '0.3.0', 'a' * 40)

    def test_dirty_source_version_and_missing_notices_are_refused(self):
        for options in ({'dirty': True}, {'version': '0.2.0'}, {'missing_license': True}, {'backend': 'avx512'}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.fixture(root, **options)
                with self.assertRaises(ValueError):
                    release.validate_assets(root, '0.3.0', 'a' * 40)

    def test_cross_platform_line_endings_preserve_lock_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root, crlf=True)
            self.assertEqual(len(release.validate_assets(root, '0.3.0', 'a' * 40)[0]), 13)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root, crlf=True, changed_lock=True)
            with self.assertRaisesRegex(ValueError, 'dependency lock differs'):
                release.validate_assets(root, '0.3.0', 'a' * 40)

    def test_optional_credentials_and_redacted_failure(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(signing, 'checked') as command:
            self.assertEqual(signing.windows([Path('app.exe')]), 'unsigned')
            self.assertEqual(signing.notarize(Path('app.dmg'), '-'), 'not-notarized')
            with signing.credentials():
                command.assert_not_called()
        with patch.object(signing.subprocess, 'run', side_effect=OSError('credential-private-value')):
            with self.assertRaises(ValueError) as error:
                signing.checked(['tool', 'credential-private-value'], 'Signing')
            self.assertNotIn('credential-private-value', str(error.exception))

    def test_draft_lookup_by_id_and_download_integrity(self):
        for corrupted in (False, True):
            with self.subTest(corrupted=corrupted), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                payload = root / 'MetaXtract-0.3.0-fixture.zip'
                payload.write_bytes(b'verified distribution')
                metadata = {'tag_name': 'v0.3.0', 'draft': True, 'assets': [
                    {'name': payload.name, 'state': 'uploaded', 'size': payload.stat().st_size,
                     'digest': 'sha256:' + digest(payload)}]}

                def response(*args):
                    responses = {
                        ('release', 'view', 'v0.3.0', '--json', 'databaseId'): {'databaseId': 42},
                        ('api', 'repos/fixture/repo/releases/42'): metadata,
                        ('api', 'repos/fixture/repo/git/ref/tags/v0.3.0'): {'object': {'type': 'commit', 'sha': 'a' * 40}},
                    }
                    self.assertIn(args, responses, 'A draft must not use the published-only tag endpoint')
                    return responses[args]

                def download(command, **_):
                    self.assertEqual(command[:4], ['gh', 'release', 'download', 'v0.3.0'])
                    (Path(command[-1]) / payload.name).write_bytes(b'corrupt' if corrupted else payload.read_bytes())

                with patch.dict(os.environ, {'GITHUB_REPOSITORY': 'fixture/repo'}), patch.object(release, 'gh', side_effect=response), patch.object(release.subprocess, 'run', side_effect=download):
                    if corrupted:
                        with self.assertRaisesRegex(ValueError, 'Downloaded release checksum'):
                            release.verify_remote('v0.3.0', 'a' * 40, [payload], root)
                    else:
                        self.assertTrue(release.verify_remote('v0.3.0', 'a' * 40, [payload], root)['draft'])


if __name__ == '__main__':
    unittest.main()
