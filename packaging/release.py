"""Publish a version only after complete CI and distribution verification."""
from __future__ import annotations

import json
import os
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

from verify import check_inventory, check_sources, digest, unpack


def gh(*args: str):
    return json.loads(subprocess.check_output(['gh', *args], text=True))


def validate_assets(directory: Path, version: str, revision: str) -> tuple[list[Path], list[dict]]:
    assets = sorted(p for p in directory.rglob('MetaXtract-*') if p.is_file() and not p.name.endswith('.sha256'))
    if len({p.name for p in assets}) != len(assets):
        raise ValueError('Release asset names are ambiguous')
    for suffix in ('.exe', '.zip', '.dmg', '.AppImage', '.deb'):
        if len([p for p in assets if p.name.endswith(suffix)]) != 1:
            raise ValueError('Exactly one verified desktop format is required: ' + suffix)
    sources = [p for p in assets if p.name.startswith('MetaXtract-sources-')]
    reports = [p for p in assets if p.name.startswith('MetaXtract-signing-')]
    portable = [p for p in assets if p.name.endswith(('.zip', '.tar.gz')) and p not in sources]
    if len(sources) != 3 or len(reports) != 3 or len(portable) != 3 or len(assets) != 13:
        raise ValueError('Three portable packages, source archives and signing reports are required')
    for asset in assets:
        if version not in asset.name or asset.with_name(asset.name + '.sha256').read_text(encoding='ascii').split() != [digest(asset), asset.name]:
            raise ValueError('Verified artifact version/checksum differs: ' + asset.name)
    signing = [json.loads(p.read_text(encoding='utf-8')) for p in reports]
    targets = set()
    for archive in portable:
        with tempfile.TemporaryDirectory(prefix='metaxtract-release-') as temporary:
            root = unpack(archive, Path(temporary))
            manifest = check_inventory(root)
            if manifest.get('version') != version or manifest['git_commit'] != revision or manifest['source_dirty']:
                raise ValueError('Package does not match the clean release commit/version')
            target = manifest['target']
            if target in targets:
                raise ValueError('Repeated package target')
            targets.add(target)
            check_sources(archive, manifest)
            report = next((r for r in signing if r.get('target') == target), {})
            if report.get('git_commit') != revision or report.get('version') != version:
                raise ValueError('Signing report does not match the release')
            for key in ('windows_signing', 'macos_signing'):
                if report.get(key) != manifest[key]:
                    raise ValueError('Signing report and runtime disagree')
            for name in ('Cargo.lock', 'third-party.lock.toml', 'dependency-policy.toml', 'rust-dependencies.json'):
                if not (root / 'licenses' / name).is_file():
                    raise ValueError('Dependency notice/lock missing: ' + name)
            if not list((root / 'licenses/native').rglob('*')) or not list((root / 'licenses/rust').rglob('*')):
                raise ValueError('Dependency license texts missing')
            packaged_lock = (root / 'licenses/Cargo.lock').read_bytes()
            # Windows checkouts retain CRLF. Compare pinned TOML data across
            # platforms, while requiring an exact package/source pair below.
            if tomllib.loads(packaged_lock.decode()) != tomllib.loads(Path('Cargo.lock').read_text()):
                raise ValueError('Packaged dependency lock differs from release source')
            with tarfile.open(archive.parent / manifest['source_archive']) as source:
                with source.extractfile('MetaXtract-sources/application/Cargo.toml') as stream:
                    cargo = tomllib.loads(stream.read().decode())
                with source.extractfile('MetaXtract-sources/application/Cargo.lock') as stream:
                    lock = stream.read()
                with source.extractfile('MetaXtract-sources/application/.cargo/config.toml') as stream:
                    backend = tomllib.loads(stream.read().decode())
                if backend.get('build', {}).get('rustflags') != ['--cfg', 'curve25519_dalek_backend="serial"']:
                    raise ValueError('Corresponding source lacks the reviewed crypto mitigation')
                if cargo['workspace']['package']['version'] != version or lock != packaged_lock:
                    raise ValueError('Corresponding application source version/lock differs')
                with source.extractfile('MetaXtract-sources/provenance.json') as stream:
                    if json.load(stream)['source_dirty']:
                        raise ValueError('Corresponding source is dirty')
    if not any('windows' in t for t in targets) or not any('apple-darwin' in t for t in targets) or not any('linux' in t for t in targets):
        raise ValueError('All three native platform targets are required')
    return assets, signing


def verify_remote(tag: str, revision: str, expected: list[Path], directory: Path) -> dict:
    repository = os.environ['GITHUB_REPOSITORY']
    # The REST tag endpoint only returns published releases. gh resolves draft
    # pending tags through GraphQL, then its database ID works for both states.
    release_id = gh('release', 'view', tag, '--json', 'databaseId')['databaseId']
    release = gh('api', f'repos/{repository}/releases/{release_id}')
    if release['tag_name'] != tag:
        raise ValueError('Remote release version differs')
    remote = {item['name']: item for item in release['assets']}
    if set(remote) != {p.name for p in expected}:
        raise ValueError('Uploaded release asset inventory differs')
    for path in expected:
        item = remote[path.name]
        if item['state'] != 'uploaded' or item['size'] != path.stat().st_size:
            raise ValueError('Uploaded asset is incomplete: ' + path.name)
        # GitHub computes this digest from the uploaded bytes. Download below also
        # verifies the public distribution path rather than trusting local files.
        if item.get('digest') != 'sha256:' + digest(path):
            raise ValueError('Uploaded asset digest differs: ' + path.name)
    ref = gh('api', f'repos/{repository}/git/ref/tags/{tag}')['object']
    if ref['type'] != 'commit' or ref['sha'] != revision:
        raise ValueError('Release tag does not point to the verified commit')
    with tempfile.TemporaryDirectory(dir=directory, prefix='download-verification-') as temporary:
        subprocess.run(['gh', 'release', 'download', tag, '--dir', temporary], check=True)
        for path in expected:
            if digest(Path(temporary) / path.name) != digest(path):
                raise ValueError('Downloaded release checksum differs: ' + path.name)
    return release


def main() -> None:
    version = tomllib.loads(Path('Cargo.toml').read_text())['workspace']['package']['version']
    tag, revision = 'v' + version, os.environ['VERIFIED_SHA']
    repository, run_id = os.environ['GITHUB_REPOSITORY'], os.environ['VERIFIED_RUN']
    run = gh('api', f'repos/{repository}/actions/runs/{run_id}')
    message = subprocess.check_output(['git', 'show', '-s', '--format=%B', 'HEAD'], text=True).strip()
    if message != 'chore(release): publish MetaXtract ' + version:
        raise ValueError('Only the exact versioned publish commit can release')
    if run['head_sha'] != revision or run['conclusion'] != 'success' or run['event'] != 'push' or run['head_branch'] != 'main':
        raise ValueError('Release requires successful push CI at the exact main commit')
    intent = json.loads(Path('packaging/release-intent.json').read_text())
    parent = subprocess.check_output(['git', 'rev-parse', 'HEAD^'], text=True).strip()
    baseline = gh('api', f'repos/{repository}/actions/runs/{intent["validated_run"]}')
    if intent.get('version') != version or intent.get('state') != 'publish' or intent.get('validated_commit') != parent or baseline['head_sha'] != parent or baseline['conclusion'] != 'success' or baseline['event'] != 'push' or baseline['head_branch'] != 'main' or baseline['workflow_id'] != run['workflow_id']:
        raise ValueError('Final preparation commit and CI must be validated before publishing')
    directory = Path('release-assets')
    subprocess.run(['gh', 'run', 'download', run_id, '--pattern', 'Rust-MetaXtract-*', '--dir', str(directory)], check=True)
    assets, signing = validate_assets(directory, version, revision)
    checksums = directory / 'SHA256SUMS'
    checksums.write_text(''.join(digest(p) + '  ' + p.name + '\n' for p in assets), encoding='ascii')
    expected = assets + [p.with_name(p.name + '.sha256') for p in assets] + [checksums]
    body = directory / 'notes.md'
    notes = Path(f'docs/release-{version}.md').read_text(encoding='utf-8').replace('(security-review.md)', f'(https://github.com/{repository}/blob/{revision}/docs/security-review.md)')
    body.write_text(notes + '\n\n'
                    + '\n'.join('`' + r['target'] + '`: Windows=' + r['windows_signing'] + ', macOS=' + r['macos_signing'] + ', notarization=' + r['notarization'] for r in signing)
                    + f'\n\nCommit: `{revision}`\n\nVerified CI: https://github.com/{repository}/actions/runs/{run_id}\n', encoding='utf-8')
    current = gh('api', f'repos/{repository}/git/ref/heads/main')['object']['sha']
    if current != revision:
        raise ValueError('Main changed before release staging')
    ref_check = subprocess.run(['gh', 'api', f'repos/{repository}/git/ref/tags/{tag}'], capture_output=True, text=True)
    if ref_check.returncode == 0:
        ref = json.loads(ref_check.stdout)['object']
        if ref.get('sha') != revision or ref.get('type') != 'commit':
            raise ValueError('Existing version tag points elsewhere')
    else:
        subprocess.run(['gh', 'api', '--method', 'POST', f'repos/{repository}/git/refs', '-f', 'ref=refs/tags/' + tag, '-f', 'sha=' + revision], check=True)
    existing = subprocess.run(['gh', 'release', 'view', tag, '--json', 'isDraft'], capture_output=True, text=True)
    if existing.returncode == 0:
        release = verify_remote(tag, revision, expected, directory)
        if not release['draft']:
            print('Previously published assets verified: ' + release['html_url'])
            return
    else:
        subprocess.run(['gh', 'release', 'create', tag, '--draft', '--target', revision, '--title', 'MetaXtract ' + version, '--notes-file', str(body), *map(str, expected)], check=True)
        verify_remote(tag, revision, expected, directory)
    # The final mutation publishes the already uploaded and downloaded draft.
    current = gh('api', f'repos/{repository}/git/ref/heads/main')['object']['sha']
    if current != revision:
        raise ValueError('Main changed during release validation; draft retained')
    subprocess.run(['gh', 'release', 'edit', tag, '--draft=false', '--latest'], check=True)
    release = verify_remote(tag, revision, expected, directory)
    if release['draft'] or release['prerelease']:
        raise ValueError('Release was not published as stable')
    print('Published and downloaded assets verified: ' + release['html_url'])


if __name__ == '__main__':
    main()
