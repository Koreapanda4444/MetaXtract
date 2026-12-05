"""Optional platform signing; absent credentials are an explicit distribution state."""
from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def checked(command: list[str], operation: str) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError):
        raise ValueError(operation + " could not complete") from None
    if result.returncode:
        # Signing arguments can contain credential material. Never echo them.
        raise ValueError(operation + ' failed; inspect platform credential configuration')
    return result.stdout.strip()


@contextlib.contextmanager
def credentials():
    variable = 'METAXTRACT_WINDOWS_PFX_BASE64' if os.name == 'nt' else 'METAXTRACT_MACOS_P12_BASE64'
    payload = os.environ.get(variable) if os.name == 'nt' or sys.platform == 'darwin' else None
    if not payload:
        yield
        return
    if len(payload) > 24 * 1024 * 1024:
        raise ValueError('signing credential exceeds the size limit')
    with tempfile.TemporaryDirectory(prefix='metaxtract-signing-') as temporary:
        root = Path(temporary)
        certificate = root / 'identity.p12'
        certificate.write_bytes(base64.b64decode(payload, validate=True))
        certificate.chmod(0o600)
        previous = dict(os.environ)
        if os.name == 'nt':
            os.environ['METAXTRACT_SIGNING_PFX'] = str(certificate)
            os.environ['METAXTRACT_SIGNING_STORE'] = 'MetaXtract-' + os.urandom(8).hex()
            script = "$s=[System.Security.Cryptography.X509Certificates.X509Store]::new($env:METAXTRACT_SIGNING_STORE,'CurrentUser'); $s.Open('ReadWrite'); $s.Close(); $p=if($env:METAXTRACT_WINDOWS_PFX_PASSWORD){ConvertTo-SecureString $env:METAXTRACT_WINDOWS_PFX_PASSWORD -AsPlainText -Force}else{New-Object System.Security.SecureString}; $c=Import-PfxCertificate -FilePath $env:METAXTRACT_SIGNING_PFX -CertStoreLocation ('Cert:\\CurrentUser\\'+$env:METAXTRACT_SIGNING_STORE) -Password $p; ($c | Where-Object { $_.HasPrivateKey } | Select-Object -First 1).Thumbprint"
            try:
                thumbprint = checked(['powershell', '-NoProfile', '-NonInteractive', '-Command', script], 'Windows credential import')
                if not re.fullmatch('[0-9A-Fa-f]{40}', thumbprint):
                    raise ValueError('PFX did not provide one usable signing identity')
                os.environ['METAXTRACT_WINDOWS_THUMBPRINT'] = thumbprint
                yield
            finally:
                try:
                    checked(['powershell', '-NoProfile', '-NonInteractive', '-Command',
                             "$p='Cert:\\CurrentUser\\'+$env:METAXTRACT_SIGNING_STORE; if(Test-Path $p){Get-ChildItem $p | Remove-Item -DeleteKey -Force; Remove-Item $p -Force}"], 'Windows temporary identity cleanup')
                finally:
                    os.environ.clear()
                    os.environ.update(previous)
        else:
            keychain = root / 'temporary.keychain-db'
            password = os.urandom(24).hex()
            checked(['security', 'create-keychain', '-p', password, str(keychain)], 'keychain creation')
            try:
                checked(['security', 'unlock-keychain', '-p', password, str(keychain)], 'keychain unlock')
                checked(['security', 'import', str(certificate), '-k', str(keychain), '-P', os.environ.get('METAXTRACT_MACOS_P12_PASSWORD', ''), '-T', '/usr/bin/codesign'], 'Developer ID import')
                checked(['security', 'set-key-partition-list', '-S', 'apple-tool:,apple:', '-s', '-k', password, str(keychain)], 'keychain signing access')
                identities = checked(['security', 'find-identity', '-v', '-p', 'codesigning', str(keychain)], 'Developer ID identity lookup')
                match = re.search(r'([0-9A-F]{40}) "Developer ID Application:', identities)
                if not match:
                    raise ValueError('configured certificate is not a Developer ID Application identity')
                os.environ['METAXTRACT_MACOS_IDENTITY'] = match[1]
                os.environ['METAXTRACT_MACOS_KEYCHAIN'] = str(keychain)
                yield
            finally:
                checked(['security', 'delete-keychain', str(keychain)], 'temporary keychain cleanup')
                os.environ.clear()
                os.environ.update(previous)


def windows(paths: list[Path]) -> str:
    thumbprint = os.environ.get('METAXTRACT_WINDOWS_THUMBPRINT')
    if not thumbprint:
        return 'unsigned'
    tool = shutil.which('signtool')
    if not tool:
        sdk = Path(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')) / 'Windows Kits/10/bin'
        candidates = sorted(sdk.glob('*/x64/signtool.exe'), reverse=True)
        tool = str(candidates[0]) if candidates else None
    if not tool:
        raise ValueError('configured Authenticode signing requires the Windows SDK signtool')
    for path in paths:
        checked([tool, 'sign', '/sha1', thumbprint, '/s', os.environ['METAXTRACT_SIGNING_STORE'], '/fd', 'SHA256', '/tr', 'https://timestamp.digicert.com', '/td', 'SHA256', str(path)], 'Authenticode signing')
        checked([tool, 'verify', '/pa', '/all', str(path)], 'Authenticode verification')
    return 'authenticode-verified'


def notarize(image: Path, identity: str) -> str:
    profile = os.environ.get('METAXTRACT_NOTARY_PROFILE')
    api_key = os.environ.get('METAXTRACT_NOTARY_KEY_BASE64')
    if not profile and not api_key:
        return 'not-notarized'
    if identity == '-':
        raise ValueError('configured notarization requires a Developer ID identity')
    with tempfile.TemporaryDirectory(prefix='metaxtract-notary-') as temporary:
        if api_key:
            path = Path(temporary) / 'AuthKey.p8'
            path.write_bytes(base64.b64decode(api_key, validate=True))
            path.chmod(0o600)
            key_id = os.environ.get('METAXTRACT_NOTARY_KEY_ID', '')
            issuer = os.environ.get('METAXTRACT_NOTARY_ISSUER', '')
            if not key_id or not issuer:
                raise ValueError('notarization API key ID and issuer are required')
            auth = ['--key', str(path), '--key-id', key_id, '--issuer', issuer]
        else:
            auth = ['--keychain-profile', profile]
        result = json.loads(checked(['xcrun', 'notarytool', 'submit', str(image), *auth, '--wait', '--output-format', 'json'], 'notarization'))
        if result.get('status') != 'Accepted':
            raise ValueError('Apple notarization did not accept this distribution')
        checked(['xcrun', 'stapler', 'staple', str(image)], 'notarization stapling')
        checked(['xcrun', 'stapler', 'validate', str(image)], 'stapled ticket verification')
    return 'notarized-stapled-verified'
