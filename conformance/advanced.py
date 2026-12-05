"""Public-CLI regressions for the final advanced-feature acceptance gate."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def corpus(name: str) -> list[dict]:
    return json.loads((ROOT / 'conformance/corpus' / name).read_text(encoding='utf-8'))['cases']


def raw(value: dict):
    kind, data = next(iter(value.items()))
    return data['text'] if kind == 'Text' else data


def facts(result: dict) -> dict:
    return {observation['tag'].get('name'): raw(observation.get('interpreted_value') or observation['raw_value'])
            for record in result['records'] for observation in record['observations']}


def regression(invoke, directory: Path) -> int:
    root = directory / 'advanced-regressions'
    root.mkdir()
    checks = 0
    fixture = next(c for c in corpus('native-c2pa.json')
                   if c.get('verification', {}).get('content_binding') == 'valid_for_supported_asset_ranges')
    original = bytearray(base64.b64decode(fixture['base64']))
    at = 8
    while at < len(original):
        size = int.from_bytes(original[at:at + 4], 'big')
        if original[at + 4:at + 8] == b'IDAT':
            original[at + 8] ^= 1
            original[at + 8 + size:at + 12 + size] = struct.pack('>I', zlib.crc32(original[at + 4:at + 8 + size]))
            break
        at += size + 12
    else:
        raise ValueError('C2PA regression fixture has no PNG pixel stream')
    path = root / 'altered-pixels.png'
    path.write_bytes(original)
    case = root / 'c2pa.mxcase'
    scan = invoke('scan', path, '--case', case)['scan_id']
    result = invoke('analyze', case, scan, '--view', 'c2pa')[0]
    if result['signature_integrity'] != 'valid_for_claim_bytes' or result['assertion_integrity'] != 'valid_referenced_assertion_hashes' or result['content_binding'] == 'valid_for_supported_asset_ranges':
        raise ValueError('pixel tampering was confused with claim/assertion signature integrity')
    checks += 1

    fixture = corpus('native-pdf-crypto.json')[0]
    original = base64.b64decode(fixture['base64'])
    changed, count = re.subn(rb'(/ByteRange\s*\[\s*)0', rb'\g<1>1', original, count=1)
    if count != 1:
        raise ValueError('signed PDF regression lacks a byte-range declaration')
    path = root / 'invalid-range.pdf'
    path.write_bytes(changed)
    found = facts(invoke('inspect', path))
    if found.get('cms_integrity') == 'valid_for_signed_revision' or not str(found.get('certificate_trust', '')).startswith('unknown'):
        raise ValueError('malformed signed byte range incorrectly implied integrity/trust')
    if path.read_bytes() != changed:
        raise ValueError('PDF verification changed the malformed original')
    checks += 1

    fixture = next(c for c in corpus('native-pdf-security.json') if c['name'] == 'pdf-locked-rc4-retains-raw-encryption')
    path = root / 'protected.pdf'
    original = base64.b64decode(fixture['base64'])
    path.write_bytes(original)
    for password, unlocked in [('phase9-private-secret\n', False), ('623\n', True)]:
        result = facts(invoke('inspect', path, '--pdf-password-stdin', input_text=password))
        if ('page_count' in result) != unlocked or path.read_bytes() != original:
            raise ValueError('protected PDF regression lost authentication/source preservation')
        checks += 1

    fixture = next(c for c in corpus('native-sanitize.json') if c['name'] == 'sanitize-rendering-png')
    original = base64.b64decode(fixture['base64'])
    for name, damaged in [('truncated', original[:24]), ('bad-crc', original[:29] + bytes([original[29] ^ 1]) + original[30:])]:
        path = root / (name + '.png')
        output = root / (name + '-output.png')
        path.write_bytes(damaged)
        invoke('sanitize', path, output, code=3)
        if output.exists() or path.read_bytes() != damaged or list(root.glob('.metaxtract-sanitize-*')):
            raise ValueError('failed sanitizer published a file, changed its source or leaked staging files')
        checks += 1
    path = root / 'original.png'
    path.write_bytes(original)
    invoke('sanitize', path, root / 'duplicate-policy.png', '--remove', 'author,author', code=2)
    invoke('sanitize', path, path, code=2)
    if path.read_bytes() != original:
        raise ValueError('sanitizer overwrote source through the same destination')
    checks += 2

    document = root / 'properties.odt'
    body = b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:p>VISIBLE BODY</text:p></office:text></office:body></office:document-content>'
    properties = b'<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta><dc:creator>PRIVATE_AUTHOR</dc:creator><dc:title>RETAINED_TITLE</dc:title></office:meta></office:document-meta>'
    with zipfile.ZipFile(document, 'w') as package:
        package.writestr('mimetype', 'application/vnd.oasis.opendocument.text', compress_type=zipfile.ZIP_STORED)
        package.writestr('content.xml', body, compress_type=zipfile.ZIP_DEFLATED)
        package.writestr('meta.xml', properties, compress_type=zipfile.ZIP_DEFLATED)
    before = hashlib.sha256(document.read_bytes()).hexdigest()
    output = root / 'clean.odt'
    invoke('sanitize', document, output, '--remove', 'author')
    with zipfile.ZipFile(output) as package:
        if package.infolist()[0].filename != 'mimetype' or package.infolist()[0].compress_type != zipfile.ZIP_STORED or package.read('content.xml') != body:
            raise ValueError('ODF sanitizer changed protected body or mimetype ordering')
        if b'PRIVATE_AUTHOR' in package.read('meta.xml') or b'RETAINED_TITLE' not in package.read('meta.xml'):
            raise ValueError('ODF selective property removal differs')
    if hashlib.sha256(document.read_bytes()).hexdigest() != before:
        raise ValueError('ODF sanitizer modified source bytes')
    checks += 1

    tracked = root / 'inventory'
    tracked.mkdir()
    first = tracked / 'first.txt'
    first.write_bytes(b'original')
    case = root / 'inventory.mxcase'
    baseline = invoke('scan', tracked, '--case', case, '--workers', 1)['scan_id']
    first.rename(tracked / 'renamed.txt')
    result = invoke('rescan', tracked, '--case', case, '--workers', 1, '--baseline', baseline)
    if result['incremental']['removed'] != 1 or result['incremental']['added'] != 1:
        raise ValueError('incremental rename was not represented as confirmed add/remove')
    (tracked / 'new.txt').write_bytes(b'new')
    result = invoke('rescan', tracked, '--case', case, '--workers', 1, '--baseline', result['scan_id'], '--include-hidden')
    if result['incremental']['baseline_compatible'] or result['incremental']['added'] or not result['incremental']['unverified']:
        raise ValueError('changed scan policy incorrectly asserted a confirmed addition')
    unrelated = root / 'unrelated'
    unrelated.mkdir()
    invoke('rescan', unrelated, '--case', case, '--baseline', baseline, code=2)
    checks += 3
    return checks
