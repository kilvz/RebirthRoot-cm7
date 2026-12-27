#!/usr/bin/env python3
"""Hash tracked app assets without loading or executing them.

The inventory is a detection control, not an attestation or approval of the
assets. Only compare against a manifest reviewed independently by a maintainer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ASSET_ROOT = ROOT / 'app' / 'src' / 'main' / 'assets'


def inventory(asset_root: Path) -> dict[str, dict[str, str | int]]:
    if not asset_root.is_dir() or asset_root.is_symlink():
        raise ValueError('asset directory missing or not a real directory')
    result = {}
    for directory, dirs, files in os.walk(asset_root, followlinks=False):
        for name in dirs + files:
            if (Path(directory) / name).is_symlink():
                raise ValueError(f'symlink in assets: {Path(directory) / name}')
        for name in files:
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError(f'non-regular asset: {path}')
            with path.open('rb') as source:
                digest = hashlib.file_digest(source, 'sha256').hexdigest()
            result[path.relative_to(asset_root).as_posix()] = {
                'bytes': path.stat().st_size,
                'sha256': digest,
            }
    return dict(sorted(result.items()))


def compare(actual: dict, expected: dict) -> list[str]:
    if not isinstance(expected, dict):
        raise ValueError('manifest must contain an object of relative asset paths')
    errors = []
    for name, entry in expected.items():
        if (not isinstance(name, str) or name.startswith('/') or '..' in name.split('/')
                or not isinstance(entry, dict) or set(entry) != {'bytes', 'sha256'}
                or type(entry['bytes']) is not int or entry['bytes'] < 0
                or not isinstance(entry['sha256'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', entry['sha256'])):
            raise ValueError(f'invalid manifest entry: {name!r}')
    for name in sorted(actual.keys() - expected.keys()):
        errors.append(f'unexpected asset: {name}')
    for name in sorted(expected.keys() - actual.keys()):
        errors.append(f'missing asset: {name}')
    for name in sorted(actual.keys() & expected.keys()):
        if actual[name] != expected[name]:
            errors.append(f'content mismatch: {name}')
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', type=Path, metavar='MANIFEST',
                        help='fail unless every asset matches an independently reviewed manifest')
    args = parser.parse_args()
    try:
        current = inventory(ASSET_ROOT)
        if args.check is None:
            print(json.dumps(current, indent=2, sort_keys=True))
            return 0
        expected = json.loads(args.check.read_text(encoding='utf-8'))
        errors = compare(current, expected)
        if errors:
            print('\n'.join(errors), file=sys.stderr)
            return 1
        print(f'Verified {len(current)} asset digests; review and signing are separate requirements.')
        return 0
    except (OSError, ValueError) as error:
        print(f'Asset audit failed: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
