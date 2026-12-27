#!/usr/bin/env python3
"""Fail closed when release prerequisites have not been reviewed.

Invoke with ``python3 -m tools.check_release`` from the repository root.
This script never runs or builds Android/native payloads, and never reads the
contents of signing credentials. Manage those separately in a trusted builder.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys

from tools.audit_assets import ASSET_ROOT, ROOT, compare, inventory
import json


def check(root: Path, environ: dict[str, str]) -> list[str]:
    errors = []
    wrapper = root / 'gradle' / 'wrapper' / 'gradle-wrapper.properties'
    try:
        if not re.search(r'^distributionSha256Sum=[0-9a-fA-F]{64}\s*$',
                         wrapper.read_text(encoding='utf-8'), re.MULTILINE):
            errors.append('Gradle distribution checksum is missing or invalid; obtain it from the official distribution publisher.')
    except OSError:
        errors.append('Gradle wrapper configuration is missing.')
    manifest = root / 'release-assets.sha256.json'
    try:
        expected = json.loads(manifest.read_text(encoding='utf-8'))
        errors.extend(compare(inventory(root / ASSET_ROOT.relative_to(ROOT)), expected))
    except (OSError, ValueError) as error:
        errors.append(f'Independently reviewed asset digest manifest required: {error}')
    for name in ('REBIRTH_RELEASE_KEYSTORE', 'REBIRTH_RELEASE_STORE_PASSWORD',
                 'REBIRTH_RELEASE_KEY_ALIAS', 'REBIRTH_RELEASE_KEY_PASSWORD',
                 'REBIRTH_VERSION_CODE', 'REBIRTH_VERSION_NAME'):
        if not environ.get(name, '').strip():
            errors.append(f'Missing required release variable: {name}')
    version = environ.get('REBIRTH_VERSION_CODE', '')
    if version and (not re.fullmatch(r'[1-9][0-9]*', version) or int(version) > 2100000000):
        errors.append('REBIRTH_VERSION_CODE must be a positive Android version code.')
    return errors


def main() -> int:
    errors = check(ROOT, dict(os.environ))
    if errors:
        print('Release blocked:', file=sys.stderr)
        for error in errors:
            print(f'- {error}', file=sys.stderr)
        return 1
    print('Release prerequisites present (not a security approval).')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
