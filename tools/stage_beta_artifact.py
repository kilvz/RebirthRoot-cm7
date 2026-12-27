#!/usr/bin/env python3
"""Verify an independently supplied signed APK before staging a draft release.

No compilation, installation, or execution of Android/native code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

MAX_APK_BYTES = 200 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_provenance(run, artifact, repository, commit, run_id, artifact_id):
    require(run.get("id") == int(run_id), "run ID mismatch")
    require(run.get("conclusion") == "success" and run.get("status") == "completed",
            "trusted build has not completed successfully")
    require(run.get("head_sha") == commit, "run is not for the pinned beta commit")
    require(run.get("head_repository", {}).get("full_name", "").lower() == repository.lower(),
            "build must originate in this repository")
    require(artifact.get("id") == int(artifact_id), "artifact ID mismatch")
    require(artifact.get("expired") is False, "artifact is expired or expiry status is missing")
    source = artifact.get("workflow_run") or {}
    require(source.get("id") == int(run_id) and source.get("head_sha") == commit,
            "artifact must originate in the approved beta run")
    size = artifact.get("size_in_bytes")
    require(type(size) is int and 0 < size <= MAX_APK_BYTES, "artifact size out of bounds")


def extract_reviewed_apk(archive, output, expected_sha):
    require(re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha), "invalid expected SHA-256")
    require(not output.exists(), "output already exists")
    created = False
    try:
        with zipfile.ZipFile(archive) as z:
            entries = z.infolist()
            require(len(entries) == 1, "archive must contain exactly one file")
            entry = entries[0]
            require(entry.filename == "app-release.apk" and not entry.is_dir(),
                    "artifact must contain only app-release.apk at its root")
            kind = stat.S_IFMT(entry.external_attr >> 16)
            require(kind in (0, stat.S_IFREG), "artifact entry must be a regular file")
            require(0 < entry.file_size <= MAX_APK_BYTES, "APK size out of bounds")
            digest = hashlib.sha256()
            count = 0
            with z.open(entry) as source, output.open("xb") as target:
                created = True
                while chunk := source.read(1024 * 1024):
                    count += len(chunk)
                    require(count <= MAX_APK_BYTES, "APK exceeds limit")
                    digest.update(chunk)
                    target.write(chunk)
            require(count == entry.file_size, "APK size mismatch")
            require(digest.hexdigest() == expected_sha.lower(), "APK SHA-256 mismatch")
    except Exception:
        if created:
            output.unlink(missing_ok=True)
        raise


def verify_identity(certs, badging, signer, package, version, version_code):
    found = re.findall(r"^Signer #\d+ certificate SHA-256 digest:\s*([a-fA-F0-9]{64})\s*$",
                       certs, re.MULTILINE)
    require(len(found) == 1 and found[0].lower() == signer.lower(),
            "APK signer differs from the pinned installed stable signer")
    packages = [line for line in badging.splitlines() if line.startswith("package:")]
    require(len(packages) == 1, "missing or ambiguous package metadata")
    fields = dict(re.findall(r"([A-Za-z]+)='([^']*)'", packages[0]))
    require(fields.get("name") == package, "unexpected APK package")
    require(fields.get("versionName") == version, "unexpected APK version name")
    require(fields.get("versionCode") == str(version_code), "unexpected APK version code")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    p = subs.add_parser("provenance")
    for name in ("run", "artifact", "repository", "commit", "run-id", "artifact-id"):
        p.add_argument("--" + name, required=True)
    p = subs.add_parser("extract")
    for name in ("archive", "output", "sha256"):
        p.add_argument("--" + name, required=True)
    p = subs.add_parser("identity")
    for name in ("certs", "badging", "signer", "package", "version", "version-code"):
        p.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        if args.operation == "provenance":
            verify_provenance(
                json.loads(Path(args.run).read_text()),
                json.loads(Path(args.artifact).read_text()),
                args.repository, args.commit, args.run_id, args.artifact_id)
        elif args.operation == "extract":
            extract_reviewed_apk(Path(args.archive), Path(args.output), args.sha256)
        else:
            verify_identity(Path(args.certs).read_text(), Path(args.badging).read_text(),
                            args.signer, args.package, args.version, args.version_code)
    except (ValueError, OSError, zipfile.BadZipFile, RuntimeError) as error:
        parser.exit(1, f"Beta validation failed: {error}\n")
    print("Beta validation passed:", args.operation)


if __name__ == "__main__":
    main()
