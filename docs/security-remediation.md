# Security remediation record

Baseline: main at e18cf17123c82c5b800d2cae96b086d98493d373, reviewed 2026-12-27.

## Scope

This change preserves the existing rooting engines, their bundled binaries, and the manager handoff. It is a defensive review, not a claim that those mechanisms are safe or a validation of exploit efficacy. No native payload was run in review.

## Release prerequisites

The latest release observed at audit was v1.4.29-fix1-cm7 (versionCode 382), tagged at the same source commit whose README claimed v1.4.44-cm7 (357). One published BakaSU module is 571848 bytes while the tracked asset is 565784 bytes. These different sizes prove the files differ. Do not move the historical tag to disguise this discrepancy.

A future maintainer-reviewed release requires:
- Matching source revision, release metadata and exact artifact hashes; preserve a record of how each binary was obtained and reviewed.
- A Gradle distribution SHA-256 obtained independently from the official publisher (not guessed or generated from an untrusted download).
- Independent review of the packaged binary inventory, stored as `release-assets.sha256.json`. `python3 tools/audit_assets.py` prints the observed inventory for comparison, and `python3 tools/audit_assets.py --check release-assets.sha256.json` checks exact files and contents. Generating a manifest from the tree is not independent verification.
- An owner-controlled dedicated signing certificate and explicit version metadata. Keep signing credentials outside the repository. Names required by the gate: `REBIRTH_RELEASE_KEYSTORE`, `REBIRTH_RELEASE_STORE_PASSWORD`, `REBIRTH_RELEASE_KEY_ALIAS`, `REBIRTH_RELEASE_KEY_PASSWORD`, `REBIRTH_VERSION_CODE`, `REBIRTH_VERSION_NAME`. Verify certificate continuity before distributing an update.
- Resolve open critical runtime risks and licensing before public distribution.

The release gate fails closed if metadata, digest review or signing prerequisites are absent. Static CI runs inert tests and hashes bytes; it never executes or compiles the native payloads or publishes releases. Passing CI is not a security approval.

## Open risks and owner decisions

- C01: The unrestricted privileged local command channel remains a critical issue. Loopback binding does not authenticate a caller. A reviewed, least-privilege design and device tests are needed; current rooting behavior was not removed or replaced.
- C02: Automatic selection by untrusted app label has been removed; renamed managers require explicit selection. Manager selection is not signer verification. Explicit package selection is not proof of authenticity. Known, independently verified signer identities must be established before granting privileged trust.
- H01: Caller authorization at the privileged Binder boundary requires testing with the actual Shizuku service identity.
- H02: Exact destination and marker allowlists, bounded transfer sizes and canonical path checks reduce accidental traversal but require deployment validation and stronger directory/descriptor containment against concurrent modification.
- H03: Untrusted operation completion markers need a protected source of truth.
- M01–M02: Process output, cancellation and bounded log transport need separate review and state/lifecycle tests; do not equate transport failure with a successful privileged operation.
- M03: Activity destruction now detaches its own engine listener and clears UI ticker callbacks. Full controller refactoring still needs hardware regression tests.
- M04: Reboot is not a complete rollback. The owner should document and test recovery of persistent configuration without assuming all files are safe to delete.
- L02: The rights holder must verify upstream licenses and adopt a valid license; no license has been invented here.
- Repository settings: owner should require review and successful static checks on main, protect release tags, enable private vulnerability reporting, and review dependency updates. Branch settings and historical releases have not been changed by this PR.
