# v1.4.29-fix1-beta.1-cm7 — source candidate

VersionCode 383. Base commit 0aa59dac2dac3a586a83d14012750cbe5ff3e21c, canonical v1.4.29-fix1.

## Changes

- Unroot & Reboot: when the retired Shizuku service cannot accept a request, request a normal restart through the user's existing SU manager. Handle outright refusal or unavailable transport, distinguish request dispatch from proof of restart, and restore the button if a restart is not observed.
- Faster installed-app picker: background enumeration, view recycling, bounded icon cache, and locale-stable filtering.
- Explicit KernelSU Next selector, KazeSU package visibility, and lifecycle cleanup of activity listeners.
- Static safety and provenance tests; release inputs and signing identity require independent review.

## Device report evidence

The maintainer supplied before/after-reboot diagnostics from the TECNO CM7, Android 16, current SP09 firmware. The installed stable APK and its three bundled modules matched the documented release digests. The firmware has changed from the older SP07 documentation; matching the kernel release string is not complete compatibility proof. No native code, embedded binaries, kernel module behavior, or handoff scripts were changed.

The rooted snapshot reported a kernel warning; the non-root snapshot could not check it. The device reports were not performance benchmarks and do not certify this beta. No private report contents, personal identifiers or device-specific timing parameters are included in the repository.

## Verification status

The host-side tests exercise only inert fixtures. Android build, actual permission dialogs, reboot behavior, APK signing continuity and on-device stability remain unverified. Preserve the stable release and its exact assets; do not replace it with an untested candidate. This source draft does not constitute a published APK.

Open security risks include privileged caller authentication, the unrestricted privileged command channel, manager signer verification, and authenticated completion status. Root/handoff mechanisms were not redesigned. A reboot may clear live root but does not guarantee complete configuration rollback.
