# AGENTS.md — RebirthRoot-cm7

## Status / canonical baseline

- **Canonical known-good build: `v1.4.29-fix1-cm7` (versionCode 382).**
- Based on `v1.4.29-cm7` (commit `2559b4f` / versionCode 342), which is the last version confirmed by the user to:
  - work with KazeSU,
  - be clean in Duck Detector,
  - not crash banking/protected apps.
- Local canonical worktree: `/home/sppg-wasian/rebirthroot-fix29` (branch `v1.4.29-fix1`).
- Do **not** build new root-manager/kernel-hook experiments on top of v1.4.30–v1.4.68 unless explicitly asked. Those introduced regressions (banking app crashes and/or soft reboot).

## Device

- TECNO Camon 40 Pro 5G (`TECNO-CM7`), Android 16 (API 36)
- Kernel: `6.1.157-android14-11-ga8b0b542991e-ab15601211`
- Root method: CVE-2026-143466 (`pwn_stage-143466-cm7`) + CVE-2026-143204 fallback
- Root manager in use: KazeSU (`com.kazesu.manager`, `v1.0.2` base)
- Zygisk: KazeZygisk built into KazeSU; Vector/LSPosed module installed by user.

## What v1.4.29-fix1 changes over v1.4.29

Only handoff reliability, no kernel/timing/Zygisk changes:

1. **Standalone ksud execution**
   - Preload refreshes `/data/adb/ksud` from the manager's `libksud.so`.
   - `ksudPrelude()` and `buildLateLoadScript()` prefer `/data/adb/ksud` / `/data/adb/ksu/bin/ksud` over executing `/data/app/.../libksud.so`.
   - Fixes intermittent `libksud.so: can't execute: Permission denied` (`REBIRTH_SU_LATE_RC=126`).

2. **Late-load failure handling**
   - If late-load returns 126/127/permission error or the marker times out, retry once with the standalone `ksud`.
   - If late-load still did not complete, **skip SUSFS hardening** instead of hanging on "Applying SUSFS".

3. **SUSFS verification + retry**
   - After auto SUSFS hardening, verifies `susfs status=true` and SELinux Enforcing.
   - Retries hardening once automatically if verification fails; manual Hardening button remains.

## Known-good assets (v1.4.29 / v1.4.29-fix1)

- KazeSU LKM: `android14-6.1_kernelsu.ko`
  - sha256 `5f438825e911cfcde73f82ae6929b15fd254e09f7df002321b30081322919c76`
- BakaSU LKM: `android14-6.1_kernelsu_bakasu.ko`
  - sha256 `d82924f9dc75e3c154c5fed2fed1709e034e84bd462de768e663e6a35e2f5af3`
- SUSFS guard LKM: `android14-6.1_susfs_guard_lkm.ko`
  - sha256 `7f037ec48075ea7fcded375d3e2a239cceed1e83044c98bce0c746d739864931`

Do not replace these with the newer direct-hook LKMs from v1.4.63+.

## Important historical pitfalls (do not repeat)

- **Do not add direct syscall-table wrappers for `faccessat`/`faccessat2`/`fchownat`.**
  - v1.4.63+ did this to keep Big Brother kprobes and Duck timing clean, but valid-arg timing became asymmetric (`faccessat` ~24 ticks vs `fchownat` ~18) and banking apps still crashed.
  - v1.4.29's KazeSU LKM uses allowlist-filtered sucompat behavior and stays Duck-clean without direct wrappers in the app path.
- **Do not modify Big Brother/Vector scopes or disable packages automatically.** Per-app/per-module workarounds were rejected by the user.
- **Vector v2.2 late-load soft reboot:** its `service.sh` uses `--system-server-max-retry=3`, which can call `ctl.restart zygote` when late-load bridge is not ready. v1.4.67 fixed this generically by pinning any module `service.sh` flag `--system-server-max-retry=N` to `0`. This is **not in v1.4.29 baseline**; only add if soft reboot recurs and user approves.
- **Do not run SUSFS hardening when late-load failed.** The screenshot bug was: `libksud.so` execution denied → late-load RC=126 → marker timeout → app still entered SUSFS hardening.
- **Do not execute manager library from `/data/app` via `su` as the primary path.** Use `/data/adb/ksud`.

## Build

Working directory: `/home/sppg-wasian/rebirthroot-fix29`

```sh
cd /home/sppg-wasian/rebirthroot-fix29
TMPDIR=/home/sppg-wasian/tmp \
REBIRTH_VERSION_CODE=382 \
REBIRTH_VERSION_NAME=v1.4.29-fix1-cm7 \
JAVA_HOME=/home/sppg-wasian/.gradle/jdks/eclipse_adoptium-21-amd64-linux.2 \
JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=/home/sppg-wasian/tmp" \
./gradlew :app:assembleRelease --no-daemon
```

Output: `app/build/outputs/apk/release/app-release.apk`

Notes:
- `/tmp/opencode` is a tight tmpfs quota; use `/home/sppg-wasian/tmp` for TMPDIR/Java tmp.
- `local.properties` needs `sdk.dir=/home/sppg-wasian/android-sdk` (untracked; already present in canonical worktree).
- Android SDK build-tools: `/home/sppg-wasian/android-sdk/build-tools/36.0.0/aapt2`
- For future versions, increment versionCode above 382 and use a new versionName; keep v1.4.29 base unless user says otherwise.

## Diagnostics / validation

- User-provided Duck Detector report and RebirthRoot Diagnostics reports arrive as pasted text/files.
- For this device, good signs in reports:
  - KazeSU LKM `kernelsu` loaded, timing anomalies below threshold 7000/10000 (v1.4.29 expected clean).
  - SELinux Enforcing.
  - SUSFS status `true` and guard LKM `susfs_guard_lkm` loaded when using SUSFS mode.
  - No `system_server`/zygote crashes and no `SYSTEM_RESTART` during/after root assign.
  - Banking apps BCA Blu (`com.bcadigital.blu`), BRI BRImo (`id.co.bri.brimo`), Telkomsel (`com.telkomsel.telkomselcm`) launch without crash in `Application.attachBaseContext`.
- If SUSFS patch fails, inspect handoff log for:
  - `REBIRTH_SU_EXEC=...`
  - `REBIRTH_SU_LATE_RC=126` / `can't execute: Permission denied`
  - `late-load marker timeout`
  - `SUSFS verification failed — retrying once`
- Never silently hide a failed late-load or failed SUSFS verification.

## Release / publishing

- GitHub repo: `kilvz/RebirthRoot-cm7`
- Only **latest** GitHub release is kept visible; delete previous release + tag after uploading new assets (user requirement).
- GitHub auth token is local at `/home/sppg-wasian/tmp/new_gh_token.txt` (expires; refresh via device flow if needed).
  - Token is not in this repo; do not commit tokens/secrets.
- `gh` CLI binary: `/tmp/opencode/bin/gh`. If `gh auth` commands hang, set `DBUS_SESSION_BUS_ADDRESS=/nonexistent`.
- Telegram delivery (user previously requested builds sent there):
  - Bot `@wsi777bot`; delivery chat ID was stored in OpenCode session history; do not commit bot token/chat ID.
  - Use Telegram Bot API `sendDocument` with `chat_id` and APK file; user expects the APK delivered there when asked.
- Release assets for v1.4.29-fix1 were prepared at `/home/sppg-wasian/tmp/rel1429fix1/` and include APK + v1.4.29 LKMs + exploit binaries.

## Current worktrees / files

- `/home/sppg-wasian/rebirthroot-fix29` — canonical v1.4.29-fix1 source (commit changes here).
- `/home/sppg-wasian/rebirthroot-build` — older local repo with v1.4.68 work (git branch `fork-main`); do not treat it as canonical.
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29.apk` — original known-good v1.4.29 APK (for comparison/rollback).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix1.apk` — latest fixed build.
- `/home/sppg-wasian/tmp/kaze-up` — KazeSU source fork working tree (`kernel/` LKMs etc.) if kernel modules ever need rebuilding.
- `/home/sppg-wasian/rel1448/` — old v1.4.68 release asset directory; **do not use** its newer LKMs for v1.4.29-fix1.
