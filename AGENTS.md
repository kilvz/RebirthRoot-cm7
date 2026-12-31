# AGENTS.md — RebirthRoot-cm7

## CRITICAL — DO NOT CHANGE (v1.4.29-fix1 stability + stealth invariants)

The user confirmed **v1.4.29-fix1** was working perfectly (clean in Duck Detector, no banking-app root detection, no soft reboots). v1.4.29-fix9 restores its exact handoff/stealth behavior. **Every future update MUST preserve these invariants.** Do not change them without explicit user request and on-device validation:

- **Hide mode must stay SUSFS by default.**
  - `hardening_mode` defaults/resets to `susfs`, not `manual`.
  - Never migrate existing installs to manual SELinux-label hide.
  - Never clear, disable, or unload the SUSFS guard LKM or `sus_paths` before late-load/hardening.
  - Auto hardening must load the bundled SUSFS guard LKM and add `sus_path /data/system/kazezygisk`.
- **Keep the proven fix1 CM7 exploit binary.**
  - `app/src/main/assets/profiles/cm7-16.3.0.165/pwn_stage_143466` must stay sha256 `662e9c0cda269f0d3d96febd74b864a033d5c02820a3f5dacebd1ceba58ab76f`.
  - Do not replace it with the fix6 socket-holder/pid-marker binary (`f630e177...`).
- **Do not add a socket holder.**
  - No `socket_holder` / `rb_sock_holder` install, auto-move, `pwn_stage.pid`, or leftover files in `/data/local/tmp/rebirthroot/`.
- **Do not add background root probing.**
  - No repeated app-side `su`/`ksud` execution in the 2.5 s root-probe ticker (stealth/preview detection loops caused banking detection risk and overhead).
- **Do not force-restart the KazeSU manager automatically.**
  - RebirthRoot must not issue its own `am force-stop` / `am start` of `com.kazesu.manager*` during handoff, hardening, or late-load.
  - Manual repair buttons are allowed, but must only run when the user taps them.
  - v2.0.5 exception (explicit user request): KazeSU's own late-load `am` calls are routed through a PATH-delayed wrapper so its automatic manager `am start` waits for KazeZygisk's zygote/system_server rearm attach to settle before running. This adds no RebirthRoot manager start/restart.
- **Do not edit module files.**
  - Never rewrite `/data/adb/modules/*/service.sh` or `--system-server-max-retry`.
  - If `service.sh.rebirth-orig` exists from an older build, restore it and delete the backup.
- **Do not modify module scopes/packages or add per-app/per-module workarounds.**
- **Keep known-good LKM hashes unchanged** (KazeSU `5f4388...`, BakaSU `d82924...`, guard `7f037e...`), and keep v1.4.29's handoff path (standalone `/data/adb/ksud` late-load + SUSFS verification/retry).
- **Do not add direct syscall-table wrappers** for `faccessat`/`faccessat2`/`fchownat`.
- **Manual-only additions allowed:** Repair KazeZygisk button, Repair KazeSU manager button, beta reboot-request fix. None may alter normal handoff/hardening behavior.


## Status / canonical baseline

- **Canonical known-good CM7 build: `v2.0.1` (versionCode 394, based on v1.4.29-fix12 + fix1 stealth/handoff).**
- **Current build: `v2.0.16` (versionCode 409) — faster handoff (adaptive late-load marker, combined SUSFS verify, skip redundant zygisk ensure):**
  - Restores KazeZygisk v1.4.29 defaults (removed forced `anonymous_memory=1` / `custom_linker=1` overrides) so a normal reboot + handoff uses late injection and banking apps open.
  - `amwait` now suppresses `ksud late-load`'s `am start com.kazesu.manager` entirely (no manager auto-launch/rearm race); `am force-stop` still passes through. The explicit **Repair KazeSU manager** button still restarts the manager.
  - SUSFS `sus_path` now also hides `/data/adb`, `/data/local/tmp/rebirthroot`, and `/data/local/tmp/ROOTED_FLAG` from non-allowlisted apps (auto-hardening + boot persistence).
  - **UI/button fixes**: **Repair KazeZygisk** now preserves an already-active late injection and, when KazeZygisk is not active, runs `kazezygisk on` late attach only (no forced `rearm`); label updated to `Repair KazeZygisk (late attach)`. **Disable ADB** also clears `development_settings_enabled`; **Enable ADB** sets it; handoff progress text no longer claims to open the manager.
  - **CI signing**: `.github/workflows/build-apk.yml` decodes `REBIRTH_KEYSTORE_BASE64` from GitHub Secrets into `$RUNNER_TEMP`, passes `REBIRTH_KEYSTORE_FILE`/`REBIRTH_KEYSTORE_PASSWORD`/`REBIRTH_KEY_ALIAS`/`REBIRTH_KEY_PASSWORD` to Gradle, verifies the APK signer SHA-256 equals `9c3a319264d04ef507b754e2a4d8322acd6ed3c5945467a8c7aad5a1b5ac4cea`, uploads only APK+`.sha256`, and deletes temp signing material in `always()`. Gradle fails CI release builds if signing secrets are missing.
  - **Do not soft-reboot while KazeZygisk is enabled** — that flips to spawn injection, which banking RASP detects. If KazeZygisk is not running after a handoff, use `su -c '/data/adb/ksud kazezygisk on'` (late attach) or the **Repair KazeZygisk** button, never a soft reboot.
- Previous build: `v2.0.9` (versionCode 402) fixed the bank-like `ksud debug mark unmark` command and added ADB/mount/package/KazeZygisk/Vector diagnostics plus the 2 s amwait settle.
- Previous build: `v2.0.8` (versionCode 401) added `--unmark-ksud` bank-like timing, non-allowlisted path probe, current Vector process check, and amwait polling.
- Previous build: `v2.0.7` (versionCode 400) fixed Repair KazeZygisk to restore SUSFS, added `amwait` marker check, enforced `/data/local/tmp/rebirthroot` `2000:2000 0700`, made `librootdiag.so` Duck-exact with `--as-uid` timing, and fixed feature/`getprop`/maps/root-timing parsing plus SUSFS/label/kernel/Vector diagnostics.
- Previous build: `v2.0.6` (versionCode 399) added the read-only "Diagnose banking compatibility" button: app-context Duck timing (native `librootdiag.so`), app-visible root path/stat/open errno scan, maps/mounts/props/packages, SELinux/KazeSU features, KazeZygisk config/status, amwait log, and bank crash log; report copied to clipboard and saved as `RebirthRoot-banking-diag.txt`.
- Previous build: `v2.0.5` (versionCode 398) fixed the KazeSU late-load manager-launch vs KazeZygisk rearm race (delays only KazeSU's own `am start` with a PATH wrapper until `fully_active:true` and no attach tracer), and sets KazeZygisk `anonymous_memory=1` + `custom_linker=1` before late-load for banking-app `/proc/self/maps` compatibility. CM7/X6880 LKM, exploit, SUSFS, and Vector assets are unchanged.
- Based on `v1.4.29-cm7` (commit `2559b4f` / versionCode 342), which is the last version confirmed by the user to:
  - work with KazeSU,
  - be clean in Duck Detector,
  - not crash banking/protected apps.
- Local canonical worktree: `/home/sppg-wasian/rebirthroot-fix29` (branch `v1.4.29-fix1`).
- Do **not** build new root-manager/kernel-hook experiments on top of v1.4.30–v1.4.68 unless explicitly asked. Those introduced regressions (banking app crashes and/or soft reboot).

## Device

- TECNO Camon 40 Pro 5G (`TECNO-CM7`), Android 16 (API 36), kernel `6.1.157-android14-11-ga8b0b542991e-ab15601211`
- Infinix Hot 50 Pro+ X6880 (`Infinix-X6880`), Android 15 (API 35), kernel `5.10.246-android12-9-00016-g101c234ed89f-ab15260231`
- Root method: CVE-2026-143466 (`pwn_stage-143466-cm7`) + CVE-2026-143204 fallback
- Root manager in use: KazeSU (`com.kazesu.manager`, `v1.0.2` base)
- Zygisk: KazeZygisk built into KazeSU; Vector/LSPosed module installed by user.

## What v1.4.29-fix1..fix8 change over v1.4.29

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

4. **Wait for KazeZygisk/Vector attach before hardening (fix2)**
   - Before auto hardening, waits for `kazezygisk status` `"fully_active":true` and no `kazezygisk-ptrace ... trace` attach processes (plus 1 s recheck + 1.5 s settle).
   - Prevents reloading SUSFS guard/relabelling `/data/system/kazezygisk` before KazeZygisk/Vector finishes late injection (fixes Vector not launching after fix1 made hardening immediate).

5. **KazeSU-only Repair KazeZygisk button (fix3)**
   - Shown only when the selected/detected manager is KazeSU.
   - Runs guard clear, quarantine clear, verify, `kazezygisk on`, `kazezygisk rearm`, waits for fully_active + no attach tracers, then prints status/info.

6. **Avoid hiding `/data/system/kazezygisk` before KazeZygisk/Vector loads (fix4)**
   - Default KazeSU hide mode is now manual SELinux-label (`keystore_data_file:s0`) with one-time migration; SUSFS remains selectable.
   - Preload clears/unloads any stale SUSFS guard + `sus_paths` before late-load/bootstrap.
   - Vector diagnosis showed first rearm failed with `dlopen failed: /data/system/kazezygisk/lib64/libkazezygisk.so not found`; SUSFS `sus_path` was hiding the workdir from zygote/system_server before injection, leaving Vector unloaded. Manual label hides from untrusted apps without blocking zygote/system_server.

7. **Repair KazeZygisk enhanced (fix5)**
   - Before rearm it disables/clears SUSFS `sus_paths`, unloads the guard LKM, temporarily labels `/data/system/kazezygisk` `system_file` so zygote/system_server can dlopen `libkazezygisk.so`, then restores `keystore_data_file` after success.
   - Prints recent `zygisk-core64` hook lines and reports `KAZEZYGISK_HOOK_PLT_FAILURE_DETECTED` if `HookContext::hook_plt failed` appears.

8. **Reboot button fix (fix6, ported from beta branch commit `d718638`)**
   - `EngineManager.rebootDevice(callback)` runs reboot off the UI thread with a single in-flight guard and `RebootOutcome` (REQUESTED/REJECTED/UNCONFIRMED/UNAVAILABLE); falls back to `/system/bin/su -M -c /system/bin/reboot`, then `/system/bin/su -c /system/bin/reboot` when Shizuku was retired.
   - `RebirthUserService.rebootDevice()` returns the real exit status instead of always true.
   - UI bounds the wait with 35 s / 12 s watchdog, restores the Unroot & Reboot button when restart is not observed, and shows a dialog if the request is denied/unavailable.
   - Activity listeners/callbacks are cleaned up in `onDestroy()`.

9. **Upstream root keep / socket holder (fix6, ported from v1.4.38 / upstream `374a18f`)**
   - New "Keep root alive" card and `socket_holder` asset: duplicates trigger-socket FDs into a uid 0 `rb_sock_holder` process before handoff retires Shizuku, preventing panic if Shizuku stops or USB debugging is disabled.
   - CM7 `profiles/cm7-16.3.0.165/pwn_stage_143466` updated to `f630e177...` so the exploit writes `/data/local/tmp/rebirthroot/pwn_stage.pid`; source patch in `exploit-143466/uar_143466_lpe.c` and `exploit/socket_holder.c`.
   - Stale `socket_holder.active`, `socket_holder.error`, and `pwn_stage.pid` markers are cleared when starting a new exploit.

10. **Root unassigned after reboot detection (fix6)**
   - Persists boot wall-clock identity (`last_boot_wall`) and clears rootConfirmed/rootSticky/suRootAvailable/handoff state on a new boot.
   - Root probe clears a sticky root session when no live root transport answers outside active exploit/handoff, resets cached EngineManager KSU/holder state, and allows Assign root again once a fresh root session exists.

11. **KazeSU stealth/preview-mode detection + repair (fix7)**
   - KazeSU stealth (`/data/adb/ksu/stealth=1`) hides `KSU_GET_INFO_FLAG_MANAGER` from the KazeSU app itself, making it show "Not installed" / preview mode while root works. It persists across sessions and late-load restarts the manager before hardening disables stealth, so the manager can cache `isManager=false` even after stealth is turned off.
   - Handoff disables KazeSU stealth immediately after module load (`buildModuleLoadScript`) and before/after late-load manager restart (`buildLateLoadScript`); manual/SUSFS hardening restarts the KazeSU manager if it disabled stealth.
   - Root probe now detects stealth enabled (`ksud stealth status` or file) OR a manager process started before stealth was disabled (stale preview). Handoff card/step card show **KazeSU cannot see its kernel** / **Preview mode** instead of **Root assigned**, and expose a KazeSU-only **Repair KazeSU manager (disable stealth + restart)** button that runs `ksud stealth disable`, verifies/forces the file to `0`, keeps `selinux_hide`, force-stops and reopens `com.kazesu.manager.ui.MainActivity`.

12. **Late-load soft reboot guard (fix8)**
   - Root cause recurrence: module `service.sh` scripts run during late-load and can call `ctl.restart zygote` when a Zygisk daemon's bridge handshake is not ready (e.g., Vector `--system-server-max-retry=3`), soft-rebooting Android just as KazeSU opens.
   - `buildPreloadKernelsuScript` now generically scans `/data/adb/modules/*/service.sh` before late-load and rewrites `--system-server-max-retry=[1-9]` to `--system-server-max-retry=0`, keeping one `service.sh.rebirth-orig` backup. Logs `LATE_RESTART_GUARD_PATCHED=<file>`. Idempotent and not app-specific.

13. **fix9 rollback / recovery (canonical)**
   - fix4–fix8 caused on-device regressions: soft reboots after KazeSU handoff and banking-app root detection. fix9 restores the exact **v1.4.29-fix1** handoff/stealth path:
     - SUSFS default hide mode (guard LKM + `sus_path /data/system/kazezygisk`), no manual-mode default/preload clearing
     - proven fix1 CM7 `pwn_stage_143466` binary (no socket holder, no pid marker)
     - no fix2 KazeZygisk attach wait, no forced KazeSU manager restarts, no repeated app-side `su`/`ksud` stealth probing, no module `service.sh` max-retry rewrite
   - One-time prefs migration `hardening_mode_reset_1429fix9` forces `hardening_mode=susfs`.
   - Preload restores any `service.sh.rebirth-orig` left by fix8 and deletes leftover fix6 socket-holder files from `/data/local/tmp/rebirthroot/`.
   - Keeps only manual KazeSU-only buttons (Repair KazeZygisk, Repair KazeSU manager) and the manual reboot-request fix.
   - **Do not reintroduce fix4 manual-hide default, fix6 socket holder, fix7 automatic manager restarts/probing, or fix8 service.sh edits on v1.4.29.**

14. **Device diagnosis + GitHub support request (fix10)**
   - Device info card adds **Diagnose & request device support (GitHub)**.
   - Runs read-only Shizuku-shell diagnostics for device/build/firmware props, kernel/BTF hash, kallsyms, slabinfo, sysctls, kernel config, tracefs event IDs, and a temporary bundled `probe_tracefs` binary (removed afterwards); copies full report to clipboard and opens a prefilled GitHub issue in `kilvz/RebirthRoot-cm7`.
   - Does not alter handoff/hardening/stealth path; all CRITICAL fix1 invariants remain intact.

15. **Unsupported-device Diagnose button + auto update card + version 2.0.1 (fix11/fix12)**
   - Main **Exploit** button becomes **Diagnose** when the device/kernel has no supported profile; tapping runs the diagnostic + prefilled GitHub device request.
   - GitHub device-request issue URL keeps only a short device summary (full diagnostics copied to clipboard) to avoid GitHub's "Whoops" error page.
   - **Auto update card** checks GitHub latest release on launch (6 h throttle), with Download APK / Release page / Dismiss and a manual **Check for updates** button in About.
   - AGP upgraded 9.1.1 -> 9.5.3 and obsolete `android:extractNativeLibs` removed from manifest; `assembleRelease --warning-mode all` is clean of Gradle/manifest warnings.
   - Version is now `2.0.1` (versionCode 394).
   - **GitHub Issues must stay enabled on `kilvz/RebirthRoot-cm7`** (`has_issues=true`); otherwise the Diagnose button's `/issues/new` URL returns GitHub 404. Enabled on 2026-12-29. The browser must be signed in to GitHub to submit the prefilled issue.

16. **Infinix X6880 5.10.246 profile + 143466/LKM handoff (v2.0.2/v2.0.3, validated)**
   - Added `DeviceProfile.X6880` (`infinix-x6880-15.1.2.200`, device `Infinix-X6880`, kernel `5.10.246-android12-9-00016-g101c234ed89f-ab15260231`, build `X6880-15.1.2.200(OP001PF001AZ)`). Only CVE-2026-143466 is enabled; 143204 is not ported for X6880. `DeviceProfile.hasExploitProfile()` now accepts either exploit asset.
   - Exact X6880 `boot200.img` was reconstructed offline from OTA 10693 (incremental 128002 -> 200001) using `unpayload` with build-128 boot as source. Kernel `Image`/config were extracted; kallsyms recovered with `vmlinux-to-elf`; struct offsets obtained by compiling AOSP common `android12-5.10-2025-12_r4` with the device config and cross-checking disassembly.
   - X6880 exploit source lives in `exploit-143466-x6880/`; asset is `app/src/main/assets/profiles/infinix-x6880-15.1.2.200/pwn_stage_143466` (sha256 `a61669af4300da30b318834e384401062751d5afb7d8a94f149b59044ed8f7de`).
   - Key X6880 params: classic CFI jump-table stubs `sock_rfree.cfi_jt=0xffffffc00983dce8`, `__sock_wfree.cfi_jt=0xffffffc00983dcf8`; `selinux_state=0xffffffc00aa53b90`, `init_task=0xffffffc00a7abe80`, `prepare_creds=0xffffffc008185838`; trace event IDs `kmem_cache_alloc=255`, `mm_page_alloc=258`, `inet_sock_set_state=917` (derived from `_ftrace_events` registration order; 15 built-in events consume no ID); 5.10 `mm_page_alloc` raw record is 36 bytes with gfp at +24 and migratetype at +28; `cred_jar` object_size 168; `tcp6_sock` object_size 2496, pinfo offset 0x928, slab stride 2560, 12 objects per order-3 slab; `task_struct` tasks 0x4c8 / cred 0x780.
   - `probe_tracefs` now always tests writable `rss_stat/trigger` actions and reads `sched/sched_switch/id` + `kmem/rss_stat/id`; X6880 expected IDs are 106 and 264. Diagnostics also print `TCPv6`, `TCP`, and `cred_jar` slabinfo lines.
   - **X6880 exploit validated on device (2026-12-29, issue #3 / `hzcrypto`):** diagnostic probe confirmed all derived event IDs (255/258/917; sched_switch=106, rss_stat=264), writable `rss_stat/trigger` actions (`triggers_ok=3`), and `TCPv6` slab 2560/12/8; the 143466 exploit reached `PWN_SUCCESS` / SELinux permissive.
   - **X6880 LKM handoff (v2.0.3):** added X6880-specific assets `android12-5.10_kernelsu.ko` (sha256 `d0b1d1e0550831dc2f3e332f2a68b854be04ba8bf4f7477abe780d4256af362c`) and `android12-5.10_susfs_guard_lkm.ko` (sha256 `a34a48d949c997c11a77ccf2ecd124fd4dcb866359322c452d1dabb1900f4dcc`), taken from official KazeSU v1.0.2 `android12-5.10` release. DDK build vermagic is `5.10.252-dirty`, but the empty `__versions` section makes the kernel compare only the vermagic capability suffix; `rebirth_su insmod`/`ksud insmod` resolve all undefined symbols from kallsyms, and all X6880 symbols exist. `DeviceProfile` now carries per-profile KazeSU/BakaSU/SUSFS LKM asset names; default profiles keep the exact 6.1 names, X6880 uses the 5.10 names. **X6880 exploit + KazeSU/SUSFS LKM handoff validated on-device** (user confirmed full flow works perfectly on 2026-12-29). The official KazeSU v1.0.2 universal manager APK (libksud.so hash `aaf354f80efb11f95a66ed21747547750192e4bb689447c382db0b83bb0c6721`) must be installed and KazeSU selected in the app; it is linked from the release notes/issue but not redistributed.
   - Do not replace the known-good 6.1 LKM assets for CM7.
   - All CRITICAL v1.4.29-fix1 CM7 stealth/handoff invariants remain unchanged.

17. **KazeZygisk rearm vs KazeSU manager-launch race + anonymous-memory banking compatibility (v2.0.5)**
   - `ksud late-load` calls `kazezygisk rearm` asynchronously and immediately runs `am force-stop`/`am start com.kazesu.manager`, which can fork the manager from zygote while the KazeZygisk ptrace attach is patching it; zygote aborts `FileDescriptorTable::Restat` (`Unable to get socket name`) and the framework soft-reboots.
   - `buildLateLoadScript` now stages `/data/local/tmp/rebirthroot/amwait/am` (a PATH-only wrapper for the `ksud late-load` process). For `am start`, if KazeZygisk is enabled it waits 1 s, then up to ~5 s for `kazezygisk status` `fully_active:true` with no `kazezygisk-ptrace... trace` process, settles 0.2 s, then execs `/system/bin/am`. `force-stop` and non-KazeSU managers pass through immediately. Logs to `/data/local/tmp/rebirthroot/amwait.log`.
   - Before late-load, RebirthRoot also sets `kazezygisk config set anonymous_memory 1` and `custom_linker 1` so Zygisk/Vector mappings stay anonymous in `/proc/self/maps` (banking anti-tamper compatibility; no app/module scope changes, Vector stays intact).
   - No KazeSU/ksud/module files, LKMs, exploit binaries, or hardening scripts are modified. KazeSU still auto-opens; only its own launch is delayed.
   - Version `v2.0.5` (versionCode 398); validation pending.

18. **Banking compatibility diagnosis button (v2.0.6)**
   - New `Diagnose banking compatibility` button in the Device info card runs a one-shot read-only diagnosis (`BankingDiagnostics.java` + native read-only helper `librootdiag.so` from `native/rootdiag.c`, packaged in `jniLibs/arm64-v8a`).
   - App-context (`untrusted_app`) checks: Duck-style `faccessat`/`fchownat` CNTVCT timing (10000 samples, Duck rule anomalies > 7000), `stat`/`open`/errno scan of suspicious root paths (`/data/system/kazezygisk`, `/data/adb/*`, `/data/local/tmp/rebirthroot`, su paths, Vector/Big Brother paths), `/proc/self/maps`/`mountinfo`/`status`, SELinux context/enforce/policy probe, selected props, and visible manager packages.
   - Root/shell checks: KazeZygisk config/status, SUSFS status/config, KSU feature values, stealth, path labels, `/data/local/tmp/rebirthroot/amwait.log`, modules, suspicious processes, bank crash buffer, kprobes, recent AVC denied, and root-context timing.
   - Report starts with `SUSPECT SUMMARY`, is auto-copied to clipboard, and saved as `RebirthRoot-banking-diag.txt` (MediaStore Downloads, fallback external files/private files). No state changes, background polling, or handoff/hardening modifications.

19. **v2.0.7 banking diagnosis, Repair KazeZygisk, amwait, and staging fixes**
   - Repair KazeZygisk restores the selected hardening mode after rearm. In default SUSFS mode it reloads the profile guard LKM, adds `sus_path /data/system/kazezygisk`, follows KazeSU's `system_file` label, and recreates `/data/adb/modules/kazezygisk_hide`; it only applies `keystore_data_file` when the user explicitly selected manual mode. This fixes the 19:09 incident where Repair cleared SUSFS and left manual labels.
   - `amwait` logs marker/status/tracer state, checks `/data/adb/ksu/.kazezygisk` as well as `kazezygisk status`, delays 1 s, then polls `fully_active:true` + no attach tracer for up to ~3 s, and settles 0.2 s before exec'ing `/system/bin/am`.
   - Every staging/late-load/hardening/repair script re-applies `chown 2000:2000 /data/local/tmp/rebirthroot` + `chmod 700`.
   - `native/rootdiag.c` now replicates Duck Detector's `timed_syscall` (ISB before/after CNTVCT, raw syscall ABI, 48/54 Duck args), picks the highest-`cpuinfo_max_freq` allowed CPU, restores affinity, omits `faccessat2`, and supports `--as-uid N` so root diagnostics can measure a non-allowlisted UID (`10999`) because RebirthRoot's own UID `10369` is added to KazeSU's allowlist by `prepare`.
   - `BankingDiagnostics` parses `Value:` for KSU features, bracket-format `getprop`, line-exact sections, removes the generic `ksu` map token (false `libvndksupport.so` hit), and adds suspects for SUSFS inactive, `keystore_data_file`, `amwait skip`, readable `/proc/modules` or `/proc/kallsyms`, non-allowlisted-uid `/sys/module` visibility, `hide_modules` failures, and Vector zygote `hook_plt failed`/`received 0 module(s)`/missing system_server injection.
   - Version `v2.0.7` (versionCode 400); pending on-device validation.

20. **v2.0.8 bank-representative diagnosis + amwait hardening**
   - `rootdiag.c` adds `--unmark-ksud PATH`: while root it forks/execs `ksud debug mark unset <pid>` on itself, then drops to uid `10999` and measures Duck-exact timing. This removes the inherited `TIF_SYSCALL_TRACEPOINT` mark that made the v2.0.7 `--as-uid` timing still include KazeSU's faccessat hook.
   - `BankingDiagnostics` marks app/root timing and app-context path visibility as informational because RebirthRoot's UID `10369` is added to KazeSU's allowlist by `rebirth_su prepare`. It adds a non-allowlisted `paths --as-uid 10999` probe for `/data/system/kazezygisk*` and `/data/local/tmp/rebirthroot`; only these results and `TIMING(bank-like unmarked)` can add suspects.
   - Vector health now checks the current `vectord` process count (`vector_proc`) and CLI status; stale verbose logs from a disabled Vector no longer flag `hook_plt_failed`/`zero_modules`.
   - `amwait` performs the initial 1 s delay and polls up to ~3 s whenever marker/status/tracer/`zygote_injected` indicates a rearm may be in progress, then logs `amwait settled` or `amwait skip: kazezygisk disabled`/`no ksud`.
   - Note: `scheduleKazeZygiskEnsure` turns KazeZygisk back on 2 s after handoff when not active (existing baseline behavior), so a manual `ksud kazezygisk off` before Assign root does not survive handoff.

21. **v2.0.9 diagnostics + amwait settle fix**
   - Fixed `--unmark-ksud` to use `debug mark unmark` (the v2.0.8 `unset` typo made ksud exit with usage error; timing PASS was still observed because dropping uid cleared the tracepoint mark when only KazeSU's tracepoint was registered).
   - Added `rootdiag mountinfo --as-uid 10999`; root script reports non-allowlisted module mount visibility (`NONALLOWLISTED MOUNTS`). App-context mount lines are informational only.
   - Added root `settings get global adb_enabled` / `development_settings_enabled` and suspect flags; included `com.rebirthroot` in package suspects.
   - Added KazeZygisk enabled-but-not-fully-active / zygote-not-injected suspects and summary status.
   - Vector health now flags `dlopen error`, `No Vector module reached system_server`, `afterSystemServer=false`, and `modloader_count=0` in addition to hook/zero-module/injection failures.
   - `amwait` adds a 2 s post-active settle (plus 1 s initial delay) to cover KazeZygisk monitor rearm attach, which the 20:58 v2.0.8 log showed was still running at the 1 s check; zygote/system_server restarted and subsequent `dlopen libkazezygisk.so not found` left Vector broken.

22. **v2.0.10 late injection, button fixes, and secure CI signing**
   - Removed forced `kazezygisk config set anonymous_memory 1` / `custom_linker 1`; restored v1.4.29 defaults so normal reboot + handoff gives late injection (banks OK). Warning: do not soft-reboot while KazeZygisk is enabled; that produces spawn injection which banking RASP detects. If KazeZygisk is not running after handoff, use `ksud kazezygisk on` (late attach) or **Repair KazeZygisk**.
   - `amwait` suppresses `ksud late-load`'s `am start com.kazesu.manager` so the manager is not auto-launched and cannot race rearm; `am force-stop` still passes; explicit **Repair KazeSU manager** still force-stops/restarts it.
   - SUSFS `sus_path` includes `/data/adb`, `/data/local/tmp/rebirthroot`, and `/data/local/tmp/ROOTED_FLAG` in both auto-hardening and persistence.
   - **Repair KazeZygisk** (label `Repair KazeZygisk (late attach)`): if already `fully_active:true` + `zygote_injected:true`, skips `on`/`rearm`; otherwise clears guard/quarantine, runs `kazezygisk on` only (no `rearm`), waits for `fully_active:true`, then restores selected SUSFS/manual hide. No reboot.
   - **Disable ADB** also sets `development_settings_enabled 0`; **Enable ADB** sets it `1`; handoff progress text says `late-load` not `Opening manager`.
   - **CI signing**: `app/build.gradle.kts` reads `REBIRTH_KEYSTORE_FILE`, `REBIRTH_KEYSTORE_PASSWORD`, `REBIRTH_KEY_ALIAS`, `REBIRTH_KEY_PASSWORD`; fails CI builds if missing instead of using the runner's ephemeral debug keystore. Local dev falls back to the debug keystore.
   - `.github/workflows/build-apk.yml` only runs on `main`, decodes `REBIRTH_KEYSTORE_BASE64` into `$RUNNER_TEMP/rebirth-signing/signing.p12` (`umask 077`, mode 600), verifies APK signer SHA-256 `9c3a319264d04ef507b754e2a4d8322acd6ed3c5945467a8c7aad5a1b5ac4cea` + v2 scheme, uploads only APK + `.sha256`, and deletes temp signing material in an `if: always()` step.
   - GitHub repository secrets required (never commit): `REBIRTH_KEYSTORE_BASE64`, `REBIRTH_KEYSTORE_PASSWORD`, `REBIRTH_KEY_ALIAS`, `REBIRTH_KEY_PASSWORD`. The secure PKCS12 copy preserving the current cert/key lives outside the repo at `~/.android/rebirth-release.p12` (mode 600); `.gitignore` excludes `*.jks`, `*.keystore`, `*.p12`, `*.pfx`, `*.b64`, `keystore.properties`, `signing.properties`, `release-signing*`.

## Known-good assets (v1.4.29 / v1.4.29-fix1)

- KazeSU LKM: `android14-6.1_kernelsu.ko`
  - sha256 `5f438825e911cfcde73f82ae6929b15fd254e09f7df002321b30081322919c76`
- BakaSU LKM: `android14-6.1_kernelsu_bakasu.ko`
  - sha256 `d82924f9dc75e3c154c5fed2fed1709e034e84bd462de768e663e6a35e2f5af3`
- SUSFS guard LKM: `android14-6.1_susfs_guard_lkm.ko`
  - sha256 `7f037ec48075ea7fcded375d3e2a239cceed1e83044c98bce0c746d739864931`
- Socket holder: `socket_holder`
  - sha256 `9844f8a97e8a5e4f7e58444f85fea96bdeae1b585839900c3bbec884eebd9871`
- CM7 143466 exploit (with pid marker): `profiles/cm7-16.3.0.165/pwn_stage_143466`
  - sha256 `f630e177ccd7ef522d2144e39f96e335e65a393fffbcb309dd67510afd4ce498`

Do not replace these with the newer direct-hook LKMs from v1.4.63+.

## Important historical pitfalls (do not repeat)

- **Do not add direct syscall-table wrappers for `faccessat`/`faccessat2`/`fchownat`.**
  - v1.4.63+ did this to keep Big Brother kprobes and Duck timing clean, but valid-arg timing became asymmetric (`faccessat` ~24 ticks vs `fchownat` ~18) and banking apps still crashed.
  - v1.4.29's KazeSU LKM uses allowlist-filtered sucompat behavior and stays Duck-clean without direct wrappers in the app path.
- **Do not modify Big Brother/Vector scopes or disable packages automatically.** Per-app/per-module workarounds were rejected by the user. Also avoid app-side root-visible artifacts (socket holder), repeated background `su` probes, forced manager restarts, or module file edits because they can trigger banking detection/soft reboot regressions.
- **Vector v2.2 late-load soft reboot:** fix8 temporarily pinned module `service.sh` `--system-server-max-retry=N` to `0`, but fix9 reverted that after fix1 was confirmed stable; fix9 restores any `.rebirth-orig` backups. Do not re-apply fix8 changes without explicit approval and fresh logs.
- **Do not run SUSFS hardening when late-load failed.** The screenshot bug was: `libksud.so` execution denied → late-load RC=126 → marker timeout → app still entered SUSFS hardening.
- **Do not execute manager library from `/data/app` via `su` as the primary path.** Use `/data/adb/ksud`.

## Build

Working directory: `/home/sppg-wasian/rebirthroot-fix29`

```sh
cd /home/sppg-wasian/rebirthroot-fix29
TMPDIR=/home/sppg-wasian/tmp \
REBIRTH_VERSION_CODE=409 \
REBIRTH_VERSION_NAME=2.0.16 \
REBIRTH_KEYSTORE_FILE=/home/sppg-wasian/.android/rebirth-release.p12 \
REBIRTH_KEYSTORE_PASSWORD="$REBIRTH_KEYSTORE_PASSWORD" \
REBIRTH_KEY_ALIAS=androiddebugkey \
REBIRTH_KEY_PASSWORD="$REBIRTH_KEYSTORE_PASSWORD" \
CI=true \
JAVA_HOME=/home/sppg-wasian/.gradle/jdks/eclipse_adoptium-21-amd64-linux.2 \
JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=/home/sppg-wasian/tmp" \
./gradlew :app:assembleRelease --no-daemon
```

Output: `app/build/outputs/apk/release/app-release.apk`

CI signing secrets (GitHub repository Actions secrets; never commit or upload them):
`REBIRTH_KEYSTORE_BASE64` (base64 of PKCS12 keystore), `REBIRTH_KEYSTORE_PASSWORD`,
`REBIRTH_KEY_ALIAS`, `REBIRTH_KEY_PASSWORD`. Expected signer certificate SHA-256:
`9c3a319264d04ef507b754e2a4d8322acd6ed3c5945467a8c7aad5a1b5ac4cea`. The GitHub
workflow only signs on `main`, verifies the signer, uploads only the APK+`.sha256`, and
deletes the temporary keystore after the build.

Notes:
- `/tmp/opencode` is a tight tmpfs quota; use `/home/sppg-wasian/tmp` for TMPDIR/Java tmp.
- `local.properties` needs `sdk.dir=/home/sppg-wasian/android-sdk` (untracked; already present in canonical worktree).
- Android SDK build-tools: `/home/sppg-wasian/android-sdk/build-tools/36.0.0/aapt2`
- For future versions, increment versionCode above 409 and use a new versionName; keep v1.4.29 base unless user says otherwise.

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
- Release asset order: prefix the APK asset with `00-` (currently `00-RebirthRoot-cm7.apk`) so GitHub's alphabetical asset list shows the APK first; keep other assets after it.
- Only **latest** GitHub release is kept visible; delete previous release + tag after uploading new assets (user requirement).
- GitHub auth token is local at `/home/sppg-wasian/tmp/new_gh_token.txt` (expires; refresh via device flow if needed).
  - Token is not in this repo; do not commit tokens/secrets.
- `gh` CLI binary: `/tmp/opencode/bin/gh`. If `gh auth` commands hang, set `DBUS_SESSION_BUS_ADDRESS=/nonexistent`.
- Telegram delivery (user previously requested builds sent there):
  - Bot `@wsi777bot`; delivery chat ID was stored in OpenCode session history; do not commit bot token/chat ID.
  - Use Telegram Bot API `sendDocument` with `chat_id` and APK file; user expects the APK delivered there when asked.
- Release assets for v1.4.29-fix1 were prepared at `/home/sppg-wasian/tmp/rel201/` and include APK + v1.4.29 LKMs + exploit binaries.

## How native binaries (`.so` / `.ko`) are patched/built

**Rule: patch source and rebuild; do not hand-patch machine code in `.so`/`.ko` files unless there is no alternative.** We did not binary-patch any `.so` in RebirthRoot. Every fix was either Java/shell in the APK or a rebuilt kernel LKM from a source patch.

### Kernel LKM (`.ko`) — the actual workflow used

1. **Never guess offsets/symbols.** Use the device kernel's BTF (`/sys/kernel/btf/vmlinux`), `/proc/kallsyms`, `llvm-nm`, `llvm-readelf`, `llvm-objdump` to verify function names/struct offsets/ABI.
2. Patch the source in a KazeSU fork checkout, e.g. `/tmp/opencode/kaze-up/kernel/...` (or `/tmp/opencode/kazesu-fork` at tag `v1.0.2`).
3. Export the change as a patch (`git diff` → e.g. `cm7-timing.patch`) and apply it in a clean clone during a build.
4. Build with the DDK container (Actions on `kilvz/KernelSU` were used because `kilvz/KazeSU` Actions are disabled):
   - Image: `ghcr.io/ylarod/ddk-min:android14-6.1-20260828`
   - Steps: clone `KazeSU/KazeSU` tag `v1.0.2` → `git apply cm7-timing.patch` → in `kernel/`:
     ```sh
     CONFIG_KSU=m CONFIG_KSU_MULTI_MANAGER_SUPPORT=y CONFIG_KSU_TRACEPOINT_HOOK=y CC=clang make
     llvm-strip -d kernelsu.ko
     ```
   - Download the artifact to `/home/sppg-wasian/tmp/...`.
5. Verify:
   - `llvm-readelf -n kernelsu.ko` → build-id
   - `llvm-nm` → expected replaced symbols
   - `strings` → expected log strings
   - `sha256sum` → record exact asset hash
6. Copy the rebuilt `.ko` into `app/src/main/assets/` (and update any build-id/hash table in `MainActivity.java` if applicable).
7. **Revert the temporary workflow commit** in `kilvz/KernelSU` back to `51c7c85aa0b32e3513aa45217ae8faecbe7e8fd4` and verify it is reverted.
8. Publish the LKM to the KazeSU fork release and the APK to RebirthRoot; keep only the latest release.

For the current `v1.4.29-fix1` baseline, **do not rebuild the LKMs**; use the exact known-good hashes in this file.

### Userspace `.so` / KazeZygisk binaries

- KazeZygisk's `libkazezygisk.so`, `libkazezygisk32.so`, `kazezygisk-ptrace32/64`, and `kazezygiskd32/64` come from the KazeZygisk project and are embedded into KazeSU's `libksud.so`/manager build. They are built by KazeZygisk's Gradle/Rust toolchain, then packaged by the KazeSU build; they are not edited in-place in the installed APK.
- If a change is ever needed in KazeZygisk:
  1. Patch source in `/tmp/opencode/kazezygisk` (or KazeSU/KazeZygisk).
  2. Build the KazeZygisk release payload with its Gradle/Rust toolchain.
  3. Rebuild KazeSU's manager/`libksud.so` with the updated payload (or let the KazeSU CI do it).
  4. Verify staged payload hashes against `kazezygisk-manifest.sha256`.
- For `libcm7diag.so` (Diagnostics native binary in newer builds), source is `/tmp/opencode/cm7diag/native/diag.c`; rebuild statically with:
  ```sh
  /home/sppg-wasian/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang \
    -static -O2 -o libdiag.so native/diag.c
  ```
  then copy to `app/src/main/jniLibs/arm64-v8a/libcm7diag.so`. Do not hex-edit it.

### If binary patching an existing ELF is unavoidable

1. Make a backup and record `sha256sum`.
2. Use `llvm-readelf -S -n`, `llvm-nm`, `llvm-objdump -d`, `strings` to locate the exact function/string/byte sequence in the *same* binary version; never reuse offsets from another build.
3. If patching a file offset, translate the virtual address to file offset using the matching `PT_LOAD`/section mapping.
4. Keep replacement instruction/string length identical; update branch immediates only when the instruction layout is preserved.
5. Verify with `llvm-objdump -d` around the patch and `llvm-readelf -n` (build-id changes).
6. Repackage an APK only after `zipalign` + signing with the proper key; verify with `apksigner verify` before installing.
7. Prefer source rebuild whenever possible; binary patching risks CFI/PAC/ABI corruption and is easy to break across updates.

### Executables embedded as assets

- `pwn_stage-143466-cm7`, `pwn_stage-cm7`, `probe_tracefs-cm7`, `socket_holder`, `rebirth_su` are built from C sources in the repo/exploit directories; they are not `.so` files and are copied as assets/executables.
- Do not `chmod`/strip/overwrite them without rechecking their sha256 and rebuild origin; several have strict kernel exploit offsets and must match the target kernel.

## Current worktrees / files

- `/home/sppg-wasian/rebirthroot-fix29` — canonical v1.4.29-fix1 source (commit changes here).
- `/home/sppg-wasian/rebirthroot-build` — older local repo with v1.4.68 work (git branch `fork-main`); do not treat it as canonical.
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29.apk` — original known-good v1.4.29 APK (for comparison/rollback).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.10.apk` — current build v2.0.10 (versionCode 403; late-injection banking fix, secure CI-signed release, button fixes).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.9.apk` — previous test build v2.0.9 (versionCode 402; unmark command fix, ADB/mount/package/KazeZygisk/Vector diagnostics, amwait 2 s post-active settle).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.8.apk` — previous test build v2.0.8 (versionCode 401; bank-representative unmarked timing + non-allowlisted path probe + Vector current-state check + amwait wait hardening).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.7.apk` — previous test build v2.0.7 (versionCode 400; Repair KazeZygisk restores SUSFS, amwait marker wait, staging dir 0700 enforcement, Duck-exact + as-uid timing helper, diagnostics/Vector health fixes).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.6.apk` — previous test build v2.0.6 (versionCode 399; adds read-only banking compatibility diagnosis button + native timing/path helper).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.5.apk` — previous test build v2.0.5 (versionCode 398; KazeSU manager-launch vs KazeZygisk rearm race fix + KazeZygisk anonymous_memory/custom_linker compatibility).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.4.apk` — previous build v2.0.4 (versionCode 397; multi-device app wording update over v2.0.3).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.3.apk` — previous build v2.0.3 (versionCode 396; adds X6880 5.10 KazeSU/SUSFS LKM handoff assets, exploit already validated).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.2.apk` — previous build v2.0.2 (versionCode 395; experimental Infinix X6880 5.10.246 143466 profile, no X6880 LKM handoff yet).
- `/home/sppg-wasian/RebirthRoot-cm7-v2.0.1.apk` — last on-device-confirmed CM7 build v2.0.1 (versionCode 394; fix1 stealth/handoff + Diagnose + auto update card + clean Gradle build).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix10.apk` — previous build (device diagnosis/GitHub support button).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix9.apk` — previous fix build (rollback to fix1 SUSFS/stealth/handoff).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix8.apk` — regressed build (do not use).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix7.apk` — previous fix build (KazeSU stealth/preview detection + repair button).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix6.apk` — previous fix build (reboot fix, keep-root-alive socket holder, root-assignment reset after reboot).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix5.apk` — previous fix build (enhanced Repair KazeZygisk clears SUSFS/reports hook_plt).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix4.apk` — previous fix build (avoid SUSFS path hide before KazeZygisk/Vector loads).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix3.apk` — older fix build (Repair KazeZygisk button).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix2.apk` — older fix build (KazeZygisk attach wait).
- `/home/sppg-wasian/RebirthRoot-cm7-v1.4.29-fix1.apk` — older fix build.
- `/home/sppg-wasian/tmp/kaze-up` — KazeSU source fork working tree (`kernel/` LKMs etc.) if kernel modules ever need rebuilding.
- `/home/sppg-wasian/rel1448/` — old v1.4.68 release asset directory; **do not use** its newer LKMs for v1.4.29-fix1.
