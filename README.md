# <img src="docs/icon.png" width="28" height="28" alt="RebirthRoot icon"> RebirthRoot-cm7

In-memory Android root front end based on [Shizuku](https://github.com/RikkaApps/Shizuku),
with exact device/kernel profiles for the **TECNO Camon 40 Pro 5G** (`TECNO-CM7`) and the
**Infinix Hot 50 Pro+ X6880** (`Infinix-X6880`). Fork of
[xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot).

- Repo: <https://github.com/kilvz/RebirthRoot-cm7>
- Latest release: **v2.0.18** (versionCode 411) — see [Releases](https://github.com/kilvz/RebirthRoot-cm7/releases)
- Release APK asset is prefixed `00-` (`00-RebirthRoot-cm7.apk`) so GitHub shows it first in the asset list.
- KazeSU fork (CM7 LKM/stealth work): <https://github.com/kilvz/KazeSU/releases>
- Official upstream KazeSU manager for X6880: <https://github.com/KazeSU/KazeSU/releases/tag/v1.0.2>

## Supported devices

The app only runs on an exact device codename + kernel-release profile match; other
devices/builds show the **Diagnose** flow and can open a prefilled GitHub device-support
issue. Offsets and symbols are recovered from each device's exact kernel image, never
guessed.

### TECNO Camon 40 Pro 5G — CM7

| | |
| --- | --- |
| Device | TECNO Camon 40 Pro 5G (`TECNO-CM7`), `CM7-16.3.0.165SP07(OP006PF001AZ)` |
| Android | 16 (API 36) |
| Kernel | `6.1.157-android14-11-ga8b0b542991e-ab15601211` |
| Kernel build | `#1 SMP PREEMPT Wed Jun 10 02:27:16 UTC 2026`, aarch64 |
| ABI | arm64-v8a |
| Profile | `cm7-16.3.0.165` |
| Tested root manager | KazeSU (`com.kazesu.manager`) |
| Exploit methods | CVE-2026-143466 (default) + CVE-2026-143204 |
| Kernel assets | Patched `android14-6.1_kernelsu.ko`, `android14-6.1_kernelsu_bakasu.ko`, `android14-6.1_susfs_guard_lkm.ko` |

### Infinix Hot 50 Pro+ X6880

| | |
| --- | --- |
| Device | Infinix Hot 50 Pro+ (`Infinix-X6880`), `X6880-15.1.2.200(OP001PF001AZ)` |
| Android | 15 (API 35) |
| Kernel | `5.10.246-android12-9-00016-g101c234ed89f-ab15260231` |
| Kernel build | `#1 SMP PREEMPT Mon Apr 20 13:08:01 UTC 2026`, aarch64 |
| ABI | arm64-v8a, armeabi-v7a, armeabi |
| Profile | `infinix-x6880-15.1.2.200` |
| Tested root manager | KazeSU (`com.kazesu.manager`, v1.0.2 manager APK) |
| Exploit methods | CVE-2026-143466 only (143204 is not ported for X6880) |
| Kernel assets | Official KazeSU v1.0.2 `android12-5.10_kernelsu.ko` + `android12-5.10_susfs_guard_lkm.ko` |

X6880 support is validated on-device for the 143466 exploit and KazeSU handoff (including
SUSFS hardening on the 5.10 kernel). The 143466 binary lives under
`assets/profiles/infinix-x6880-15.1.2.200/pwn_stage_143466`; the 5.10 kernel modules are
selected automatically by the X6880 profile while CM7 keeps its exact known-good 6.1 assets.

## Exploit methods

- **CVE-2026-143466 (default)** — `IPV6_ADDRFORM` use-after-rebirth:
  tracefs cred/slide leak, 512 converted IPv6 listeners, PFN-verified order-3
  UDS reclaim, fake-`sk_buff` `sock_rfree`/`__sock_wfree` writes to clear
  `cap_effective` and `selinux_state.enforcing`, then ptrace hand-off to a
  root payload listening on `127.0.0.1:14444`. No boot-settle or CPU-load wait.
  Supported and validated on both CM7 and X6880.
- **CVE-2026-143204** — Use-After-Rebirth TCP UAF (120 s boot-settle + CPU-load
  gate). Retained for CM7; the 143466 path remains the tested default.

Bundled engines:

- CM7: `assets/profiles/cm7-16.3.0.165/pwn_stage` (143204) and
  `pwn_stage_143466` (143466)
- X6880: `assets/profiles/infinix-x6880-15.1.2.200/pwn_stage_143466` (143466)

## Requirements

- Shizuku (or Shizuku Next) installed and running with the **ADB shell** backend
  (uid 2000). The exploit needs tracefs access from that uid.
- A supported SU manager:
  - **KazeSU** is the tested/patched manager for CM7 and the tested manager for X6880.
    X6880 users need the matching KazeSU manager APK installed from the official
    [KazeSU v1.0.2 release](https://github.com/KazeSU/KazeSU/releases/tag/v1.0.2)
    (the manager APK is not redistributed in RebirthRoot releases).
  - KernelSU, KernelSU Next and BakaSU/ReSukiSU use the generic KernelSU-compatible
    late-load handoff and are only partially supported/untested on X6880. Magisk/APatch
    are not supported.
- An owned device you are authorized to test; no flashing is required.

## Install and run

1. Download `00-RebirthRoot-cm7.apk` from
   [Releases](https://github.com/kilvz/RebirthRoot-cm7/releases) and install it.
2. **X6880 only:** install the official KazeSU v1.0.2 manager APK if KazeSU is not
   already installed, then open RebirthRoot and select **KazeSU** in the SU manager card.
3. Start Shizuku (wireless debugging / ADB), allow RebirthRoot access, and wait
   for **Shizuku access → Connected**.
4. Select **CVE-2026-143466** (the only enabled method on X6880) and tap **Exploit**.
   The log ends with a ptrace hand-off line such as
   `[P] PWNED pid=... name=aee_aed64_v2` (or `update_engine`) and `PWN_SUCCESS`.
5. Tap **Assign root to a manager** with KazeSU selected. The profile automatically
   selects the correct kernel assets:
   - CM7: patched `android14-6.1_kernelsu.ko` + `android14-6.1_susfs_guard_lkm.ko`
   - X6880: official KazeSU `android12-5.10_kernelsu.ko` +
     `android12-5.10_susfs_guard_lkm.ko`
   If `kernelsu` is already in `/proc/modules`, the hand-off skips `libksud.so late-load`
   and does not rewrite KazeSU's feature config; otherwise it late-loads the module for
   the current KMI (`android14-6.1` on CM7, `android12-5.10` on X6880).
6. Optional: if you use Zygisk modules such as Vector, a **soft reboot** restarts zygote
   so the already-loaded kernel module's Zygisk part injects into the new userspace.
   A full reboot clears the in-memory root.

### Hardening card

On **Assign root**, RebirthRoot shows live stage progress and automatically applies
KazeSU stealth plus the selected hide method **after** KazeSU late-load finishes and
restarts the manager, but **before** retiring the Shizuku engine. No Shizuku session or
KazeSU root grant for RebirthRoot is needed. The default is SUSFS; tapping either
Hardening hide button remembers that choice for the next handoff. KazeSU's `late-load`
receives the real manager package so the KazeSU app opens automatically. The Home
screen's **Hardening** card also lets you switch modes later and has separate ADB controls.

- **Use SUSFS (patched KazeSU LKM)** — prefers the bundled profile guard LKM:
  `android14-6.1_susfs_guard_lkm.ko` on CM7 (patched KazeSU fork) or
  `android12-5.10_susfs_guard_lkm.ko` on X6880 (official KazeSU v1.0.2 `android12-5.10`
  release). It disables KazeSU's old embedded SUSFS autoload, unloads any old guard LKM,
  loads the profile guard LKM, and adds `/data/system/kazezygisk` as a `sus_path`. The
  `kazezygisk_hide` module's `post-fs-data.sh` reloads the guard LKM and re-adds the
  sus_path on boot.
- **Patch manually (SELinux label)** — no SUSFS; disables/unloads SUSFS, relabels
  `/data/system/kazezygisk` to `u:object_r:keystore_data_file:s0` so untrusted apps
  cannot `stat()` it, and installs `service.sh` to re-apply the label after boot.

Both hide modes create the `kazezygisk_hide` KazeSU module and restore SELinux
enforcing. SUSFS mode restores `/data/system/kazezygisk` to KazeZygisk's own
`system_file` label on CM7 instead of a generic restorecon label so the monitor and daemon
keep running. Hardening turns off KazeSU's `avc_spoof` (no audit-log rewriting) and enables
`selinux_hide` (hide KSU SELinux policy/context modifications from apps), then saves the
feature config. Hardening and a post-handoff repair step only enable KazeZygisk if it is
currently disabled; when it is already enabled, late-load's own bootstrap/rearm is left
alone so the monitor and daemon are not needlessly restarted (Zygisk/Vector remains
enabled). The Handoff box also has an **Apply hardening when assigning root** toggle and
SUSFS / Manual radio buttons; unchecking the toggle does only the root handoff and manager
launch.

Handoff loads the profile `kernelsu.ko` with the built-in `rebirth_su insmod` loader
(~0.8 s), then starts `libksud.so late-load` through `/system/bin/su` so it runs in the
kernel-granted `ksu` root profile with a clean cgroup/env instead of the root payload's
hijacked-daemon context (which stalled ~32 s in libksud daemonize). Completion is
signalled by a boot-completed marker written into a world-writable app-cache subdir and
polled by the app, with no root-shell sleep loop. The marker script waits for the
late-load worker to finish restarting the manager and for KazeZygisk's detached
zygote/system_server attach tracers to settle before hardening reloads the SUSFS guard LKM
and relabels the work dir, preventing a race that could soft-reboot the device. Hardening
output streams with elapsed timestamps through the same live log. KazeSU stealth mode is
explicitly disabled so the KazeSU manager does not show “Not installed”. Before loading
`kernelsu.ko`, handoff writes RebirthRoot's UID to KazeSU's allowlist, so `/system/bin/su`
works from RebirthRoot without a prompt even after Shizuku is retired; Hardening and
root-terminal commands fall back to this direct `su` transport.

Handoff stages assets through the app cache and the live root shell instead of re-uploading
them over Shizuku, resolves `libksud.so` directly from the manager package, and batches
allowlist/feature setup. It lets KazeSU's `late-load` restart/open the manager app but waits
only for the detached `libksud.so` worker, not for the manager UI process. **v2.0.10:** the
late-load PATH wrapper (`/data/local/tmp/rebirthroot/amwait/am`) suppresses ksud's
`am start com.kazesu.manager` call so the manager no longer auto-launches during handoff
(avoiding the rearm race); `am force-stop` still passes through and the explicit **Repair
KazeSU manager** button restarts the manager. KazeZygisk v1.4.29 defaults are restored for
late injection — do not soft-reboot while KazeZygisk is enabled (spawn injection is detected
by banking RASP). If KazeZygisk is not running after handoff, use `ksud kazezygisk on` (late
attach) or the **Repair KazeZygisk** button; neither reboots. Completed handoffs show their
total duration on the Handoff card.

- **Diagnose banking compatibility** — read-only button in the Device info card.
  Runs Duck-style `CNTVCT_EL0` timing (`faccessat`/`fchownat`, 10k samples, rule
  `anomalies > 7000`) plus an app-context `stat`/`open`/errno scan of suspicious root paths
  (`/data/system/kazezygisk`, `/data/adb/*`, `/data/local/tmp/rebirthroot`, `su` paths,
  Vector/Big Brother paths), `/proc/self/maps`/`mountinfo`/`status`, SELinux context and
  enforce/policy probes, selected props, visible manager packages, and root-side KazeZygisk/
  SUSFS/feature/crash-log checks. The report starts with `SUSPECT SUMMARY`, is copied to the
  clipboard, and is saved as `RebirthRoot-banking-diag.txt` in Downloads (with fallbacks).
  Uses the bundled human-readable native helper `lib/arm64-v8a/librootdiag.so`; no handoff,
  hardening, LKM, or Vector changes.

- **Disable ADB** — turns off USB debugging and wireless debugging, sets
  `persist.sys.usb.config=mtp`, and stops `adbd`. Shizuku stops working until ADB is
  re-enabled, so use this only after root is assigned.
- **Enable ADB** — reverses the above (`adb_enabled=1`, `adb_wifi_enabled=1`,
  `persist.sys.usb.config=adb`, starts `adbd`).

For KernelSU, KernelSU Next and BakaSU/ReSukiSU, RebirthRoot stages the allowlist
(`su_compat=1`, `selinux_hide=1`, plus `avc_spoof=0` only where supported) and lets the
manager's own `libksud.so late-load` load its embedded `kernelsu.ko` (never the KazeSU
profile LKM). Hardening for those managers is generic (`setenforce 1` + optional
SELinux-label hide); KazeSU-only SUSFS/stealth/KazeZygisk actions are skipped, and the Use
SUSFS button is disabled. X6880 is tested with KazeSU only.

Package-based findings (KazeSU manager app, Termux, Xposed module metadata) require hiding
those packages (e.g. HMA/Vector) or uninstalling them; they are not root-only path fixes.

### After root

- Root is **in memory only** and is cleared by a reboot (the exploit and late-loaded
  kernel module do not survive a full reboot).
- `Shizuku access` may show “Shizuku ready (not needed while rooted)” after hand-off:
  the engine intentionally retires its Shizuku UserService to release `pwn_stage`.
  Shizuku is only needed again to run the exploit after a reboot.
- A failed/quarantined run can leave kernel state dirty — reboot before retrying.

## Diagnostics and device requests

The Device info card includes **Diagnose & request device support (GitHub)**. It runs
read-only Shizuku-shell diagnostics (device/build props, kernel config, BTF check,
tracefs trigger probe with `sched_switch`/`rss_stat` event IDs, slabinfo, sysctls,
kallsyms availability) and copies the full report to the clipboard while opening a
prefilled compact GitHub issue for `kilvz/RebirthRoot-cm7`. On unsupported devices the
main **Exploit** button becomes **Diagnose**. GitHub Issues must stay enabled on the
repository for that URL to work.

## Repository layout

| Path | Purpose |
| --- | --- |
| `app/` | Android app (Shizuku UserService, device profiles, engine control, SU hand-off, root terminal, diagnostics/update card) |
| `exploit/` | CVE-2026-143204 engine for CM7 (`uar_ubuntu_race.c`, `pwn_stage.c`, `root_payload.c`, `kernel_params.h`) |
| `exploit-143466/` | CVE-2026-143466 engine for CM7 (`uar_143466_lpe.c`, `kernel_params.h`, `root_payload.c`, `probe_tracefs.c`) |
| `exploit-143466-x6880/` | CVE-2026-143466 engine for Infinix X6880 / 5.10.246 (`uar_143466_lpe.c`, `kernel_params.h`, `root_payload.c`, `probe_tracefs.c`) |
| `exploit-base/` | Zero-parameter 143204 template copy |
| `native/rebirth_su.c` | Kallsyms symbol-resolving `insmod` loader and KernelSU-compatible allowlist/feature setup helper |
| `docs/` | Icon and screenshots |

## Build

Requirements: JDK 17+ (tested with JDK 21), Android SDK 36 (build-tools 36.0.0),
Android NDK r28c.

```sh
# CM7 engines
ANDROID_NDK_HOME=/path/to/android-ndk-r28c ./exploit/build.sh
ANDROID_NDK_HOME=/path/to/android-ndk-r28c ./exploit-143466/build.sh

# X6880 143466 engine (ARM64 static)
CC=/path/to/android-ndk-r28c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang
(cd exploit-143466-x6880 && \
  "$CC" -static -O2 -std=gnu11 -pthread -fno-stack-protector -fno-pic -I. \
  -o pwn_stage_143466 uar_143466_lpe.c)

# Stage engines/assets into asset paths used by DeviceProfile
cp exploit/pwn_stage app/src/main/assets/profiles/cm7-16.3.0.165/pwn_stage
cp exploit-143466/pwn_stage app/src/main/assets/profiles/cm7-16.3.0.165/pwn_stage_143466
cp exploit-143466-x6880/pwn_stage_143466 app/src/main/assets/profiles/infinix-x6880-15.1.2.200/pwn_stage_143466
cp exploit/root_payload app/src/main/assets/root_payload

# Release APK (current version)
TMPDIR=/home/sppg-wasian/tmp \
REBIRTH_VERSION_NAME=2.0.18 REBIRTH_VERSION_CODE=411 \
JAVA_HOME=/path/to/jdk-21 \
JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=/home/sppg-wasian/tmp" \
./gradlew :app:assembleRelease --no-daemon
```

`app/build.gradle.kts` uses the debug signing config for local dev builds by default and
requires release signing environment variables in CI (`REBIRTH_KEYSTORE_FILE`,
`REBIRTH_KEYSTORE_PASSWORD`, `REBIRTH_KEY_ALIAS`, `REBIRTH_KEY_PASSWORD`; GitHub Actions
reads `REBIRTH_KEYSTORE_BASE64` into a temp file and verifies the signer matches
`9c3a319264d04ef507b754e2a4d8322acd6ed3c5945467a8c7aad5a1b5ac4cea`). Never commit or upload
keystores/passwords; `.gitignore` excludes them. `REBIRTH_VERSION_NAME` and
`REBIRTH_VERSION_CODE` override the version. Always use a writable TMPDIR on a large
filesystem (not the small `/tmp` tmpfs) for Gradle/NDK builds.

## Releases

Latest release: **v2.0.18** (versionCode 411). Only the latest release/tag is kept visible.
The APK asset is named `00-RebirthRoot-cm7.apk` so GitHub's alphabetical asset list shows it
first. Release assets currently include:

- `00-RebirthRoot-cm7.apk` — RebirthRoot v2.0.18
- `android12-5.10_kernelsu.ko`, `android12-5.10_susfs_guard_lkm.ko` — X6880 5.10 KazeSU/SUSFS LKMs
- `android14-6.1_kernelsu.ko`, `android14-6.1_kernelsu_bakasu.ko`,
  `android14-6.1_susfs_guard_lkm.ko` — CM7 6.1 LKMs (unchanged known-good hashes)
- `pwn_stage-cm7` (143204), `pwn_stage-143466-cm7`, `pwn_stage-143466-x6880`
- `kernel_params-143466-cm7.h`, `kernel_params-cm7.h`, `kernel_params-143466-x6880.h`
- `probe_tracefs-cm7` — updated tracefs diagnostics probe

`KazeSU-manager-v1.0.2-universal.apk` is intentionally not redistributed in RebirthRoot
releases; install the official manager APK from
<https://github.com/KazeSU/KazeSU/releases/tag/v1.0.2>.

## Technical notes

### CM7 (`6.1.157`) port

- **CM7 `6.1.157` is KCFI** (`CONFIG_CFI_CLANG=y`): function-pointer fields hold
  direct function VAs (`sock_rfree = 0xffffffc008d25614`,
  `__sock_wfree = 0xffffffc008d252d4`); no classic CFI jump tables.
- **Address layout**: arm64 39-bit VA, `PAGE_OFFSET = 0xffffff8000000000`,
  image base `0xffffffc008000000`, KASLR slide 2 MiB aligned (`< 0x3000000000`).
- **143466 chain**: tracefs `rss_stat` enable_event triggers + `perf` raw trace
  records for cred/slide and trigger mapping; `TCPv6` slab is order-3 (12 ×
  2560 B objects), `tcp6_sock` 2520 B with `ipv6_pinfo` at `0x940`; UDS dgram
  order-3 frag uses `gfp_flags = 0x5428c0`, `migratetype = 0`; `memstart_addr`
  is 1 GiB aligned (`0x40000000`).
- The fake proto in `sock_rfree()` points `per_cpu_fw_alloc` at a harmless
  zero per-CPU int (`trace_buffered_event_cnt`) so
  `__sk_mem_reduce_allocated()` updates `memory_allocated` without faulting.
- The ptrace hand-off prefers `update_engine` (or other disposable root
  daemons) and never replaces `ueventd`, `vold`, `netd`, `zygote`, `installd`
  or `init`. Tracefs triggers/buffers are torn down after `PWN_SUCCESS`.
- Full parameter tables live in `exploit/kernel_params.h` and
  `exploit-143466/kernel_params.h`.

### X6880 (`5.10.246`) port

- Exact kernel image `boot200.img` was reconstructed offline from the X6880 OTA and
  config/kallsyms extracted; symbols and structure offsets come from AOSP common
  `android12-5.10-2025-12_r4` compiled with the device config, cross-checked against
  disassembly. No BTF is present on the device (`CONFIG_DEBUG_INFO_BTF` unset).
- **Address layout**: arm64 39-bit VA, 4K pages, `PAGE_OFFSET = 0xffffff8000000000`,
  image base `0xffffffc008000000`, KASLR 2 MiB aligned; `selinux_state = 0xffffffc00aa53b90`,
  `init_task = 0xffffffc00a7abe80`, `prepare_creds = 0xffffffc008185838`.
- **Classic CFI** (`CONFIG_CFI_CLANG=y`, clang 12.0.5): function pointers use jump-table
  stubs `sock_rfree.cfi_jt = 0xffffffc00983dce8` and `__sock_wfree.cfi_jt =
  0xffffffc00983dcf8`; `KP_SOCK_WFREE_JT` uses `__sock_wfree.cfi_jt` directly.
- **Trace events** are derived from `_ftrace_events` registration order:
  `kmem_cache_alloc = 255`, `mm_page_alloc = 258`, `inet_sock_set_state = 917`;
  readable cross-checks `sched_switch = 106`, `rss_stat = 264`. The 5.10
  `mm_page_alloc` raw record is 36 bytes with `pfn @ +12`, `order @ +20`,
  `gfp_flags @ +24`, `migratetype @ +28`.
- **Slab geometry**: `TCPv6` `object_size = 2496` (`tcp_sock` 2344 + `ipv6_pinfo` 152),
  pinfo at `0x928`, slab stride `2560` bytes, 12 objects per order-3 slab;
  `cred_jar` object_size 168 (stride 192); `task_struct` `tasks = 0x4c8`,
  `cred = 0x780`.
- **5.10 LKM handoff**: official KazeSU v1.0.2 `android12-5.10` LKMs are loaded through
  `rebirth_su insmod` / `ksud insmod`, which resolve undefined symbols from kallsyms.
  Their empty `__versions` section causes the 5.10 module loader to compare only the
  vermagic capability suffix and accept the KMI-compatible modules. The 5.10
  `struct proto` has no `per_cpu_fw_alloc`; the corresponding offset in
  `kernel_params.h` is an unused placeholder.
- Full parameter table lives in `exploit-143466-x6880/kernel_params.h`.

## Credits

- [xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot) — upstream app and CM7 hand-off flow.
- [xplicit-dev/CVE-2026-143466-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143466-UAR-Android) and [CVE-2026-143204-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143204-UAR-Android) — porting templates.
- [V4bel/UAR](https://github.com/V4bel/UAR) — Hyunwoo Kim (@v4bel), CVE-2026-143204 research / PoC.
- [KazeSU](https://github.com/KazeSU/KazeSU) and the [kilvz/KazeSU fork](https://github.com/kilvz/KazeSU) — root manager and LKM bases.
- [RikkaApps/Shizuku](https://github.com/RikkaApps/Shizuku) — runtime.
- [KernelSU](https://github.com/tiann/KernelSU) / [BakaSU](https://github.com/Baka-SU/BakaSU) — SU-manager hand-off ABI.

## Disclaimer

For learning and security research on devices you own or are authorized to
test. Kernel exploitation can panic, corrupt data, or void warranties. Use at
your own risk; reboot after a failed attempt.
