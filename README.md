# <img src="docs/icon.png" width="28" height="28" alt="RebirthRoot icon"> RebirthRoot-cm7

In-memory Android root front end based on [Shizuku](https://github.com/RikkaApps/Shizuku), tuned for the
**TECNO Camon 40 Pro 5G** (`TECNO-CM7`). Fork of [xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot).

- Repo: <https://github.com/kilvz/RebirthRoot-cm7>
- Source snapshot documented by this branch: **v1.4.44-cm7** (historical source versionCode 357).
- Latest published release observed on 2026-12-27: **v1.4.29-fix1-cm7** (versionCode 382) — see [Releases](https://github.com/kilvz/RebirthRoot-cm7/releases).
- **Release provenance warning:** The published tag and source snapshot differ in version metadata and at least one binary asset size. Do not assume the published APK is reproducible from this tag; see [the release audit](docs/security-remediation.md).
- KazeSU fork with SuSFS + syscall-timing + stealth LKM fixes: <https://github.com/kilvz/KazeSU/releases/tag/v1.0.2-cm7.4>

## Supported device

| | |
| --- | --- |
| Device | TECNO Camon 40 Pro 5G (`TECNO-CM7`) |
| Build | `CM7-16.3.0.165SP07(OP006PF001AZ)` |
| Android | 16 (API 36) |
| Kernel | `6.1.157-android14-11-ga8b0b542991e-ab15601211` |
| Kernel build | `#1 SMP PREEMPT Wed Jun 10 02:27:16 UTC 2026`, aarch64 |
| ABI | arm64-v8a |
| Tested root manager | KazeSU (`com.kazesu.manager`) |

CM7 support is targeted at the listed kernel. The source also contains other device profiles; matching a kernel string is not proof of full firmware compatibility. The
offsets and symbols for this build were recovered from its `boot.img` (`kernel.Image`
kallsyms + BTF), never guessed.

## Exploit methods

- **CVE-2026-143466 (default)** — `IPV6_ADDRFORM` use-after-rebirth:
  tracefs cred/slide leak, 512 converted IPv6 listeners, PFN-verified order-3
  UDS reclaim, fake-`sk_buff` `sock_rfree`/`__sock_wfree` writes to clear
  `cap_effective` and `selinux_state.enforcing`, then ptrace hand-off to a
  root payload listening on `127.0.0.1:14444`. No boot-settle or CPU-load wait.
- **CVE-2026-143204** — Use-After-Rebirth TCP UAF (120 s boot-settle + CPU-load
  gate). Retained; CVE-2026-143466 is the tested path on CM7.

Both engines are bundled in the APK under `assets/profiles/cm7-16.3.0.165/`.

## Manager compatibility

See the [upstream manager metadata review](docs/manager-compatibility.md) for package visibility and selector coverage. Source-level matching is not a hardware or integration compatibility guarantee.

## Requirements

- Shizuku (or Shizuku Next) installed and running with the **ADB shell** backend
  (uid 2000). The exploit needs tracefs access from that uid.
- A supported SU manager for hand-off: **KazeSU is fully tested/patched**;
  KernelSU, KernelSU Next and BakaSU/ReSukiSU use the generic KernelSU-compatible
  late-load handoff (own embedded kernel, generic hardening) and are partially
  supported until validated on hardware. Magisk/APatch are not supported.
- An owned, unlocked-testing device; no flashing is required.

## Install and run

1. Download `RebirthRoot-cm7.apk` from
   [Releases](https://github.com/kilvz/RebirthRoot-cm7/releases) and install it.
2. Start Shizuku (wireless debugging / ADB), allow RebirthRoot access, and wait
   for **Shizuku access → Connected**.
3. Select **CVE-2026-143466** and tap **Exploit**. The log ends with
   `[P] PWNED pid=... name=update_engine` and `PWN_SUCCESS`.
4. Tap **Assign root to a manager** (with KazeSU selected). If `kernelsu` is
   already in `/proc/modules` (for example from another root setup), the
   hand-off skips `libksud.so late-load` and does not rewrite KazeSU's feature
   config; otherwise it late-loads the module for the current KMI.
5. Optional: if you use Zygisk modules such as Vector, a **soft reboot**
   restarts zygote so the already-loaded kernel module's Zygisk part injects
   into the new userspace. A full reboot clears the in-memory root.

### Hardening card

On **Assign root**, RebirthRoot shows live stage progress and automatically
applies KazeSU stealth plus the selected hide method **after** KazeSU late-load
finishes and restarts the manager, but **before** retiring the Shizuku engine.
No Shizuku session or KazeSU root grant for RebirthRoot is needed. The default
is SUSFS; tapping either Hardening hide button remembers that choice for the
next handoff. KazeSU's `late-load` receives the real manager package so the
KazeSU app opens automatically. The Home screen's **Hardening** card also lets
you switch modes later and has separate ADB controls. Both hide modes create
the `kazezygisk_hide` KazeSU module and restore SELinux enforcing. SUSFS mode restores `/data/system/kazezygisk` to KazeZygisk's
own `system_file` label instead of a generic restorecon label so the monitor
and daemon keep running. Hardening turns off KazeSU's `avc_spoof` (no audit
log rewriting) and enables `selinux_hide` (hide KSU SELinux policy/context
modifications from apps), then saves the feature config. Hardening and a
post-handoff repair step only enables KazeZygisk if it is currently disabled;
when it is already enabled, late-load's own bootstrap/rearm is left alone so
the monitor and daemon are not needlessly restarted (Zygisk/Vector remains
enabled). The Handoff box also has an **Apply hardening when assigning root**
toggle and SUSFS / Manual radio buttons; unchecking the toggle does only the
root handoff and manager launch.

Handoff loads the patched `kernelsu.ko` with the built-in `rebirth_su insmod`
loader (~0.8 s), then starts `libksud.so late-load` through `/system/bin/su`
so it runs in the kernel-granted `ksu` root profile with a clean cgroup/env
instead of the root payload's hijacked-daemon context (which stalled ~32 s in
libksud daemonize). Completion is signalled by a boot-completed marker written
into a world-writable app-cache subdir and polled by the app, with no
root-shell sleep loop. The marker script waits for the late-load worker to
finish restarting the manager and for KazeZygisk's detached zygote/system_server
attach tracers to settle before hardening reloads the SUSFS guard LKM and
relabels the work dir, preventing a race that could soft-reboot the device.
Hardening output streams with elapsed timestamps through the same live log.
KazeSU stealth mode is
explicitly disabled so the KazeSU manager does not show “Not installed”.
Before loading `kernelsu.ko`, handoff writes RebirthRoot's UID to KazeSU's
allowlist, so `/system/bin/su` works from RebirthRoot without a prompt even
after Shizuku is retired; Hardening and root-terminal commands fall back to
this direct `su` transport.

Handoff stages assets through the app cache and the live root shell instead of
re-uploading them over Shizuku, resolves `libksud.so` directly from the manager
package, and batches allowlist/feature setup. It lets KazeSU's `late-load`
restart/open the manager app but waits only for the detached `libksud.so`
worker, not for the manager UI process. Completed handoffs show their total
duration on the Handoff card.

- **Use SUSFS (patched KazeSU LKM)** — bundles the patched
  `android14-6.1_susfs_guard_lkm.ko` (KazeSU fork `v1.0.2-cm7.3`, upstream
  `susfs4ksu-for-lkm` create_gate fix #241/#253), disables KazeSU's old
  embedded SUSFS autoload, unloads any old guard LKM, loads the patched build,
  and adds `/data/system/kazezygisk` as a `sus_path`. The module's
  `post-fs-data.sh` reloads the patched LKM and re-adds the sus_path on boot.
- **Patch manually (SELinux label)** — no SUSFS; disables/unloads SUSFS, relabels
  `/data/system/kazezygisk` to `u:object_r:keystore_data_file:s0` so untrusted
  apps cannot `stat()` it, and installs `service.sh` to re-apply the label after
  boot. This is the fallback if SUSFS is not wanted.
- **Disable ADB** — turns off USB debugging and wireless debugging, sets
  `persist.sys.usb.config=mtp`, and stops `adbd`. Shizuku stops working until
  ADB is re-enabled, so use this only after root is assigned.
- **Enable ADB** — reverses the above (`adb_enabled=1`, `adb_wifi_enabled=1`,
  `persist.sys.usb.config=adb`, starts `adbd`).

The KazeSU handoff bundles the fork's patched `android14-6.1_kernelsu.ko`
(skip sucompat dispatcher for non-root-allowed `faccessat`, leave `newfstatat`
unhooked so statx/fstatat timing stays flat) and loads it first when `kernelsu`
is not already in `/proc/modules`; KazeSU's `late-load` then skips the embedded
module load and still runs its userspace setup. The Zygisk/ptrace side is
untouched.

For KernelSU, KernelSU Next and BakaSU/ReSukiSU, RebirthRoot stages the allowlist
(`su_compat=1`, `selinux_hide=1`, plus `avc_spoof=0` only where supported) and
lets the manager's own `libksud.so late-load` load its embedded `kernelsu.ko`
(never the KazeSU-patched kernel). Hardening for those managers is generic
(`setenforce 1` + optional SELinux-label hide); KazeSU-only SUSFS/stealth/
KazeZygisk actions are skipped, and the Use SUSFS button is disabled.

Package-based findings (KazeSU manager app, Termux, Xposed module metadata)
require hiding those packages (e.g. HMA/Vector) or uninstalling them; they are
not root-only path fixes.

### After root

- The live kernel root is in memory and is normally cleared by a reboot. Manager settings, staged files and module scripts may persist; reboot is not a complete rollback.
- `Shizuku access` may show “Shizuku ready (not needed while rooted)” after
  hand-off: the engine intentionally retires its Shizuku UserService to release
  `pwn_stage`. Shizuku is only needed again to run the exploit after a reboot.
- A failed/quarantined run can leave kernel state dirty — reboot before retrying.

## Repository layout

| Path | Purpose |
| --- | --- |
| `app/` | Android app (Shizuku UserService, engine control, SU hand-off, root terminal) |
| `exploit/` | CVE-2026-143204 engine for CM7 (`uar_ubuntu_race.c`, `pwn_stage.c`, `root_payload.c`, `kernel_params.h`) |
| `exploit-143466/` | CVE-2026-143466 engine for CM7 (`uar_143466_lpe.c`, `kernel_params.h`, `root_payload.c`, `probe_tracefs.c`) |
| `exploit-base/` | Zero-parameter 143204 template copy (native compilation is not covered by the static audit workflow) |
| `native/rebirth_su.c` | Helper for KernelSU-compatible allow-list / feature config during hand-off |
| `docs/` | Icon and screenshots |

## Build

Requirements: JDK 17, Android SDK 36 (build-tools 36), Android NDK r28c.

```sh
# CM7 engines
ANDROID_NDK_HOME=/path/to/android-ndk-r28c ./exploit/build.sh
ANDROID_NDK_HOME=/path/to/android-ndk-r28c ./exploit-143466/build.sh

# Stage the fresh engines into assets (paths used by DeviceProfile.CM7)
cp exploit-143466/pwn_stage app/src/main/assets/profiles/cm7-16.3.0.165/pwn_stage_143466
cp exploit/pwn_stage app/src/main/assets/profiles/cm7-16.3.0.165/pwn_stage
cp exploit/root_payload app/src/main/assets/root_payload

# Review release prerequisites first (does not build or execute payloads)
python3 -m tools.check_release
```

Release builds require explicit version metadata, a dedicated signing configuration, a verified Gradle distribution checksum, and an independently reviewed asset digest manifest. No debug signing key is used for release builds. See [release review prerequisites](docs/security-remediation.md). Existing root behavior is unchanged by these safeguards.

## Releases

Release assets: `RebirthRoot-cm7.apk`, `pwn_stage-cm7` (143204),
`pwn_stage-143466-cm7`, `kernel_params-143466-cm7.h`, `kernel_params-cm7.h`,
`probe_tracefs-cm7`, `android14-6.1_kernelsu.ko` (patched KazeSU fork) and
`android14-6.1_susfs_guard_lkm.ko` (patched KazeSU fork).

## Technical notes for the CM7 ports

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

## Credits

- [xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot) — upstream app and CM7 hand-off flow.
- [xplicit-dev/CVE-2026-143466-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143466-UAR-Android) and [CVE-2026-143204-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143204-UAR-Android) — porting templates.
- [V4bel/UAR](https://github.com/V4bel/UAR) — Hyunwoo Kim (@v4bel), CVE-2026-143204 research / PoC.
- [RikkaApps/Shizuku](https://github.com/RikkaApps/Shizuku) — runtime.
- [KernelSU](https://github.com/tiann/KernelSU) / [BakaSU](https://github.com/Baka-SU/BakaSU) — SU-manager hand-off ABI.

## Disclaimer

For learning and security research on devices you own or are authorized to
test. Kernel exploitation can panic, corrupt data, or void warranties. Use at
your own risk; reboot after a failed attempt.
