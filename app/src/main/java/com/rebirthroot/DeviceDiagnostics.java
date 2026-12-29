package com.rebirthroot;

import android.net.Uri;
import android.os.Build;
import android.text.TextUtils;

/**
 * Collects the full device/kernel/exploit-prerequisite diagnostics needed to
 * add a new device profile, and builds a prefilled GitHub issue requesting it.
 * Only public device/build/kernel data is collected; no serials or accounts.
 */
final class DeviceDiagnostics {

    static final String REPO_URL = "https://github.com/kilvz/RebirthRoot-cm7";
    private static final String ISSUES_URL = REPO_URL + "/issues/new";
    private static final int MAX_ISSUE_BODY = 2500;

    static final class Result {
        final String title;
        final String fullReport;
        final String issueUrl;
        final boolean shellAvailable;

        Result(String title, String fullReport, String issueUrl, boolean shellAvailable) {
            this.title = title;
            this.fullReport = fullReport;
            this.issueUrl = issueUrl;
            this.shellAvailable = shellAvailable;
        }
    }

    private DeviceDiagnostics() {}

    static Result collect(EngineManager engine) {
        boolean shellAvailable = engine != null && engine.hasService();
        StringBuilder shellReport = new StringBuilder();
        if (shellAvailable) {
            try {
                shellReport.append("probe_tracefs_installed=")
                        .append(engine.installProbeTracefsBlocking() ? "yes" : "no")
                        .append('\n');
            } catch (Throwable t) {
                shellReport.append("probe_tracefs_installed=error: ").append(t).append('\n');
            }
            String out = engine.runShellCommandBlocking(buildShellScript());
            if (out != null) shellReport.append(out);
        } else {
            shellReport.append("shell_diagnostics=UNAVAILABLE\n");
            shellReport.append("note=Start Shizuku, allow RebirthRoot access, then tap ")
                    .append("\"Diagnose & request device support\" again for full exploit checks.\n");
        }

        DeviceProfile profile = DeviceProfile.current();
        String title = "Device support request: "
                + safe(Build.MANUFACTURER) + " " + safe(Build.MODEL)
                + " (" + safe(Build.DEVICE) + ") — "
                + safe(System.getProperty("os.version"));
        String report = buildReport(profile, shellReport.toString());
        // GitHub rejects very long /issues/new query URLs with its error page.
        // Keep the URL body as a concise device summary; the full report is
        // copied to the clipboard and the dialog tells the user to paste it.
        String issueBody = buildIssueBody(profile, shellAvailable, shellReport.toString());
        if (issueBody.length() > MAX_ISSUE_BODY) {
            issueBody = issueBody.substring(0, MAX_ISSUE_BODY)
                    + "\n\n...(truncated; full diagnostics copied to clipboard)";
        }
        String url = Uri.parse(ISSUES_URL).buildUpon()
                .appendQueryParameter("title", title)
                .appendQueryParameter("body", issueBody)
                .build()
                .toString();
        return new Result(title, report, url, shellAvailable);
    }

    private static String buildIssueBody(DeviceProfile profile, boolean shellAvailable,
                                         String shellReport) {
        StringBuilder b = new StringBuilder();
        b.append("### Device support request\n");
        b.append("Please add RebirthRoot support for this device.\n\n");
        appendKey(b, "manufacturer", safe(Build.MANUFACTURER));
        appendKey(b, "model", safe(Build.MODEL));
        appendKey(b, "device/product", safe(Build.DEVICE) + " / " + safe(Build.PRODUCT));
        appendKey(b, "firmware/build", safe(Build.DISPLAY) + " / " + safe(Build.ID));
        appendKey(b, "android", safe(Build.VERSION.RELEASE) + " (API " + Build.VERSION.SDK_INT + ")");
        appendKey(b, "security_patch", safe(Build.VERSION.SECURITY_PATCH));
        appendKey(b, "fingerprint", safe(Build.FINGERPRINT));
        appendKey(b, "kernel_release", safe(System.getProperty("os.version")));
        appendKey(b, "abi", TextUtils.join(",", Build.SUPPORTED_ABIS));
        appendKey(b, "profile_match", profile == null ? "none" : profile.id);
        appendKey(b, "profile_exploit_enabled",
                profile == null ? "false" : String.valueOf(profile.hasExploitProfile()));
        appendKey(b, "shizuku_shell", shellAvailable ? "available" : "UNAVAILABLE");
        String btf = findFirstLine(shellReport, "/sys/kernel/btf/vmlinux");
        if (!btf.isEmpty()) appendKey(b, "btf", btf);
        String probe = findLastLineStarting(shellReport, "probe_exit=");
        if (!probe.isEmpty()) appendKey(b, "tracefs_probe", probe);
        b.append('\n');
        b.append("### Full diagnostics\n");
        b.append("The complete RebirthRoot diagnostic report was copied to the clipboard. "
                + "Paste it here before submitting.\n");
        return b.toString();
    }

    private static String findFirstLine(String text, String token) {
        for (String line : text.split("\\R")) {
            if (line.contains(token)) return line.trim();
        }
        return "";
    }

    private static String findLastLineStarting(String text, String prefix) {
        String found = "";
        for (String line : text.split("\\R")) {
            if (line.startsWith(prefix)) found = line.trim();
        }
        return found;
    }

    private static String buildReport(DeviceProfile profile, String shellReport) {
        StringBuilder r = new StringBuilder();
        r.append("### Device support request\n");
        r.append("Please add this device/kernel to RebirthRoot so it can be supported by the exploit/profile list.\n\n");
        r.append("### Device\n");
        appendKey(r, "app", BuildConfig.VERSION_NAME + " (" + BuildConfig.VERSION_CODE + ")");
        appendKey(r, "manufacturer", safe(Build.MANUFACTURER));
        appendKey(r, "brand", safe(Build.BRAND));
        appendKey(r, "model", safe(Build.MODEL));
        appendKey(r, "device", safe(Build.DEVICE));
        appendKey(r, "product", safe(Build.PRODUCT));
        appendKey(r, "hardware", safe(Build.HARDWARE));
        appendKey(r, "board", safe(Build.BOARD));
        appendKey(r, "device_name", safe(Build.DEVICE));
        appendKey(r, "soc", Build.VERSION.SDK_INT >= 31
                ? safe(Build.SOC_MANUFACTURER) + " " + safe(Build.SOC_MODEL)
                : "unknown");
        appendKey(r, "android", safe(Build.VERSION.RELEASE) + " (API " + Build.VERSION.SDK_INT + ")");
        appendKey(r, "security_patch", safe(Build.VERSION.SECURITY_PATCH));
        appendKey(r, "build_display", safe(Build.DISPLAY));
        appendKey(r, "build_id", safe(Build.ID));
        appendKey(r, "fingerprint", safe(Build.FINGERPRINT));
        appendKey(r, "abi", TextUtils.join(",", Build.SUPPORTED_ABIS));
        appendKey(r, "kernel_release", safe(System.getProperty("os.version")));
        appendKey(r, "java_os_arch", safe(System.getProperty("os.arch")));
        appendKey(r, "profile_match", profile == null ? "none" : profile.id);
        appendKey(r, "profile_exploit_enabled",
                profile == null ? "false" : String.valueOf(profile.hasExploitProfile()));
        appendKey(r, "known_profiles",
                "pong=" + DeviceProfile.PONG_KERNEL
                        + " | tetris=" + DeviceProfile.TETRIS_KERNEL
                        + " | cm7=" + DeviceProfile.CM7_KERNEL
                        + " | x6880=" + DeviceProfile.X6880_KERNEL);
        r.append('\n');
        r.append("### What is needed to add this device\n");
        r.append("- Exact kernel image/`vmlinux` + BTF matching the kernel release/fingerprint above.\n");
        r.append("- Kernel symbols/offsets for CVE-2026-143466 (and CVE-2026-143204 fallback), including trace event IDs and struct offsets.\n");
        r.append("- Confirmation that the Shizuku shell can access tracefs triggers/per-CPU raw trace records and io_uring.\n");
        r.append("- A `DeviceProfile` entry and bundled exploit binaries for this device.\n");
        r.append("\n### Shell / exploit-prerequisite diagnostics (Shizuku uid 2000)\n");
        r.append("```\n").append(shellReport).append("```\n");
        r.append("\nNo serial number, IMEI, account, or other personal identifier is collected.\n");
        return r.toString();
    }

    private static void appendKey(StringBuilder out, String key, String value) {
        out.append("- ").append(key).append(": ").append(value).append('\n');
    }

    private static String safe(String value) {
        if (value == null) return "";
        return value.replace("\r", " ").replace("\n", " ").trim();
    }

    private static String buildShellScript() {
        String[] lines = new String[]{
                "echo '## shell'",
                "id 2>&1",
                "echo \"selinux=$(getenforce 2>&1)\"",
                "echo \"context=$(cat /proc/self/attr/current 2>&1)\"",
                "echo \"arch=$(uname -m 2>&1)\"",
                "echo \"uname=$(uname -a 2>&1)\"",
                "echo \"proc_version=$(cat /proc/version 2>&1)\"",
                "echo \"page_size=$(getconf PAGE_SIZE 2>&1)\"",
                "echo \"uptime=$(cat /proc/uptime 2>&1)\"",
                "echo '## btf'",
                "wc -c /sys/kernel/btf/vmlinux 2>&1",
                "sha256sum /sys/kernel/btf/vmlinux 2>&1",
                "echo '## tracefs events'",
                "TR=/sys/kernel/tracing",
                "[ -d \"$TR\" ] || TR=/sys/kernel/debug/tracing",
                "echo \"trace_root=$TR\"",
                "ls -ldZ \"$TR\" 2>&1",
                "for e in kmem/mm_page_alloc kmem/kmem_cache_alloc sock/inet_sock_set_state sched/sched_switch kmem/rss_stat; do printf 'event_%s=' \"$e\"; cat \"$TR/events/$e/id\" 2>&1; done",
                "echo '## tracefs probe'",
                "if [ -x /data/local/tmp/rebirthroot/probe_tracefs ]; then /data/local/tmp/rebirthroot/probe_tracefs 2>&1; echo \"probe_exit=$?\"; else echo probe_tracefs_missing; fi",
                "rm -f /data/local/tmp/rebirthroot/probe_tracefs 2>/dev/null",
                "echo '## sysctls'",
                "for f in /proc/sys/kernel/io_uring_disabled /proc/sys/kernel/kptr_restrict /proc/sys/kernel/dmesg_restrict /proc/sys/kernel/perf_event_paranoid /proc/sys/kernel/unprivileged_bpf_disabled /proc/sys/kernel/randomize_va_space /proc/sys/kernel/unprivileged_userns_clone /proc/sys/net/core/optmem_max /proc/sys/kernel/yama/ptrace_scope /proc/sys/kernel/tainted /proc/sys/vm/mmap_min_addr; do printf '%s=' \"$f\"; cat \"$f\" 2>&1; done",
                "echo '## kallsyms'",
                "head -3 /proc/kallsyms 2>&1",
                "grep -E ' (init_task|prepare_creds|commit_creds|selinux_state)$' /proc/kallsyms 2>&1 | head -5",
                "echo '## slabinfo'",
                "grep -E '^(skbuff_fclone_cache|skbuff_head_cache|kmalloc-(1k|2k|512|256)|TCPv6|TCP|cred_jar) ' /proc/slabinfo 2>&1",
                "echo '## kernel config'",
                "if [ -r /proc/config.gz ]; then zcat /proc/config.gz 2>/dev/null | grep -E '^(CONFIG_ARM64_VA_BITS|CONFIG_ARM64_4K_PAGES|CONFIG_ARM64_16K_PAGES|CONFIG_ARM64_64K_PAGES|CONFIG_CFI_CLANG|CONFIG_CFI_PERMISSIVE|CONFIG_KASAN|CONFIG_KCSAN|CONFIG_DEBUG_INFO_BTF|CONFIG_RANDOMIZE_BASE|CONFIG_KALLSYMS|CONFIG_KALLSYMS_ALL|CONFIG_IO_URING|CONFIG_BPF_UNPRIV_DEFAULT_OFF|CONFIG_USERFAULTFD|CONFIG_STATIC_USERMODEHELPER)=' 2>&1; else echo proc_config_gz=unreadable; fi",
                "echo '## props'",
                "for p in ro.product.manufacturer ro.product.brand ro.product.model ro.product.device ro.product.name ro.product.board ro.product.hardware ro.build.display.id ro.build.id ro.build.fingerprint ro.build.version.release ro.build.version.sdk ro.build.version.security_patch ro.build.type ro.build.tags ro.debuggable ro.secure ro.boot.hardware ro.boot.board ro.boot.slot_suffix ro.boot.verifiedbootstate ro.boot.flash.locked ro.soc.model ro.soc.manufacturer ro.hardware ro.kernel.version ro.product.cpu.abi ro.product.cpu.abilist ro.product.cpu.abilist64 ro.kernel.qemu; do printf '%s=' \"$p\"; getprop \"$p\" 2>&1; done",
                "echo '## cpu'",
                "grep -m1 -E '^(Hardware|Processor|model name|Features)' /proc/cpuinfo 2>&1",
                "echo \"cpu_count=$(grep -c '^processor' /proc/cpuinfo 2>&1)\"",
                "echo '## memory'",
                "grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>&1",
                "echo '## root transport binaries'",
                "ls -lZ /system/bin/ueventd /system/bin/su 2>&1"
        };
        StringBuilder out = new StringBuilder();
        for (String line : lines) out.append(line).append('\n');
        return out.toString();
    }
}
