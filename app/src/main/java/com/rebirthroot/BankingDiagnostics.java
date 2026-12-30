package com.rebirthroot;

import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Read-only banking/root-detection diagnosis from two contexts:
 *  1. the app process itself (untrusted_app, same visibility model as banking apps)
 *  2. root/Shizuku shell state (KazeSU, KazeZygisk, SUSFS, crash buffer)
 *
 * Intended for a user-triggered "Diagnose banking compatibility" button only.
 */
final class BankingDiagnostics {

    interface RootRunner {
        String run(String script, int timeoutMs);
    }

    static final class Result {
        final String report;
        final String savedPath;

        Result(String report, String savedPath) {
            this.report = report;
            this.savedPath = savedPath;
        }
    }

    static final String REPORT_FILENAME = "RebirthRoot-banking-diag.txt";

    private static final String[] SUSPECT_PATHS = {
            "/data/system/kazezygisk",
            "/data/system/kazezygisk/config.prop",
            "/data/system/kazezygisk/lib64/libkazezygisk.so",
            "/data/adb",
            "/data/adb/ksu",
            "/data/adb/ksud",
            "/data/adb/ksu/bin/ksud",
            "/data/adb/ksu/stealth",
            "/data/adb/ksu/kazezygisk",
            "/data/adb/modules",
            "/data/adb/modules/zygisk_vector",
            "/data/adb/modules/zygisk_vector/module.prop",
            "/data/adb/modules/kazezygisk_hide",
            "/data/adb/modules/kazezygisk_hide/android14-6.1_susfs_guard_lkm.ko",
            "/data/adb/lspd",
            "/data/adb/lspd/log",
            "/data/misc/lspd",
            "/data/adb/big_brother",
            "/data/adb/big_brother_direct",
            "/data/adb/magisk",
            "/data/local/tmp/rebirthroot",
            "/data/local/tmp/rebirthroot/ksud",
            "/data/local/tmp/rebirthroot/pwn_stage",
            "/data/local/tmp/rebirthroot/rebirth_su",
            "/data/local/tmp/rebirthroot/android14-6.1_kernelsu.ko",
            "/data/local/tmp/rebirthroot/android14-6.1_susfs_guard_lkm.ko",
            "/data/local/tmp/rebirthroot/amwait",
            "/data/local/tmp/rebirthroot/amwait/am",
            "/data/local/tmp/rebirthroot/amwait.log",
            "/data/local/tmp/rebirthroot/last_engine.log",
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/bin/ksud"
    };

    private static final String[] PACKAGE_CHECKS = {
            "com.kazesu.manager",
            "com.rebirthroot",
            "org.matrix.vector.manager",
            "org.lsposed.manager",
            "moe.shizuku.privileged.api",
            "com.android.shell"
    };

    private static final String[] PROP_KEYS = {
            "ro.build.display.id",
            "ro.build.fingerprint",
            "ro.build.tags",
            "ro.build.type",
            "ro.debuggable",
            "ro.secure",
            "ro.boot.verifiedbootstate",
            "ro.boot.flash.locked",
            "ro.boot.vbmeta.device_state",
            "ro.boot.veritymode",
            "ro.kernel.qemu",
            "init.svc.adbd",
            "sys.usb.state"
    };

    private BankingDiagnostics() {}

    static Result collect(Context context, RootRunner rootRunner) {
        final List<String> suspects = new ArrayList<>();
        final List<String> timingSummary = new ArrayList<>();
        final List<String> visiblePaths = new ArrayList<>();
        final List<String> mapHits = new ArrayList<>();
        final List<String> mountHits = new ArrayList<>();
        final List<String> nonAllowedMountHits = new ArrayList<>();
        final List<String> packageHits = new ArrayList<>();
        final List<String> kernelHits = new ArrayList<>();
        final List<String> vectorHits = new ArrayList<>();
        final StringBuilder sections = new StringBuilder();

        final int cpu = pickCpu();
        final File bin = new File(context.getApplicationInfo().nativeLibraryDir, "librootdiag.so");
        final int appUid = android.os.Process.myUid();

        // ---------- 1. App-context Duck timing ----------
        sections.append("\n### 1. DUCK TIMING — APP CONTEXT (untrusted_app)\n");
        String appTiming;
        if (!bin.isFile()) {
            appTiming = "ROOTDIAG_BINARY_MISSING path=" + bin.getAbsolutePath() + "\n";
        } else {
            appTiming = runProcess(new String[]{
                    bin.getAbsolutePath(), "timing", "--samples", "10000", "--cpu", String.valueOf(cpu)
            }, 60_000);
        }
        sections.append(appTiming);
        parseTiming(appTiming, "app", timingSummary, suspects, false);

        // ---------- 2. App-context path visibility ----------
        sections.append("\n### 2. DETECTABLE ROOT PATHS — APP CONTEXT (stat/open/errno)\n");
        String appPaths;
        if (!bin.isFile()) {
            appPaths = "ROOTDIAG_BINARY_MISSING path=" + bin.getAbsolutePath() + "\n";
        } else {
            List<String> cmd = new ArrayList<>();
            cmd.add(bin.getAbsolutePath());
            cmd.add("paths");
            cmd.addAll(Arrays.asList(SUSPECT_PATHS));
            appPaths = runProcess(cmd.toArray(new String[0]), 20_000);
        }
        sections.append(appPaths);
        parsePaths(appPaths, visiblePaths, suspects);

        // ---------- 3. App self / proc / SELinux / props / packages ----------
        sections.append("\n### 3. APP SELF, MAPS, MOUNTS, SELINUX, PROPS, PACKAGES\n");
        String selfContext = readSmall("/proc/self/attr/current", 512).trim();
        String appEnforce = readSmall("/sys/fs/selinux/enforce", 64).trim();
        String policyProbe = probeReadable("/sys/fs/selinux/policy");
        sections.append("app_uid=").append(appUid).append('\n');
        sections.append("app_selinux_context=").append(selfContext).append('\n');
        sections.append("app_getenforce=").append(runProcess(
                new String[]{"/system/bin/getenforce"}, 3_000).trim()).append('\n');
        sections.append("selinuxfs_enforce_read=").append(appEnforce).append('\n');
        sections.append("selinuxfs_policy=").append(policyProbe).append('\n');
        String procModulesProbe = probeReadable("/proc/modules");
        String procKallsymsProbe = probeReadable("/proc/kallsyms");
        sections.append("proc_modules=").append(procModulesProbe).append('\n');
        sections.append("proc_kallsyms=").append(procKallsymsProbe).append('\n');
        if ("readable".equals(procModulesProbe)) {
            suspects.add("PROC: /proc/modules is readable from app context");
        }
        if ("readable".equals(procKallsymsProbe)) {
            suspects.add("PROC: /proc/kallsyms is readable from app context");
        }
        appendStatusSection(sections, "/proc/self/status", "app_status");

        String maps = readFileLimited("/proc/self/maps", 1024 * 1024);
        List<String> filteredMaps = filterLines(maps, true, context, 140);
        sections.append("### /proc/self/maps suspicious matches (").append(filteredMaps.size()).append(")\n");
        for (String line : filteredMaps) {
            sections.append(line).append('\n');
            mapHits.add(line);
        }
        if (!filteredMaps.isEmpty()) {
            suspects.add("MAPS: " + filteredMaps.size()
                    + " suspicious mapping line(s) visible in /proc/self/maps (first: "
                    + shorten(filteredMaps.get(0), 160) + ")");
        }

        String mounts = readFileLimited("/proc/self/mountinfo", 1024 * 1024);
        List<String> filteredMounts = filterLines(mounts, false, context, 100);
        sections.append("### /proc/self/mountinfo suspicious matches (")
                .append(filteredMounts.size()).append(")\n");
        for (String line : filteredMounts) {
            sections.append(line).append('\n');
            mountHits.add(line);
        }
        if (!filteredMounts.isEmpty()) {
            // RebirthRoot's UID is allowlisted, so mount_hide may still show
            // module mounts here. Only the non-allowlisted probe flags suspects.
            sections.append("### mountinfo note: visible to allowlisted RebirthRoot UID; see NONALLOWLISTED MOUNTS\n");
        }

        String allProps = runProcess(new String[]{"/system/bin/getprop"}, 4_000);
        sections.append("### selected props\n");
        for (String key : PROP_KEYS) {
            String value = findProperty(allProps, key);
            sections.append(key).append('=').append(value).append('\n');
            if (("ro.debuggable".equals(key) && "1".equals(value))
                    || ("ro.secure".equals(key) && "0".equals(value))
                    || ("ro.build.tags".equals(key) && value.contains("test-keys"))) {
                suspects.add("PROP: " + key + "=" + value);
            }
        }

        sections.append("### package visibility from app\n");
        PackageManager pm = context.getPackageManager();
        for (String pkg : PACKAGE_CHECKS) {
            boolean visible;
            try {
                pm.getPackageInfo(pkg, 0);
                visible = true;
            } catch (Throwable t) {
                visible = false;
            }
            sections.append("package_").append(pkg).append('=')
                    .append(visible ? "visible" : "hidden").append('\n');
            if (visible && ("com.kazesu.manager".equals(pkg)
                    || "org.matrix.vector.manager".equals(pkg)
                    || "com.rebirthroot".equals(pkg)
                    || "org.lsposed.manager".equals(pkg))) {
                packageHits.add(pkg);
                suspects.add("PACKAGE: app can see installed package " + pkg);
            }
        }

        // ---------- 4. Root/shell state ----------
        sections.append("\n### 4. ROOT/SHELL STATE (read-only)\n");
        String rootOut = "";
        String rootTiming = "";
        String kazeConfig = "";
        String kazeStatus = "";
        String features = "";
        String stealth = "";
        String bankCrash = "";
        String amwait = "";
        String susfsSection = "";
        String labelsSection = "";
        String kernelVisSection = "";
        String nonAllowedPaths = "";
        String nonAllowedMounts = "";
        String vectorHealth = "";
        String rootTimingNonAllow = "";
        String adbEnabledRoot = "";
        String devSettingsRoot = "";
        if (rootRunner != null) {
            try {
                rootOut = rootRunner.run(buildRootScript(bin.getAbsolutePath(), cpu), 55_000);
            } catch (Throwable t) {
                rootOut = "ROOT_RUNNER_ERROR: " + t + "\n";
            }
            if (rootOut == null) rootOut = "";
            rootTiming = extractSection(rootOut, "## ROOT TIMING", "ROOTDIAG_TIMING_RC=", true);
            rootTimingNonAllow = extractSection(rootOut, "## ROOT TIMING BANKLIKE",
                    "BANKLIKE_TIMING_RC=", false);
            kazeConfig = extractSection(rootOut, "## KAZEZYGISK CONFIG", "## KAZEZYGISK STATUS", false);
            kazeStatus = extractSection(rootOut, "## KAZEZYGISK STATUS", "## SUSFS", false);
            susfsSection = extractSection(rootOut, "## SUSFS", "## FEATURES", false);
            features = extractSection(rootOut, "## FEATURES", "## LABELS", false);
            labelsSection = extractSection(rootOut, "## LABELS", "## AMWAIT LOG", false);
            stealth = firstLineAfter(rootOut, "stealth=");
            adbEnabledRoot = valueAfter(rootOut, "adb_enabled=");
            devSettingsRoot = valueAfter(rootOut, "development_settings_enabled=");
            kernelVisSection = extractSection(rootOut, "## KERNEL VISIBILITY", "## NONALLOWLISTED PATHS", false);
            nonAllowedPaths = extractSection(rootOut, "## NONALLOWLISTED PATHS", "## NONALLOWLISTED MOUNTS", false);
            nonAllowedMounts = extractSection(rootOut, "## NONALLOWLISTED MOUNTS", "## VECTOR HEALTH", false);
            vectorHealth = extractSection(rootOut, "## VECTOR HEALTH", "## BANK CRASH LOG", false);
            bankCrash = extractSection(rootOut, "## BANK CRASH LOG", "## KPROBES", false);
            amwait = extractSection(rootOut, "## AMWAIT LOG", "## MODULES", false);
        } else {
            rootOut = "ROOT_RUNNER_UNAVAILABLE\n";
        }
        sections.append(truncate(rootOut, 120_000));

        parseTiming(rootTiming, "root", timingSummary, suspects, false);
        parseTiming(rootTimingNonAllow, "bank-like unmarked", timingSummary, suspects, true);
        if (rootTiming.trim().isEmpty() || !rootTiming.contains("ROOTDIAG_TIMING")) {
            timingSummary.add("TIMING(root): UNAVAILABLE (root shell timing helper did not run)");
        }
        if (rootTimingNonAllow.trim().isEmpty() || !rootTimingNonAllow.contains("ROOTDIAG_TIMING")) {
            timingSummary.add("TIMING(bank-like unmarked): UNAVAILABLE (as-uid timing helper did not run)");
        }
        if (!kazeConfig.trim().isEmpty()) {
            String line = compact(kazeConfig);
            summaryAddKazeConfig(suspects, line);
            sections.append("\n### parsed KazeZygisk config\n").append(line).append('\n');
        }
        String kzCompact = compact(kazeStatus);
        if (!kzCompact.isEmpty()) {
            if (kzCompact.contains("\"enabled\":true")) {
                if (!kzCompact.contains("\"fully_active\":true")) {
                    suspects.add("KAZEZYGISK: enabled but fully_active=false (rearm/injection not complete)");
                }
                if (!kzCompact.contains("\"zygote_injected\":true")) {
                    suspects.add("KAZEZYGISK: enabled but zygote_injected=false (new app processes are not injected)");
                }
            }
        }
        String susfsLine = firstNonEmptyLine(susfsSection);
        boolean susfsActive = susfsLine.toLowerCase(Locale.ROOT).contains("true");
        if (!susfsActive) {
            suspects.add("SUSFS: not active (susfs status="
                    + (susfsLine.isEmpty() ? "?" : susfsLine) + ")");
        }
        String kazeLabel = extractKazezygiskLabel(labelsSection);
        if (kazeLabel.contains("keystore_data_file")) {
            suspects.add("HIDE MODE: /data/system/kazezygisk label is " + kazeLabel
                    + " (manual label) instead of system_file + SUSFS");
        } else if (!kazeLabel.isEmpty() && !kazeLabel.contains("system_file")) {
            suspects.add("HIDE MODE: /data/system/kazezygisk has unexpected label " + kazeLabel);
        }
        Map<String, String> featureMap = parseFeatureValues(features);
        if (featureMap.containsKey("selinux_hide")
                && !"1".equals(featureMap.get("selinux_hide"))) {
            suspects.add("SELINUX: KazeSU selinux_hide=" + featureMap.get("selinux_hide")
                    + " (expected 1)");
        }
        if (!featureMap.isEmpty()) {
            sections.append("### parsed feature values\n").append(featureMap).append('\n');
        }
        parseKernelVisibility(kernelVisSection, kernelHits, suspects);
        List<String> nonAllowedHits = new ArrayList<>();
        parseNonAllowedPaths(nonAllowedPaths, nonAllowedHits, suspects);
        parseNonAllowedMounts(nonAllowedMounts, nonAllowedMountHits, suspects);
        parseVectorHealth(vectorHealth, vectorHits, suspects);
        if ("1".equals(adbEnabledRoot)) {
            suspects.add("ADB: settings global adb_enabled=1 (USB debugging enabled)");
        }
        if ("1".equals(devSettingsRoot)) {
            suspects.add("ADB: settings global development_settings_enabled=1 (Developer options enabled)");
        }
        if (stealth != null && !stealth.isEmpty()) {
            sections.append("### parsed stealth\n").append(stealth).append('\n');
        }
        if (!amwait.trim().isEmpty()) {
            sections.append("### parsed amwait.log\n").append(truncate(amwait, 2000)).append('\n');
            if (amwait.contains("amwait skip: kazezygisk not enabled")) {
                suspects.add("AMWAIT: race guard skipped (amwait skip: kazezygisk not enabled)");
            }
        }
        if (!bankCrash.trim().isEmpty()) {
            String crash = truncate(bankCrash, 8000);
            sections.append("### parsed bank crash log\n").append(crash).append('\n');
            if (bankCrash.contains("attachBaseContext") || bankCrash.contains("NullPointerException")
                    || bankCrash.contains("FATAL EXCEPTION")) {
                suspects.add("BANK CRASH: crash buffer still has a banking-app exception "
                        + "(see bank crash section; attachBaseContext="
                        + bankCrash.contains("attachBaseContext") + ")");
            }
        }

        // ---------- Summary ----------
        StringBuilder out = new StringBuilder();
        out.append("=== REBIRTHROOT BANKING COMPATIBILITY DIAGNOSIS ===\n");
        out.append("time=").append(new java.util.Date()).append('\n');
        out.append("app=").append(BuildConfig.VERSION_NAME).append(" (").append(BuildConfig.VERSION_CODE).append(")\n");
        out.append("device=").append(safe(Build.MANUFACTURER)).append(' ').append(safe(Build.MODEL))
                .append(" device=").append(safe(Build.DEVICE)).append(" android=")
                .append(safe(Build.VERSION.RELEASE)).append(" api=").append(Build.VERSION.SDK_INT).append('\n');
        out.append("kernel=").append(safe(System.getProperty("os.version"))).append('\n');
        out.append("app_uid=").append(appUid).append(" app_context=").append(selfContext)
                .append(" pinned_cpu=").append(cpu).append('\n');
        out.append("report_mode=read-only (app context + root/shell context)\n");
        out.append("\n=== SUSPECT SUMMARY ===\n");
        out.append("TIMING (Duck rule >7000 anomalies; 10000 samples):\n");
        if (timingSummary.isEmpty()) out.append("  (no timing result)\n");
        for (String t : timingSummary) out.append("  ").append(t).append('\n');
        out.append("APP-VISIBLE ROOT PATHS (RebirthRoot UID is KazeSU-allowlisted; informational): ");
        if (visiblePaths.isEmpty()) out.append("none\n");
        else {
            out.append(visiblePaths.size()).append(" visible\n");
            for (String p : visiblePaths) out.append("  - ").append(p).append('\n');
        }
        out.append("MAPS: ").append(mapHits.isEmpty() ? "clean" : mapHits.size() + " suspicious line(s)").append('\n');
        out.append("MOUNTS (allowlisted app, informational): ")
                .append(mountHits.isEmpty() ? "clean" : mountHits.size() + " line(s)").append('\n');
        out.append("NONALLOWLISTED MOUNTS (uid 10999): ")
                .append(nonAllowedMountHits.isEmpty() ? "hidden/clean"
                        : TextJoin(nonAllowedMountHits, "; ")).append('\n');
        out.append("ADB: adb_enabled=").append(adbEnabledRoot.isEmpty() ? "?" : adbEnabledRoot)
                .append(" development_settings_enabled=")
                .append(devSettingsRoot.isEmpty() ? "?" : devSettingsRoot).append('\n');
        out.append("PACKAGES: ").append(packageHits.isEmpty() ? "no suspicious manager package visible"
                : TextJoin(packageHits, ", ")).append('\n');
        out.append("SELINUX: app_context=").append(selfContext)
                .append(" enforce=").append(appEnforce.isEmpty() ? "?" : appEnforce)
                .append(" policy=").append(policyProbe).append('\n');
        out.append("PROC VISIBILITY: /proc/modules=").append(procModulesProbe)
                .append(" /proc/kallsyms=").append(procKallsymsProbe).append('\n');
        out.append("SUSFS: ").append(susfsActive ? "active" : "inactive")
                .append(susfsLine.isEmpty() ? "" : " (status=" + susfsLine + ")").append('\n');
        if (!kazeLabel.isEmpty()) {
            out.append("KAZEZYGISK LABEL: ").append(kazeLabel).append('\n');
        }
        if (!kazeConfig.trim().isEmpty()) {
            out.append("KAZEZYGISK CONFIG: ").append(compact(kazeConfig)).append('\n');
        }
        if (!kazeStatus.trim().isEmpty()) {
            out.append("KAZEZYGISK STATUS: ").append(compact(kazeStatus)).append('\n');
        }
        if (!featureMap.isEmpty()) {
            out.append("KSU FEATURES: ").append(featureMap).append('\n');
        } else if (!features.trim().isEmpty()) {
            out.append("KSU FEATURES: ").append(compact(features)).append('\n');
        }
        if (stealth != null && !stealth.isEmpty()) out.append("KAZESU ").append(stealth).append('\n');
        out.append("KERNEL VISIBILITY (non-allowlisted uid 10999): ")
                .append(kernelHits.isEmpty() ? "hidden" : TextJoin(kernelHits, "; ")).append('\n');
        out.append("NONALLOWLISTED PATHS (uid 10999): ")
                .append(nonAllowedHits.isEmpty() ? "hidden" : TextJoin(nonAllowedHits, "; ")).append('\n');
        out.append("VECTOR: ").append(vectorHits.isEmpty() ? "no health data" : TextJoin(vectorHits, " "))
                .append('\n');
        out.append("AMWAIT: ").append(amwait.trim().isEmpty() ? "no log" : compact(amwait)).append('\n');
        out.append("\nSUSPECTS:\n");
        if (suspects.isEmpty()) {
            out.append("  - none flagged by these checks (timing/path/maps/selinux); review raw sections below.\n");
        } else {
            for (String s : suspects) out.append("  - ").append(s).append('\n');
        }
        out.append(sections);

        String report = out.toString();
        String saved = saveReport(context, report);
        return new Result(report, saved);
    }

    static Result failure(Context context, String message) {
        String report = "=== REBIRTHROOT BANKING COMPATIBILITY DIAGNOSIS ===\n"
                + "Diagnosis failed: " + message + "\n";
        return new Result(report, saveReport(context, report));
    }

    private static void parseTiming(String output, String scope, List<String> summary,
                                    List<String> suspects, boolean bankLike) {
        if (output == null || output.isEmpty()) {
            summary.add("TIMING(" + scope + "): unavailable");
            return;
        }
        if (bankLike && output.contains("ROOTDIAG_UNMARK") && !output.contains("rc=0")) {
            suspects.add("TIMING(bank-like): KazeSU mark unset failed; measurement still includes hooks");
        }
        boolean found = false;
        for (String line : output.split("\\R")) {
            if (!line.startsWith("TIMING ")) continue;
            if (!line.contains("label=duck_exact") && !line.contains("label=duck_args")) continue;
            found = true;
            String label = token(line, "label");
            String anomalies = token(line, "anomalies");
            String threshold = token(line, "threshold");
            String verdict = token(line, "verdict");
            String aMax = token(line, "a_max");
            String bMax = token(line, "b_max");
            String p50a = token(line, "a_p50");
            String p50b = token(line, "b_p50");
            String max = "";
            try {
                max = String.valueOf(Math.max(Long.parseLong(aMax), Long.parseLong(bMax)));
            } catch (Throwable ignored) {}
            String text = "TIMING(" + scope + ") label=" + label + " verdict=" + verdict
                    + " anomalies=" + anomalies + "/10000 threshold=" + threshold
                    + " p50A=" + p50a + " p50B=" + p50b + " max=" + max
                    + (bankLike ? "" : " [informational: marked/allowlisted context]");
            summary.add(text);
            if (bankLike && "SUSPECT".equalsIgnoreCase(verdict)) suspects.add(text);
        }
        if (!found) summary.add("TIMING(" + scope + "): unavailable/no timing output");
    }

    private static void parsePaths(String output, List<String> visible, List<String> suspects) {
        if (output == null) return;
        for (String line : output.split("\\R")) {
            if (!line.startsWith("PATH ")) continue;
            String path = quotedValue(line, "path=");
            if (path == null) continue;
            if (line.contains(" stat=OK")) {
                String mode = token(line, "mode");
                String uid = token(line, "uid");
                String gid = token(line, "gid");
                String open = token(line, "open");
                String desc = path + " (mode=" + mode + " uid=" + uid + " gid=" + gid + " open=" + open + ")";
                visible.add(desc);
                boolean openOk = "OK".equals(open);
                boolean allowlistedSusfsPath = path.equals("/data/system/kazezygisk")
                        || path.startsWith("/data/system/kazezygisk/");
                boolean staging = path.equals("/data/local/tmp/rebirthroot")
                        || path.startsWith("/data/local/tmp/rebirthroot/");
                if (openOk && !allowlistedSusfsPath && !staging) {
                    suspects.add("APP CAN OPEN: " + desc);
                }
            }
        }
    }

    private static void parseNonAllowedPaths(String output, List<String> hits, List<String> suspects) {
        if (output == null) return;
        for (String line : output.split("\\R")) {
            if (!line.startsWith("PATH ")) continue;
            String path = quotedValue(line, "path=");
            if (path == null) continue;
            boolean statOk = line.contains(" stat=OK");
            boolean openOk = line.contains(" open=OK");
            if (path.equals("/data/system/kazezygisk")
                    || path.startsWith("/data/system/kazezygisk/")) {
                if (statOk) {
                    String desc = path + " stat=OK" + (openOk ? " open=OK" : "");
                    hits.add(desc);
                    suspects.add("NONALLOWLISTED PATH: " + desc + " (SUSFS should hide from app uids)");
                }
            } else if (path.startsWith("/data/local/tmp/rebirthroot") && openOk) {
                String desc = path + " open=OK";
                hits.add(desc);
                suspects.add("NONALLOWLISTED PATH: " + desc);
            }
        }
    }

    private static void summaryAddKazeConfig(List<String> suspects, String line) {
        if (line.contains("\"anonymous_memory\":\"0\"")) {
            suspects.add("KAZEZYGISK: anonymous_memory=0 (module mappings not hidden in /proc/self/maps)");
        }
        if (line.contains("\"custom_linker\":\"0\"")) {
            suspects.add("KAZEZYGISK: custom_linker=0 (modules not loaded through anonymous custom linker)");
        }
    }

    private static void appendStatusSection(StringBuilder out, String path, String label) {
        String text = readFileLimited(path, 256 * 1024);
        out.append("### ").append(label).append(" (").append(path).append(")\n");
        for (String line : text.split("\\R")) {
            if (line.startsWith("TracerPid:")
                    || line.startsWith("Seccomp:")
                    || line.startsWith("NoNewPrivs:")
                    || line.startsWith("CapEff:")
                    || line.startsWith("CapPrm:")
                    || line.startsWith("Uid:")
                    || line.startsWith("Gid:")) {
                out.append(line.trim()).append('\n');
            }
        }
    }

    private static List<String> filterLines(String text, boolean maps, Context context, int limit) {
        List<String> result = new ArrayList<>();
        if (text == null) return result;
        String ownPackage = context.getPackageName();
        String sourceDir = context.getApplicationInfo().sourceDir;
        String nativeDir = context.getApplicationInfo().nativeLibraryDir;
        String[] tokens = maps
                ? new String[]{"kazezygisk", "libzygisk", "zygisk", "lspd", "lsposed", "magisk",
                "kernelsu", "susfs", "/data/adb", "/data/local/tmp/rebirthroot", "ksud"}
                : new String[]{"kazezygisk", "zygisk", "vector", "lspd", "magisk",
                "kernelsu", "susfs", "/data/adb", "ksud", "worker"};
        for (String line : text.split("\\R")) {
            if (line.isEmpty()) continue;
            if (maps && (line.contains(ownPackage)
                    || (sourceDir != null && line.contains(sourceDir))
                    || (nativeDir != null && line.contains(nativeDir)))) {
                continue;
            }
            String lower = line.toLowerCase(Locale.ROOT);
            boolean hit = false;
            for (String token : tokens) {
                if (lower.contains(token)) {
                    hit = true;
                    break;
                }
            }
            if (hit) {
                result.add(shorten(line, 500));
                if (result.size() >= limit) break;
            }
        }
        return result;
    }

    private static String buildRootScript(String binPath, int cpu) {
        String qbin = shellQuote(binPath);
        StringBuilder s = new StringBuilder();
        s.append("echo '## ROOT SHELL IDENTITY'\n");
        s.append("id 2>&1\n");
        s.append("echo \"selinux=$(getenforce 2>&1)\"\n");
        s.append("echo \"context=$(cat /proc/self/attr/current 2>&1)\"\n");
        s.append("echo \"adb_enabled=$(settings get global adb_enabled 2>&1)\"\n");
        s.append("echo \"development_settings_enabled=$(settings get global development_settings_enabled 2>&1)\"\n");
        s.append("KSUD=/data/adb/ksud\n");
        s.append("[ -x \"$KSUD\" ] || KSUD=/data/adb/ksu/bin/ksud\n");
        s.append("[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/rebirthroot/ksud\n");
        s.append("RD_BIN=").append(qbin).append("\n");
        s.append("echo '## KAZEZYGISK CONFIG'\n");
        s.append("[ -n \"$KSUD\" ] && \"$KSUD\" kazezygisk config get 2>&1\n");
        s.append("echo '## KAZEZYGISK STATUS'\n");
        s.append("[ -n \"$KSUD\" ] && \"$KSUD\" kazezygisk status 2>&1\n");
        s.append("echo '## SUSFS'\n");
        s.append("[ -n \"$KSUD\" ] && \"$KSUD\" susfs status 2>&1\n");
        s.append("echo \"susfs_config=$(cat /data/adb/ksu/susfs_config 2>&1)\"\n");
        s.append("echo '## FEATURES'\n");
        s.append("for id in selinux_hide avc_spoof mount_hide kernel_umount su_compat sulog adb_root shell_su_adb_only; do ");
        s.append("V=$([ -n \"$KSUD\" ] && \"$KSUD\" feature get \"$id\" 2>&1 | sed -n 's/^Value:[[:space:]]*//p' | head -1); ");
        s.append("echo \"feature_${id}=$V\"; done\n");
        s.append("echo \"stealth=$(cat /data/adb/ksu/stealth 2>&1)\"\n");
        s.append("echo '## LABELS'\n");
        s.append("ls -ldZ /data/system/kazezygisk /data/system/kazezygisk/config.prop /data/adb/modules /data/adb/modules/zygisk_vector /data/adb/modules/kazezygisk_hide /data/adb/big_brother /data/adb/big_brother_direct /data/local/tmp/rebirthroot /data/local/tmp/rebirthroot/amwait /data/local/tmp/rebirthroot/amwait.log /data/local/tmp/rebirthroot/amwait/am /system/bin/su /data/adb/ksud 2>&1\n");
        s.append("echo '## AMWAIT LOG'\n");
        s.append("cat /data/local/tmp/rebirthroot/amwait.log 2>&1\n");
        s.append("echo '## MODULES'\n");
        s.append("cat /proc/modules 2>&1 | head -20\n");
        s.append("echo '## PROCESSES'\n");
        s.append("ps -A -o PID,PPID,NAME,ARGS 2>&1 | grep -iE 'kaze|zygisk|vector|lspd|ksud|magisk|rebirth|big_brother|bbd' | head -60\n");
        s.append("echo '## KERNEL VISIBILITY'\n");
        s.append("echo \"hide_modules=$(cat /sys/module/susfs_guard_lkm/parameters/hide_modules 2>&1 | tr '\\n' '|')\"\n");
        s.append("\"$RD_BIN\" paths --as-uid 10999 /sys/module/susfs_guard_lkm /sys/module/kernelsu /sys/module/susfs 2>&1\n");
        s.append("echo '## NONALLOWLISTED PATHS'\n");
        s.append("\"$RD_BIN\" paths --as-uid 10999 /data/system/kazezygisk /data/system/kazezygisk/config.prop /data/system/kazezygisk/lib64/libkazezygisk.so /data/local/tmp/rebirthroot 2>&1\n");
        s.append("echo '## NONALLOWLISTED MOUNTS'\n");
        s.append("\"$RD_BIN\" mountinfo --as-uid 10999 2>&1\n");
        s.append("echo '## VECTOR HEALTH'\n");
        s.append("echo \"vector_proc=$(ps -A -o NAME,ARGS 2>/dev/null | grep -c '[v]ectord')\"\n");
        s.append("if [ -x /data/adb/modules/zygisk_vector/cli ]; then /data/adb/modules/zygisk_vector/cli status 2>&1; else echo vector_cli=missing; fi\n");
        s.append("ls -lt /data/adb/lspd/log 2>&1 | head -6\n");
        s.append("VLOG=$(ls -t /data/adb/lspd/log/verbose_*.log 2>/dev/null | head -1)\n");
        s.append("if [ -n \"$VLOG\" ]; then echo \"vector_log=$VLOG\"; ");
        s.append("grep -E 'Vector daemon started|Injected Vector framework|System server process detected|No Vector module|hook_plt failed|received [0-9]+ module|VectorNativeDaemon|dlopen error|injected, version|rearm:' \"$VLOG\" 2>/dev/null | tail -40; ");
        s.append("MC=$(grep -c 'modloader: zygisk-module loaded' \"$VLOG\" 2>/dev/null); echo \"modloader_count=$MC\"; ");
        s.append("grep -E 'modloader: zygisk-module loaded' \"$VLOG\" 2>/dev/null | tail -6; ");
        s.append("else echo vector_log=missing; fi\n");
        s.append("echo '## BANK CRASH LOG'\n");
        s.append("logcat -d -b crash -t 250 2>&1 | grep -E 'bcadigital|bri\\.brimo|telkomselcm|FATAL EXCEPTION|Caused by:|NullPointerException|attachBaseContext|YQ\\.' | tail -100\n");
        s.append("echo '## KPROBES'\n");
        s.append("cat /sys/kernel/debug/kprobes/list 2>&1 | head -40\n");
        s.append("cat /sys/kernel/tracing/kprobe_events 2>&1 | head -40\n");
        s.append("echo '## RECENT AVC DENIED'\n");
        s.append("dmesg 2>&1 | grep -E 'avc: *denied' | tail -30\n");
        s.append("echo '## ROOT TIMING'\n");
        s.append("RD_OUT=$(\"$RD_BIN\" timing --samples 10000 --cpu ").append(cpu).append(" 2>&1); RD_RC=$?\n");
        s.append("if [ $RD_RC -ne 0 ] || echo \"$RD_OUT\" | grep -qE 'Permission denied|not found|No such file'; then\n");
        s.append("  D=/data/local/tmp/rebirthroot\n");
        s.append("  if [ -d \"$D\" ] && cp \"$RD_BIN\" \"$D/.rootdiag\" 2>/dev/null; then\n");
        s.append("    chmod 755 \"$D/.rootdiag\" 2>/dev/null\n");
        s.append("    RD_OUT=$(\"$D/.rootdiag\" timing --samples 10000 --cpu ").append(cpu).append(" 2>&1); RD_RC=$?\n");
        s.append("    rm -f \"$D/.rootdiag\" 2>/dev/null\n");
        s.append("  fi\n");
        s.append("fi\n");
        s.append("echo \"$RD_OUT\"\n");
        s.append("echo \"ROOTDIAG_TIMING_RC=$RD_RC\"\n");
        s.append("echo '## ROOT TIMING BANKLIKE'\n");
        s.append("\"$RD_BIN\" timing --samples 10000 --cpu ").append(cpu)
                .append(" --as-uid 10999 --unmark-ksud \"$KSUD\" 2>&1\n");
        s.append("echo \"BANKLIKE_TIMING_RC=$?\"\n");
        return s.toString();
    }

    private static String extractSection(String text, String startMarker, String endMarker,
                                         boolean includeEnd) {
        if (text == null) return "";
        String[] lines = text.split("\\R", -1);
        boolean in = false;
        StringBuilder out = new StringBuilder();
        for (String line : lines) {
            if (!in) {
                if (line.trim().equals(startMarker)) in = true;
                continue;
            }
            if (line.startsWith(endMarker)) break;
            out.append(line).append('\n');
        }
        return out.toString().trim();
    }

    private static String firstNonEmptyLine(String text) {
        if (text == null) return "";
        for (String line : text.split("\\R")) {
            String t = line.trim();
            if (!t.isEmpty()) return t;
        }
        return "";
    }

    private static String valueAfter(String text, String prefix) {
        if (text == null) return "";
        for (String line : text.split("\\R")) {
            String t = line.trim();
            if (t.startsWith(prefix)) return t.substring(prefix.length()).trim();
        }
        return "";
    }

    private static String extractKazezygiskLabel(String labels) {
        if (labels == null) return "";
        for (String line : labels.split("\\R")) {
            String t = line.trim();
            if (!t.endsWith("/data/system/kazezygisk")) continue;
            for (String part : t.split("\\s+")) {
                if (part.startsWith("u:") && part.contains(":")) return part;
            }
        }
        return "";
    }

    private static Map<String, String> parseFeatureValues(String features) {
        Map<String, String> map = new HashMap<>();
        if (features == null) return map;
        for (String line : features.split("\\R")) {
            String t = line.trim();
            if (!t.startsWith("feature_")) continue;
            int eq = t.indexOf('=');
            if (eq < 0) continue;
            String key = t.substring("feature_".length(), eq).trim();
            String value = t.substring(eq + 1).trim();
            if (!key.isEmpty() && !value.isEmpty()) map.put(key, value);
        }
        return map;
    }

    private static void parseKernelVisibility(String text, List<String> hits, List<String> suspects) {
        if (text == null || text.trim().isEmpty()) return;
        for (String line : text.split("\\R")) {
            if (line.startsWith("PATH ")) {
                String path = quotedValue(line, "path=");
                if (path != null && line.contains(" stat=OK")) {
                    String desc = path + " stat=OK (non-allowlisted uid 10999)";
                    hits.add(desc);
                    suspects.add("KERNEL MODULE: " + desc);
                }
            } else if (line.startsWith("hide_modules=")) {
                if (line.contains("rules=0")
                        || line.matches(".*failed=[1-9][0-9]*.*")) {
                    suspects.add("KERNEL MODULE: hide_modules rule failed: " + shorten(line, 220));
                }
            }
        }
    }

    private static void parseNonAllowedMounts(String output, List<String> hits, List<String> suspects) {
        if (output == null) return;
        for (String line : output.split("\\R")) {
            if (!line.startsWith("MOUNT line=")) continue;
            String mount = line.substring("MOUNT line=".length());
            String desc = shorten(mount, 300);
            hits.add(desc);
            suspects.add("NONALLOWLISTED MOUNT: " + desc);
        }
    }

    private static void parseVectorHealth(String text, List<String> info, List<String> suspects) {
        if (text == null || text.trim().isEmpty()) {
            info.add("health=unavailable");
            return;
        }
        boolean cliStatus = text.contains("Framework Version:");
        boolean connectionRefused = text.contains("Connection refused");
        int vectorProcs = 0;
        int modloaderCount = -1;
        try {
            vectorProcs = Integer.parseInt(token(text, "vector_proc"));
        } catch (Throwable ignored) {}
        try {
            modloaderCount = Integer.parseInt(token(text, "modloader_count"));
        } catch (Throwable ignored) {}
        boolean running = cliStatus || vectorProcs > 0;
        boolean daemon = text.contains("Vector daemon started");
        boolean injected = text.contains("Injected Vector framework into system_server");
        boolean hookFailed = text.contains("HookContext::hook_plt failed");
        boolean zeroModules = text.contains("received 0 module(s) from daemon");
        boolean dlopenFailed = text.contains("dlopen error") || text.contains("not found");
        boolean noModuleReached = text.contains("No Vector module reached system_server");
        boolean afterSystemServerFalse = text.contains("Vector daemon started: afterSystemServer=false");
        boolean logMissing = text.contains("vector_log=missing");
        info.add("cli=" + (cliStatus ? "enabled" : (connectionRefused ? "connection_refused" : "disabled/unknown")));
        info.add("proc=" + vectorProcs);
        info.add("daemon=" + (running && daemon ? "yes" : "no"));
        if (!running) {
            info.add("hooks=not-checked(vector not running)");
            return;
        }
        info.add("system_server_injected=" + (injected ? "yes" : "no"));
        info.add("log=" + (logMissing ? "missing" : "present"));
        if (hookFailed) info.add("hook_plt_failed=yes");
        if (zeroModules) info.add("zero_modules=yes");
        if (dlopenFailed) info.add("dlopen_failed=yes");
        if (noModuleReached) info.add("no_module_reached_ss=yes");
        if (afterSystemServerFalse) info.add("afterSystemServer=false");
        if (modloaderCount >= 0) info.add("modloader_count=" + modloaderCount);
        if (hookFailed) {
            suspects.add("VECTOR: zygote HookContext::hook_plt failed");
        }
        if (zeroModules) {
            suspects.add("VECTOR: zygote received 0 module(s) from daemon");
        }
        if (dlopenFailed) {
            suspects.add("VECTOR: dlopen failed for libkazezygisk.so (SUSFS hides /data/system/kazezygisk from app processes)");
        }
        if (noModuleReached) {
            suspects.add("VECTOR: No Vector module reached system_server");
        }
        if (afterSystemServerFalse) {
            suspects.add("VECTOR: daemon started before system_server (afterSystemServer=false)");
        }
        if (modloaderCount == 0) {
            suspects.add("VECTOR: modloader_count=0 (no app process loaded a Zygisk module)");
        }
        if (!logMissing && !injected) {
            suspects.add("VECTOR: running but no 'Injected Vector framework into system_server' marker in current log");
        }
    }

    private static String firstLineAfter(String text, String prefix) {
        if (text == null) return "";
        for (String line : text.split("\\R")) {
            if (line.startsWith(prefix)) return line.trim();
        }
        return "";
    }

    private static String findProperty(String allProps, String key) {
        if (allProps == null) return "";
        String prefix = key + "=";
        for (String line : allProps.split("\\R")) {
            String t = line.trim();
            // `getprop` prints: [ro.build.type]: [user]
            if (t.startsWith("[") && t.contains("]: [")) {
                int mid = t.indexOf("]: [");
                String k = t.substring(1, mid);
                if (key.equals(k)) {
                    int end = t.lastIndexOf(']');
                    if (end > mid + 4) return t.substring(mid + 4, end).trim();
                }
            }
            if (t.startsWith(prefix)) return t.substring(prefix.length()).trim();
        }
        return "";
    }

    private static String token(String line, String key) {
        String needle = key + "=";
        int idx = line.indexOf(needle);
        if (idx < 0) return "?";
        int start = idx + needle.length();
        int end = start;
        while (end < line.length() && !Character.isWhitespace(line.charAt(end))) end++;
        return line.substring(start, end);
    }

    private static String quotedValue(String line, String key) {
        String needle = key + "\"";
        int idx = line.indexOf(needle);
        if (idx < 0) return null;
        int start = idx + needle.length();
        int end = line.indexOf('"', start);
        if (end < 0) return null;
        return line.substring(start, end);
    }

    private static String compact(String text) {
        if (text == null) return "";
        return text.replaceAll("\\s+", " ").trim();
    }

    private static String truncate(String text, int max) {
        if (text == null) return "";
        return text.length() <= max ? text : text.substring(0, max)
                + "\n[truncated " + (text.length() - max) + " chars]\n";
    }

    private static String shorten(String text, int max) {
        if (text == null) return "";
        return text.length() <= max ? text : text.substring(0, max) + "...";
    }

    private static String TextJoin(List<String> items, String sep) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) b.append(sep);
            b.append(items.get(i));
        }
        return b.toString();
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String safe(String value) {
        if (value == null) return "";
        return value.replace("\r", " ").replace("\n", " ").trim();
    }

    private static int pickCpu() {
        // Match Duck Detector: prefer the allowed CPU with the highest
        // cpuinfo_max_freq value, falling back to the old heuristic when
        // cpufreq is unavailable.
        int best = -1;
        long bestFreq = -1;
        for (int c = 0; c < 32; c++) {
            try {
                File online = new File("/sys/devices/system/cpu/cpu" + c + "/online");
                if (online.exists() && !"1".equals(readSmall(online.getAbsolutePath(), 16).trim())) {
                    continue;
                }
                File f = new File("/sys/devices/system/cpu/cpu" + c
                        + "/cpufreq/cpuinfo_max_freq");
                if (!f.isFile()) continue;
                long freq = Long.parseLong(readSmall(f.getAbsolutePath(), 32).trim());
                if (freq > bestFreq) {
                    bestFreq = freq;
                    best = c;
                }
            } catch (Throwable ignored) {}
        }
        if (best >= 0) return best;
        int[] candidates = {4, 7, 6, 5, 3, 2, 1, 0};
        for (int c : candidates) {
            String path = "/sys/devices/system/cpu/cpu" + c + "/online";
            File f = new File(path);
            if (f.exists()) {
                String v = readSmall(path, 16).trim();
                if ("1".equals(v) || (c == 0 && "0".equals(v))) return c;
            } else if (c == 4) {
                return 4;
            }
        }
        int n = Runtime.getRuntime().availableProcessors();
        return n > 0 ? n - 1 : 0;
    }

    private static String probeReadable(String path) {
        try (FileInputStream in = new FileInputStream(path)) {
            byte[] b = new byte[1];
            int n = in.read(b);
            return n >= 0 ? "readable" : "empty";
        } catch (Throwable t) {
            String msg = t.getMessage();
            return "unreadable (" + t.getClass().getSimpleName()
                    + (msg == null ? "" : ": " + msg.replace('\n', ' ')) + ")";
        }
    }

    private static String readSmall(String path, int maxBytes) {
        try (InputStream in = new FileInputStream(path)) {
            byte[] buf = new byte[maxBytes];
            int n = in.read(buf);
            if (n <= 0) return "";
            return new String(buf, 0, n, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            String msg = t.getMessage();
            return "(unreadable: " + t.getClass().getSimpleName()
                    + (msg == null ? "" : ": " + msg.replace('\n', ' ')) + ")";
        }
    }

    private static String readFileLimited(String path, int maxBytes) {
        File file = new File(path);
        if (!file.exists()) return "";
        try (InputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while (out.size() < maxBytes && (n = in.read(buf)) > 0) {
                out.write(buf, 0, Math.min(n, maxBytes - out.size()));
            }
            return out.toString("UTF-8");
        } catch (Throwable t) {
            return "";
        }
    }

    private static String runProcess(String[] cmd, long timeoutMs) {
        StringBuilder out = new StringBuilder();
        Process p = null;
        try {
            p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            final Process proc = p;
            final ByteArrayOutputStream buf = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                try (InputStream in = proc.getInputStream()) {
                    byte[] b = new byte[8192];
                    int n;
                    while ((n = in.read(b)) > 0) buf.write(b, 0, n);
                } catch (Throwable ignored) {}
            }, "bankdiag-reader");
            reader.setDaemon(true);
            reader.start();
            boolean finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!finished) {
                p.destroyForcibly();
                out.append("[TIMEOUT after ").append(timeoutMs).append(" ms]\n");
            }
            reader.join(1200);
            out.append(new String(buf.toByteArray(), StandardCharsets.UTF_8));
            if (finished) {
                try {
                    int rc = p.exitValue();
                    if (rc != 0) out.append("[exit=").append(rc).append("]\n");
                } catch (Throwable ignored) {}
            }
        } catch (Throwable t) {
            out.append("[exec error: ").append(t).append("]\n");
        } finally {
            if (p != null) {
                try { p.getInputStream().close(); } catch (Throwable ignored) {}
                try { if (p.isAlive()) p.destroyForcibly(); } catch (Throwable ignored) {}
            }
        }
        return out.toString();
    }

    private static String saveReport(Context context, String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        try {
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.MediaColumns.DISPLAY_NAME, REPORT_FILENAME);
            cv.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
            cv.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
            Uri uri = context.getContentResolver().insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            if (uri != null) {
                try (OutputStream os = context.getContentResolver().openOutputStream(uri, "w")) {
                    if (os != null) {
                        os.write(bytes);
                        return "Download/" + REPORT_FILENAME;
                    }
                }
            }
        } catch (Throwable ignored) {}
        try {
            File dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
            if (dir != null) {
                dir.mkdirs();
                File out = new File(dir, REPORT_FILENAME);
                try (FileOutputStream f = new FileOutputStream(out)) {
                    f.write(bytes);
                    return out.getAbsolutePath();
                }
            }
        } catch (Throwable ignored) {}
        try {
            try (FileOutputStream f = context.openFileOutput(REPORT_FILENAME, Context.MODE_PRIVATE)) {
                f.write(bytes);
                return context.getFilesDir() + "/" + REPORT_FILENAME;
            }
        } catch (Throwable ignored) {}
        return "(save failed; use Copy)";
    }
}
