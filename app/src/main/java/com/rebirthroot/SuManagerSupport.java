package com.rebirthroot;

import android.content.Context;
import android.content.pm.PackageManager;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

final class SuManagerSupport {

    static final String[] IDS = {
            "auto", "bakasu", "kernelsu", "kazesu", "other"
    };
    static final String[] LABELS = {
            "Auto-detect",
            "BakaSU / ReSukiSU",
            "KernelSU",
            "KazeSU",
            "Choose app…"
    };

    // KazeSU/SukiSU expose the KernelSU late-load ABI, so they take the same script.
    private static final String[][] CANDIDATES = {
            {"org.bakasu.bakasu", "com.resukisu.resukisu", "com.rifsxd.ksunext", "com.kazesu.manager", "me.weishu.kernelsu"},
            {"org.bakasu.bakasu", "com.resukisu.resukisu"},
            {"me.weishu.kernelsu"},
            {"com.kazesu.manager"},
            {}
    };

    private SuManagerSupport() {}

    static int indexOf(String id) {
        for (int i = 0; i < IDS.length; i++) if (IDS[i].equals(id)) return i;
        return 0;
    }

    static String idAt(int index) {
        if (index < 0 || index >= IDS.length) return "auto";
        return IDS[index];
    }

    static String labelOf(String id) {
        return LABELS[indexOf(id)];
    }

    static boolean isValidPackageName(String pkg) {
        return pkg != null && pkg.length() > 1 && pkg.length() < 200
                && pkg.matches("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+");
    }

    static boolean isInstalled(Context context, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        try {
            context.getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static String resolvePackage(Context context, String id, String customPackage) {
        if ("other".equals(id)) {
            return isValidPackageName(customPackage) && isInstalled(context, customPackage)
                    ? customPackage : null;
        }
        PackageManager pm = context.getPackageManager();
        for (String pkg : CANDIDATES[indexOf(id)]) {
            try {
                pm.getPackageInfo(pkg, 0);
                return pkg;
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    static String packageLabel(String pkg) {
        if ("org.bakasu.bakasu".equals(pkg)) return "BakaSU";
        if ("com.resukisu.resukisu".equals(pkg)) return "ReSukiSU";
        if ("me.weishu.kernelsu".equals(pkg)) return "KernelSU";
        if ("com.rifsxd.ksunext".equals(pkg)) return "KernelSU Next";
        if ("com.kazesu.manager".equals(pkg)) return "KazeSU";
        if ("com.kazesu.manager.pr".equals(pkg)) return "KazeSU PR";
        return pkg;
    }

    enum ManagerKind {
        KAZESU, KERNELSU, NEXT, BAKASU, UNKNOWN
    }

    static ManagerKind managerKind(String pkg) {
        if (pkg == null || pkg.isEmpty()) return ManagerKind.UNKNOWN;
        if (pkg.startsWith("com.kazesu.manager")) return ManagerKind.KAZESU;
        if ("me.weishu.kernelsu".equals(pkg)) return ManagerKind.KERNELSU;
        if ("com.rifsxd.ksunext".equals(pkg)) return ManagerKind.NEXT;
        if ("com.resukisu.resukisu".equals(pkg) || "org.bakasu.bakasu".equals(pkg)) {
            return ManagerKind.BAKASU;
        }
        return ManagerKind.UNKNOWN;
    }

    static boolean supportsAvcSpoof(ManagerKind kind) {
        return kind == ManagerKind.KAZESU || kind == ManagerKind.NEXT;
    }

    static boolean knownLateLoadManager(ManagerKind kind) {
        return kind != ManagerKind.UNKNOWN;
    }

    static String appLabel(Context context, String pkg) {
        if (pkg == null) return "";
        try {
            android.content.pm.ApplicationInfo ai =
                    context.getPackageManager().getApplicationInfo(pkg, 0);
            CharSequence label = ai.loadLabel(context.getPackageManager());
            if (label != null && label.length() > 0) return label.toString();
        } catch (Throwable ignored) {
        }
        return pkg;
    }

    static String shellQuote(String value) {
        if (value == null) return "''";
        return "'" + value.replace("'", "'\\''") + "'";
    }

    static String resolveKsudPath(Context context, String pkg) {
        if (context == null || pkg == null || pkg.isEmpty()) return null;
        try {
            android.content.pm.ApplicationInfo ai =
                    context.getPackageManager().getApplicationInfo(pkg, 0);
            if (ai.nativeLibraryDir != null) {
                java.io.File lib = new java.io.File(ai.nativeLibraryDir, "libksud.so");
                if (lib.isFile()) return lib.getAbsolutePath();
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    static void appendLibksudLookup(StringBuilder s, String var, String selectedPackage,
                                    String ksudPath) {
        if (ksudPath != null && !ksudPath.isEmpty()) {
            s.append(var).append('=').append(shellQuote(ksudPath)).append('\n');
        } else {
            s.append(var).append("=$(find /data/app -path '*/").append(selectedPackage)
                    .append("*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n");
        }
    }

    static String ksudPrelude(String ksudPath) {
        StringBuilder s = new StringBuilder();
        // Prefer a standalone executable under /data/adb. Executing the manager's
        // libksud.so from /data/app can fail with EACCES depending on the
        // package path/SELinux state; /data/adb/ksud is refreshed in preload.
        s.append("KSUD=\n");
        s.append("[ -x /data/adb/ksud ] && KSUD=/data/adb/ksud\n");
        s.append("[ -z \"$KSUD\" ] && [ -x /data/adb/ksu/bin/ksud ] && KSUD=/data/adb/ksu/bin/ksud\n");
        if (ksudPath != null && !ksudPath.isEmpty()) {
            s.append("[ -z \"$KSUD\" ] && KSUD=").append(shellQuote(ksudPath)).append('\n');
        } else {
            s.append("[ -z \"$KSUD\" ] && KSUD=$(find /data/app -path '*/com.kazesu.manager*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n");
        }
        return s.toString();
    }

    /**
     * Stage 1 of handoff: copy the pre-extracted helper/LKMs from the app cache
     * with the live root shell, write allowlist+feature config, and load the
     * bundled patched kernelsu.ko when no module is loaded yet.
     */
    static String buildPreloadKernelsuScript(String selectedPackage, int appUid,
                                             String cacheDir, String ksudPath,
                                             boolean loadPatchedKernel, boolean includeSusfsGuard,
                                             String lkmAsset, boolean cleanupKazeZygisk,
                                             boolean avcSpoof, boolean knownManager) {
        StringBuilder s = new StringBuilder();
        s.append("CACHE=").append(shellQuote(cacheDir)).append('\n');
        s.append("D=/data/local/tmp/rebirthroot\n");
        s.append("mkdir -p \"$D\" 2>/dev/null\n");
        // If this is a re-root/soft reboot with the SUSFS guard still loaded,
        // remove its sus_path hiding before KazeZygisk needs to dlopen
        // /data/system/kazezygisk/lib64/libkazezygisk.so in zygote/system_server.
        s.append("if [ -x /data/adb/ksud ]; then\n");
        s.append("  /data/adb/ksud susfs autoload disable >/dev/null 2>&1\n");
        s.append("  /data/adb/ksud susfs config set auto_start_enabled false >/dev/null 2>&1\n");
        s.append("  /data/adb/ksud susfs config set sus_paths '' >/dev/null 2>&1\n");
        s.append("  if /data/adb/ksud susfs status 2>/dev/null | grep -qi true; then\n");
        s.append("    /data/adb/ksud susfs unload >/dev/null 2>&1\n");
        s.append("  fi\n");
        s.append("fi\n");
        s.append("if [ -x /data/adb/ksu/bin/ksud ]; then\n");
        s.append("  if /data/adb/ksu/bin/ksud susfs status 2>/dev/null | grep -qi true; then\n");
        s.append("    /data/adb/ksu/bin/ksud susfs autoload disable >/dev/null 2>&1\n");
        s.append("    /data/adb/ksu/bin/ksud susfs config set sus_paths '' >/dev/null 2>&1\n");
        s.append("    /data/adb/ksu/bin/ksud susfs unload >/dev/null 2>&1\n");
        s.append("  fi\n");
        s.append("fi\n");
        s.append("MISS=0\n");
        s.append("H=\"$D/rebirth_su\"\n");
        s.append("if [ -s \"$CACHE/rebirth_su\" ]; then\n");
        s.append("  cp \"$CACHE/rebirth_su\" \"$H\" 2>/dev/null || MISS=1\n");
        s.append("  chmod 755 \"$H\" 2>/dev/null\n");
        s.append("else MISS=1; fi\n");
        s.append("[ -x \"$H\" ] || MISS=1\n");
        if (loadPatchedKernel) {
            s.append("for f in ").append(lkmAsset == null ? EngineManager.KERNELSU_LKM_ASSET : lkmAsset);
            if (includeSusfsGuard) s.append(" android14-6.1_susfs_guard_lkm.ko");
            s.append("; do\n");
            s.append("  T=\"$D/$f\"; C=\"$CACHE/$f\"\n");
            s.append("  if [ -s \"$C\" ]; then\n");
            s.append("    cp \"$C\" \"$T\" 2>/dev/null || MISS=1\n");
            s.append("    chmod 644 \"$T\" 2>/dev/null\n");
            s.append("  else MISS=1; fi\n");
            s.append("  [ -s \"$T\" ] || MISS=1\n");
            s.append("done\n");
        }
        s.append("if [ \"$MISS\" = \"1\" ]; then echo REBIRTH_SU_STAGE_MISSING; fi\n");
        /*
         * Generic late-load safety: a Zygisk module daemon started during the
         * service stage must not restart the Android framework if its bridge
         * handshake does not finish immediately. Check every module's
         * service.sh for the common self-restart retry flag and pin it to 0;
         * this is not app-specific and is idempotent across updates.
         */
        s.append("for F in /data/adb/modules/*/service.sh; do\n");
        s.append("  [ -f \"$F\" ] || continue\n");
        s.append("  if grep -q -- '--system-server-max-retry=[1-9]' \"$F\" 2>/dev/null; then\n");
        s.append("    [ -f \"$F.rebirth-orig\" ] || cp -p \"$F\" \"$F.rebirth-orig\" 2>/dev/null\n");
        s.append("    sed 's/--system-server-max-retry=[0-9][0-9]*/--system-server-max-retry=0/g' \"$F\" > \"$F.rebirth.tmp\" 2>/dev/null\n");
        s.append("    if [ -s \"$F.rebirth.tmp\" ]; then cat \"$F.rebirth.tmp\" > \"$F\"; echo \"LATE_RESTART_GUARD_PATCHED=$F\"; fi\n");
        s.append("    rm -f \"$F.rebirth.tmp\" 2>/dev/null\n");
        s.append("  fi\n");
        s.append("done\n");
        s.append("rm -f /data/local/tmp/rebirthroot/late-load-done \"$CACHE/rebirth_late/late-load-done\" 2>/dev/null\n");
        s.append("mkdir -p /data/adb/boot-completed.d 2>/dev/null\n");
        // Touch both the legacy tmp marker and one inside a world-writable
        // app-cache subdir, so the app can poll for completion directly without
        // another root shell (SELinux is enforcing by the time late-load ends).
        // Wait for the late-load process itself to finish (manager restart) and
        // give KazeZygisk's detached zygote/system_server attach tracers time to
        // finish before hardening reloads the SUSFS guard LKM / labels the work
        // dir; otherwise hardening races the live attach and can kill system_server.
        s.append("printf '%s\\n' '#!/system/bin/sh' ")
                .append("'LOADER_PID=$PPID' ")
                .append("'i=0' ")
                .append("'while [ $i -lt 50 ]; do' ")
                .append("'  kill -0 \"$LOADER_PID\" 2>/dev/null || break' ")
                .append("'  sleep 0.1' ")
                .append("'  i=$((i+1))' ")
                .append("'done' ")
                .append("'sleep 3' ")
                .append("'touch /data/local/tmp/rebirthroot/late-load-done' ")
                .append(shellQuote("touch " + cacheDir + "/rebirth_late/late-load-done"))
                .append(" > /data/adb/boot-completed.d/rebirth_late_marker.sh 2>/dev/null\n");
        s.append("chmod 755 /data/adb/boot-completed.d/rebirth_late_marker.sh 2>/dev/null\n");
        if (cleanupKazeZygisk) {
            s.append("if ! ps -A 2>/dev/null | grep -qi kazezygisk; then\n");
            s.append("  rm -rf /data/system/kazezygisk /data/adb/ksu/kazezygisk /data/adb/modules/kazezygisk_hide 2>/dev/null\n");
            s.append("  rm -f /data/adb/ksu/.kazezygisk 2>/dev/null\n");
            s.append("fi\n");
        }
        // Write allowlist + feature config once before loading the module so the
        // kernel's init-time loader sees RebirthRoot allowed and the common
        // features enabled; avc_spoof is only written for managers that have it.
        s.append("[ -x \"$H\" ] && \"$H\" prepare ").append(appUid).append(' ')
                .append(avcSpoof ? "1" : "0").append(" >/dev/null 2>&1\n");
        appendLibksudLookup(s, "LIB", selectedPackage, ksudPath);
        s.append("if [ -z \"$LIB\" ]; then echo REBIRTH_SU_NO_LIB; echo REBIRTH_SU_END; exit 0; fi\n");
        s.append("echo REBIRTH_SU_LIB=$LIB\n");
        // Refresh /data/adb/ksud from the manager's current libksud.so before
        // handoff. It is the executable used for late-load and hardening;
        // /data/app/.../libksud.so is not reliably executable under SELinux.
        s.append("if [ -x \"$LIB\" ]; then\n");
        s.append("  if [ -e /data/adb/ksud ]; then\n");
        s.append("    cat \"$LIB\" > /data/adb/ksud 2>/dev/null || cp -f \"$LIB\" /data/adb/ksud 2>/dev/null\n");
        s.append("  else\n");
        s.append("    mkdir -p /data/adb 2>/dev/null\n");
        s.append("    cp \"$LIB\" /data/adb/ksud 2>/dev/null\n");
        s.append("    chcon u:object_r:ksu_file:s0 /data/adb/ksud 2>/dev/null\n");
        s.append("  fi\n");
        s.append("  chmod 755 /data/adb/ksud 2>/dev/null\n");
        s.append("fi\n");
        // Also keep a staged fallback copy.
        s.append("if [ -x \"$LIB\" ]; then cp \"$LIB\" \"$D/ksud\" 2>/dev/null; chmod 755 \"$D/ksud\" 2>/dev/null; fi\n");
        s.append("AVER=$(uname -r | grep -o 'android[0-9]*' | head -1)\n");
        s.append("KVER=$(uname -r | cut -d. -f1-2)\n");
        s.append("PKG=").append(selectedPackage).append('\n');
        if (knownManager) {
            s.append("ALLOW=\"--allow-shell\"\n");
        } else {
            s.append("HELP=$(\"$LIB\" late-load --help 2>&1)\n");
            s.append("ALLOW=\"\"\n");
            s.append("echo \"$HELP\" | grep -q -- '--allow-shell' && ALLOW=\"--allow-shell\"\n");
        }
        s.append("echo REBIRTH_SU_ALLOW_SHELL=$ALLOW\n");
        s.append("echo REBIRTH_SU_END\n");
        return s.toString();
    }

    /**
     * Load the patched kernelsu.ko with the fast helper. Kept as its own
     * short-lived shell script because the root payload shell may lose its
     * socket/SELinux access right after the module switches SELinux back to
     * enforcing; the app only needs the loader output to know it succeeded.
     */
    static String buildModuleLoadScript(String lkmAsset) {
        String asset = lkmAsset == null ? EngineManager.KERNELSU_LKM_ASSET : lkmAsset;
        StringBuilder s = new StringBuilder();
        s.append("D=/data/local/tmp/rebirthroot\n");
        s.append("H=\"$D/rebirth_su\"\n");
        s.append("PATCHED=\"$D/").append(asset).append("\"\n");
        s.append("if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then\n");
        s.append("  echo REBIRTH_SU_ALREADY_LOADED\n");
        s.append("  echo REBIRTH_SU_END\n");
        s.append("  exit 0\n");
        s.append("fi\n");
        s.append("if [ ! -x \"$H\" ] || [ ! -s \"$PATCHED\" ]; then\n");
        s.append("  echo REBIRTH_SU_STAGE_MISSING\n");
        s.append("  echo REBIRTH_SU_END\n");
        s.append("  exit 0\n");
        s.append("fi\n");
        s.append("RC=0\n");
        s.append("\"$H\" insmod \"$PATCHED\" allow_shell=1 2>&1 || RC=$?\n");
        // Clear KazeSU stealth as soon as the module is loaded so the manager
        // restarted by late-load does not open in preview mode ("Not installed").
        s.append("if [ \"$(cat /data/adb/ksu/stealth 2>/dev/null)\" != \"0\" ]; then\n");
        s.append("  KS=/data/adb/ksud\n");
        s.append("  [ -x \"$KS\" ] || KS=/data/adb/ksu/bin/ksud\n");
        s.append("  [ -x \"$KS\" ] && \"$KS\" stealth disable >/dev/null 2>&1 || true\n");
        s.append("fi\n");
        s.append("echo REBIRTH_SU_PATCHED_RC=$RC\n");
        s.append("echo REBIRTH_SU_END\n");
        return s.toString();
    }

    /**
     * Stage 2 of handoff: always invoke KazeSU late-load (it skips the kernel
     * module load if stage 1 already loaded one, then performs userspace setup
     * and restarts the manager). Pass the real manager package so the final
     * `am start -n <pkg>/...` works.
     */
    static String buildLateLoadScript(String selectedPackage, String ksudPath,
                                      boolean knownManager) {
        StringBuilder s = new StringBuilder();
        appendLibksudLookup(s, "LIB", selectedPackage, ksudPath);
        s.append("rm -f /data/local/tmp/rebirthroot/late-load-done 2>/dev/null\n");
        // Resolve a standalone executable. /data/adb/ksud is refreshed in
        // preload; libksud.so in /data/app is only a last-resort fallback.
        s.append("EXEC=\n");
        s.append("[ -x /data/adb/ksud ] && EXEC=/data/adb/ksud\n");
        s.append("[ -z \"$EXEC\" ] && [ -x /data/adb/ksu/bin/ksud ] && EXEC=/data/adb/ksu/bin/ksud\n");
        s.append("[ -z \"$EXEC\" ] && [ -x /data/local/tmp/rebirthroot/ksud ] && EXEC=/data/local/tmp/rebirthroot/ksud\n");
        s.append("if [ -z \"$EXEC\" ] && [ -x \"$LIB\" ]; then\n");
        s.append("  mkdir -p /data/local/tmp/rebirthroot 2>/dev/null\n");
        s.append("  cp \"$LIB\" /data/local/tmp/rebirthroot/ksud 2>/dev/null\n");
        s.append("  chmod 755 /data/local/tmp/rebirthroot/ksud 2>/dev/null\n");
        s.append("  [ -x /data/local/tmp/rebirthroot/ksud ] && EXEC=/data/local/tmp/rebirthroot/ksud\n");
        s.append("fi\n");
        s.append("if [ -z \"$EXEC\" ]; then echo REBIRTH_SU_NO_LIB; echo REBIRTH_SU_END; exit 0; fi\n");
        s.append("echo REBIRTH_SU_EXEC=$EXEC\n");
        s.append("AVER=$(uname -r | grep -o 'android[0-9]*' | head -1)\n");
        s.append("KVER=$(uname -r | cut -d. -f1-2)\n");
        s.append("PKG=").append(selectedPackage).append('\n');
        s.append("RC=0\n");
        // Disable KazeSU stealth before late-load restarts the manager so the
        // fresh manager process sees the kernel as installed instead of preview mode.
        s.append("if [ \"$(cat /data/adb/ksu/stealth 2>/dev/null)\" != \"0\" ]; then\n");
        s.append("  \"$EXEC\" stealth disable >/dev/null 2>&1 || true\n");
        s.append("fi\n");
        if (knownManager) {
            // Let the manager's late-load restart/open its own app, but do not
            // block on its UI process; the app polls the cache marker itself.
            s.append("ALLOW=\"--allow-shell\"\n");
            s.append("\"$EXEC\" late-load $ALLOW --kmi \"${AVER}-${KVER}\" --package-name \"$PKG\" 2>&1 || RC=$?\n");
        } else {
            s.append("HELP=$(\"$EXEC\" late-load --help 2>&1)\n");
            s.append("ALLOW=\"\"\n");
            s.append("echo \"$HELP\" | grep -q -- '--allow-shell' && ALLOW=\"--allow-shell\"\n");
            s.append("if echo \"$HELP\" | grep -q -- '--package-name'; then\n");
            s.append("  \"$EXEC\" late-load $ALLOW --kmi \"${AVER}-${KVER}\" --package-name \"$PKG\" 2>&1 || RC=$?\n");
            s.append("else\n");
            s.append("  \"$EXEC\" late-load $ALLOW --kmi \"${AVER}-${KVER}\" 2>&1 || RC=$?\n");
            s.append("fi\n");
        }
        s.append("echo REBIRTH_SU_LATE_RC=$RC\n");
        s.append("if [ \"$(cat /data/adb/ksu/stealth 2>/dev/null)\" = \"1\" ]; then\n");
        s.append("  \"$EXEC\" stealth disable >/dev/null 2>&1 || true\n");
        s.append("  am force-stop \"$PKG\" >/dev/null 2>&1 || true\n");
        s.append("  am start -n \"$PKG/com.kazesu.manager.ui.MainActivity\" >/dev/null 2>&1 || true\n");
        s.append("  echo KAZE_STEALTH_DISABLED_AFTER_LATE_LOAD\n");
        s.append("fi\n");
        s.append("if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo REBIRTH_SU_LOADED; fi\n");
        s.append("echo REBIRTH_SU_END\n");
        return s.toString();
    }

    /**
     * Open a fresh root-shell listener connection (127.0.0.1:14444), run the
     * script as uid 0 in the shell domain, and collect output until the sentinel
     * or timeout. The connection is created before KernelSU switches SELinux to
     * enforcing, so the sequence can still report module readiness.
     */
    static String runRootScript(String script, int timeoutMs) {
        return runRootScriptStreaming(script, timeoutMs, null);
    }

    static String runRootScriptStreaming(String script, int timeoutMs,
                                         java.util.function.Consumer<String> lineSink) {
        Socket socket = new Socket();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        StringBuilder line = new StringBuilder();
        try {
            socket.connect(new InetSocketAddress("127.0.0.1", EngineManager.ROOT_SHELL_PORT), 1500);
            socket.setSoTimeout(400);
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();
            out.write((script + "\necho __REBIRTH_SU_END__\n").getBytes(StandardCharsets.UTF_8));
            out.flush();

            long deadline = System.currentTimeMillis() + timeoutMs;
            byte[] buffer = new byte[4096];
            boolean sentinel = false;
            while (System.currentTimeMillis() < deadline && !sentinel) {
                try {
                    int count = in.read(buffer);
                    if (count < 0) break;
                    output.write(buffer, 0, count);
                    String chunk = new String(buffer, 0, count, StandardCharsets.UTF_8);
                    for (int i = 0; i < chunk.length(); i++) {
                        char c = chunk.charAt(i);
                        if (c == '\n') {
                            String ln = line.toString().replace("\r", "");
                            line.setLength(0);
                            if (ln.equals("__REBIRTH_SU_END__")) {
                                sentinel = true;
                                break;
                            }
                            if (lineSink != null && !ln.isEmpty()) {
                                try { lineSink.accept(ln); } catch (Throwable ignored) {}
                            }
                        } else if (c != '\r') {
                            line.append(c);
                        }
                    }
                } catch (SocketTimeoutException ignored) {
                }
            }
            if (!line.isEmpty() && lineSink != null) {
                String ln = line.toString();
                if (!ln.equals("__REBIRTH_SU_END__")) {
                    try { lineSink.accept(ln); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable t) {
            output.writeBytes(("\nREBIRTH_SU_CLIENT_ERROR: " + t + "\n")
                    .getBytes(StandardCharsets.UTF_8));
        } finally {
            try { socket.close(); } catch (Throwable ignored) {}
        }
        return output.toString();
    }

    /** Check whether KernelSU's su compatibility path grants root directly. */
    static boolean probeSuRoot() {
        Process p = null;
        try {
            p = new ProcessBuilder("/system/bin/su", "-M", "-c", "id")
                    .redirectErrorStream(true).start();
            if (!p.waitFor(1800, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                return false;
            }
            java.io.InputStream in = p.getInputStream();
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toString("UTF-8").contains("uid=0");
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (p != null) {
                try { p.destroy(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Return true only if a fresh root-shell connection answers with uid=0. */
    static boolean probeRootShell() {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress("127.0.0.1", EngineManager.ROOT_SHELL_PORT), 350);
            socket.setSoTimeout(300);
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();
            out.write("id\nexit\n".getBytes(StandardCharsets.UTF_8));
            out.flush();
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[1024];
            long deadline = System.currentTimeMillis() + 1200;
            while (System.currentTimeMillis() < deadline) {
                int count;
                try {
                    count = in.read(chunk);
                } catch (SocketTimeoutException ignored) {
                    break;
                }
                if (count <= 0) break;
                buffer.write(chunk, 0, count);
                if (buffer.toString(StandardCharsets.UTF_8).contains("uid=0")) return true;
            }
        } catch (Throwable ignored) {
        } finally {
            try { socket.close(); } catch (Throwable ignored) {}
        }
        return false;
    }

}
