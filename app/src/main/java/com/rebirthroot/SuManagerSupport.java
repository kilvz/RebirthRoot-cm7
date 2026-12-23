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

    /**
     * Stage 1 of handoff: load the bundled patched kernelsu.ko when no module
     * is loaded yet. Gated to android14-6.1 so other profiles keep using the
     * manager's embedded module.
     */
    static String buildPreloadKernelsuScript(String selectedPackage, int appUid) {
        StringBuilder s = new StringBuilder();
        s.append("H=").append(EngineManager.SU_HELPER_PATH).append('\n');
        s.append("chmod 755 \"$H\" 2>/dev/null\n");
        // Write allowlist + feature config before loading the module so the
        // kernel's init-time loader sees RebirthRoot as an allowed root app,
        // su_compat + selinux_hide enabled, and avc_spoof off.
        s.append("\"$H\" allowlist-add com.rebirthroot ").append(appUid).append(" >/dev/null 2>&1\n");
        s.append("\"$H\" feature-set 0 1 >/dev/null 2>&1\n");
        s.append("\"$H\" feature-set 4 1 >/dev/null 2>&1\n");
        s.append("\"$H\" feature-set 10003 0 >/dev/null 2>&1\n");
        s.append("LIB=$(find /data/app -path '*/").append(selectedPackage)
                .append("*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n");
        s.append("if [ -z \"$LIB\" ]; then echo REBIRTH_SU_NO_LIB; echo REBIRTH_SU_END; exit 0; fi\n");
        s.append("echo REBIRTH_SU_LIB=$LIB\n");
        s.append("AVER=$(uname -r | grep -o 'android[0-9]*' | head -1)\n");
        s.append("KVER=$(uname -r | cut -d. -f1-2)\n");
        s.append("HELP=$(\"$LIB\" late-load --help 2>&1)\n");
        s.append("ALLOW=\"\"\n");
        s.append("echo \"$HELP\" | grep -q -- '--allow-shell' && ALLOW=\"--allow-shell\"\n");
        s.append("echo REBIRTH_SU_ALLOW_SHELL=$ALLOW\n");
        s.append("if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then\n");
        s.append("  echo REBIRTH_SU_ALREADY_LOADED\n");
        s.append("else\n");
        s.append("  PATCHED=/data/local/tmp/rebirthroot/android14-6.1_kernelsu.ko\n");
        s.append("  if [ -s \"$PATCHED\" ] && [ \"${AVER}-${KVER}\" = \"android14-6.1\" ]; then\n");
        s.append("    if [ -n \"$ALLOW\" ]; then\n");
        s.append("      \"$LIB\" insmod \"$PATCHED\" allow_shell=1 >/data/local/tmp/rebirthroot/su-load.log 2>&1\n");
        s.append("    else\n");
        s.append("      \"$LIB\" insmod \"$PATCHED\" >/data/local/tmp/rebirthroot/su-load.log 2>&1\n");
        s.append("    fi\n");
        s.append("    echo REBIRTH_SU_PATCHED_RC=$?\n");
        s.append("  fi\n");
        s.append("fi\n");
        s.append("echo REBIRTH_SU_END\n");
        return s.toString();
    }

    /**
     * Stage 2 of handoff: always invoke KazeSU late-load (it skips the kernel
     * module load if stage 1 already loaded one, then performs userspace setup
     * and restarts the manager). Pass the real manager package so the final
     * `am start -n <pkg>/...` works.
     */
    static String buildLateLoadScript(String selectedPackage) {
        StringBuilder s = new StringBuilder();
        s.append("H=").append(EngineManager.SU_HELPER_PATH).append('\n');
        s.append("chmod 755 \"$H\" 2>/dev/null\n");
        s.append("LIB=$(find /data/app -path '*/").append(selectedPackage)
                .append("*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n");
        s.append("if [ -z \"$LIB\" ]; then echo REBIRTH_SU_NO_LIB; echo REBIRTH_SU_END; exit 0; fi\n");
        s.append("AVER=$(uname -r | grep -o 'android[0-9]*' | head -1)\n");
        s.append("KVER=$(uname -r | cut -d. -f1-2)\n");
        s.append("HELP=$(\"$LIB\" late-load --help 2>&1)\n");
        s.append("ALLOW=\"\"\n");
        s.append("echo \"$HELP\" | grep -q -- '--allow-shell' && ALLOW=\"--allow-shell\"\n");
        s.append("PKG=").append(selectedPackage).append('\n');
        s.append("OLDPID=$(pidof \"$PKG\" 2>/dev/null)\n");
        s.append("\"$H\" feature-set 0 1\n");
        s.append("if echo \"$HELP\" | grep -q -- '--package-name'; then\n");
        s.append("  \"$LIB\" late-load $ALLOW --kmi \"${AVER}-${KVER}\" --package-name \"$PKG\" >/data/local/tmp/rebirthroot/su-load.log 2>&1\n");
        s.append("else\n");
        s.append("  \"$LIB\" late-load $ALLOW --kmi \"${AVER}-${KVER}\" >/data/local/tmp/rebirthroot/su-load.log 2>&1\n");
        s.append("fi\n");
        s.append("echo REBIRTH_SU_LATE_RC=$?\n");
        s.append("if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo REBIRTH_SU_LOADED; fi\n");
        // late-load daemonizes; wait for it to restart the manager so hardening
        // and retireEngine do not race the boot-stage setup.
        s.append("i=0\n");
        s.append("while [ $i -lt 125 ]; do\n");
        s.append("  NP=$(pidof \"$PKG\" 2>/dev/null)\n");
        s.append("  if [ -n \"$NP\" ] && [ \"$NP\" != \"$OLDPID\" ]; then echo REBIRTH_SU_MANAGER_PID=$NP; break; fi\n");
        s.append("  sleep 0.2\n");
        s.append("  i=$((i+1))\n");
        s.append("done\n");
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
        Socket socket = new Socket();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try {
            socket.connect(new InetSocketAddress("127.0.0.1", EngineManager.ROOT_SHELL_PORT), 1500);
            socket.setSoTimeout(400);
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();
            out.write((script + "\necho __REBIRTH_SU_END__\n").getBytes(StandardCharsets.UTF_8));
            out.flush();

            long deadline = System.currentTimeMillis() + timeoutMs;
            byte[] buffer = new byte[4096];
            while (System.currentTimeMillis() < deadline) {
                try {
                    int count = in.read(buffer);
                    if (count < 0) break;
                    output.write(buffer, 0, count);
                    if (output.toString(StandardCharsets.UTF_8).contains("__REBIRTH_SU_END__")) break;
                } catch (SocketTimeoutException ignored) {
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
