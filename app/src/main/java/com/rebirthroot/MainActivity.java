package com.rebirthroot;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextUtils;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.content.FileProvider;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.rebirthroot.databinding.ActivityMainBinding;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {

    private static final int PASSES = 8;
    private static final long MIN_BOOT_AGE_MS = 120_000L;
    private static final String REPO_URL = "https://github.com/kilvz/RebirthRoot-cm7";
    private static final String LATEST_RELEASE_API =
            "https://api.github.com/repos/kilvz/RebirthRoot-cm7/releases/latest";
    private static final long UPDATE_CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L;

    private static final String EXPLOIT_SCRIPT_143204 =
            "# RebirthRoot engine — CVE-2026-143204\n" +
            "$ export REBIRTH_PASSES=" + PASSES + "\n" +
            "$ export REBIRTH_PAYLOAD_PATH=/data/local/tmp/rebirthroot/root_payload\n" +
            "$ export REBIRTH_MARKER_PATH=/data/local/tmp/ROOTED_FLAG\n" +
            "$ export REBIRTH_EXIT_ON_FAIL=1\n" +
            "$ /data/local/tmp/rebirthroot/pwn_stage\n\n";
    private static final String EXPLOIT_SCRIPT_143466 =
            "# RebirthRoot engine — CVE-2026-143466\n" +
            "$ export UAR466_SAFE_WAIT_MAP=1\n" +
            "$ export UAR466_PAYLOAD_PATH=/data/local/tmp/rebirthroot/root_payload\n" +
            "$ /data/local/tmp/rebirthroot/pwn_stage\n\n";

    private ActivityMainBinding b;
    private EngineManager engine;
    private final EngineManager.Listener engineListener = this::onEngineUpdate;
    private SharedPreferences prefs;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService rootProbeExecutor = Executors.newSingleThreadExecutor();
    private boolean rootDetected;
    /** Set once the engine reports PWN_SUCCESS; the socket probe cannot see it. */
    private boolean rootConfirmed;
    /** True after a run ended successfully so root stays detected through a service retire. */
    private boolean rootSticky;
    private boolean rootProbeStarted;
    private boolean rootProbeInFlight;
    private long lastRootProbeAt;
    private String rootStatusDetail = "Detecting root status";
    private boolean suRootAvailable;
    private boolean rootProbeActive;
    private boolean rebootRequested;
    private long rebootAttempt;
    private final Runnable rebootWatchdog = this::onRebootNotObserved;
    private boolean failedThisBoot;
    private final Runnable rootProbeTicker = new Runnable() {
        @Override
        public void run() {
            if (!rootProbeActive) return;
            if (!runActive && b.homeContainer.getVisibility() == View.VISIBLE) {
                requestRootStatusProbe();
            }
            main.postDelayed(this, 2500);
        }
    };

    private final ExecutorService readinessExecutor = Executors.newSingleThreadExecutor();
    private final Runnable readinessTicker = new Runnable() {
        @Override
        public void run() {
            if (!readinessActive) return;
            if (!runActive && b.homeContainer.getVisibility() == View.VISIBLE) {
                requestReadinessCheck();
            }
            main.postDelayed(this, 1500);
        }
    };
    private boolean readinessActive;
    private boolean readinessInFlight;
    private boolean readinessChecked;
    private float load1 = -1f;
    private boolean pwnStageAlive;
    private boolean readyToExploit;
    private String readinessMessage = "Checking phone readiness…";
    private final ExecutorService rootTerminalExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService socketHolderExecutor = Executors.newSingleThreadExecutor();
    private final StringBuilder rootTerminalBuffer = new StringBuilder();
    private String rootTerminalDraft = "";
    private boolean rootTerminalWatcherGuard;
    private boolean rootTerminalBusy;
    private boolean rootTerminalScrollPending;
    private boolean rootTerminalKeyboardWanted;
    private final Runnable rootTerminalDraftRender = () -> {
        if (b != null) renderRootTerminal();
    };
    private boolean reducingLoad;
    private boolean handoffInProgress;
    private boolean socketHolderRequestInFlight;
    private String handoffProgressText = "";
    private long lastHandoffDurationMs = -1;
    private boolean surveyRunning;
    private boolean deviceDiagnosisRunning;
    private boolean bankingDiagnosisRunning;
    private final ExecutorService diagnosticsExecutor = Executors.newSingleThreadExecutor();
    private final ExecutorService updateExecutor = Executors.newSingleThreadExecutor();
    private boolean updateChecking;
    private boolean updateAvailable;
    private boolean updateDownloading;
    private String updateTag = "";
    private String updateDetailText = "";
    private String updateDownloadUrl = "";
    private String updateSha256Url = "";
    private String updateProgressText = "";
    private String updateDownloadedTag = "";
    private String updateReleaseUrl = REPO_URL;
    private boolean hardeningBusy;
    private boolean autoHardening = true;
    private final StringBuilder liveHandoffLog = new StringBuilder();
    private long lastLiveLogPostAt;
    private String hardeningMode = "susfs";
    private String hardeningStatusText = "Assign root: KazeSU stealth + selected hide method are applied automatically. You can switch between SUSFS (bundled profile guard LKM) or manual SELinux label later.";

    private static String buildGenericHardenScript(String ksudPath, boolean avcSpoof) {
        StringBuilder s = new StringBuilder();
        s.append(SuManagerSupport.ksudPrelude(ksudPath));
        s.append("# Generic hardening for non-KazeSU KernelSU-compatible managers.\n");
        s.append("if [ -n \"$KSUD\" ]; then\n");
        s.append("  \"$KSUD\" feature set selinux_hide 1 2>&1\n");
        if (avcSpoof) s.append("  \"$KSUD\" feature set avc_spoof 0 2>&1\n");
        s.append("  \"$KSUD\" feature save >/dev/null 2>&1\n");
        s.append("fi\n");
        s.append("# KazeZygisk belongs to KazeSU; remove stale leftovers when no monitor runs.\n");
        s.append("if ! ps -A 2>/dev/null | grep -qi kazezygisk; then\n");
        s.append("  rm -rf /data/system/kazezygisk /data/adb/ksu/kazezygisk /data/adb/modules/kazezygisk_hide 2>/dev/null\n");
        s.append("  rm -f /data/adb/ksu/.kazezygisk 2>/dev/null\n");
        s.append("  echo \"kazezygisk_leftovers=removed\"\n");
        s.append("else\n");
        s.append("  echo \"kazezygisk_leftovers=running, kept\"\n");
        s.append("fi\n");
        s.append("setenforce 1 2>&1\n");
        s.append("echo \"enforce=$(getenforce)\"\n");
        s.append("echo HARDEN_DONE\n");
        return s.toString();
    }

    private static String buildManualHardenScript(String ksudPath, boolean auto,
                                                  boolean ensureZygisk) {
        String guardAsset = EngineManager.activeSusfsLkmAsset();
        StringBuilder s = new StringBuilder();
        s.append(SuManagerSupport.ksudPrelude(ksudPath));
        s.append("if [ -z \"$KSUD\" ]; then echo 'HARDEN: no ksud found'; exit 0; fi\n");
        s.append("mkdir -p /data/local/tmp/rebirthroot 2>/dev/null\n");
        s.append(SuManagerSupport.lockStagingDirCommand());
        s.append("# Manual mode: hide by SELinux label. Never unload/clear an already\n");
        s.append("# active SUSFS guard or its sus_paths from this button.\n");
        // Stealth hides the manager flag from KazeSU itself (UI shows Not installed).
        s.append("if [ \"$(cat /data/adb/ksu/stealth 2>/dev/null)\" != \"0\" ]; then \"$KSUD\" stealth disable 2>&1; fi\n");
        s.append("\"$KSUD\" feature set avc_spoof 0 2>&1\n");
        s.append("\"$KSUD\" feature set selinux_hide 1 2>&1\n");
        s.append("\"$KSUD\" feature save >/dev/null 2>&1\n");
        if (!auto) {
            s.append("if ! \"$KSUD\" kazezygisk status 2>/dev/null | grep -q '\"enabled\":true'; then\n");
            s.append("  \"$KSUD\" kazezygisk on 2>&1\n");
            s.append("else\n");
            s.append("  echo kazezygisk_already_enabled\n");
            s.append("fi\n");
            s.append(KAZEZYGISK_WAIT_SCRIPT);
        }
        s.append("\n");
        s.append("# keystore_data_file denies untrusted apps getattr(), hiding the work dir.\n");
        s.append("if [ -d /data/system/kazezygisk ]; then\n");
        s.append("  chown system:system /data/system/kazezygisk 2>/dev/null\n");
        s.append("  chcon u:object_r:keystore_data_file:s0 /data/system/kazezygisk 2>&1\n");
        s.append("  chmod 555 /data/system/kazezygisk\n");
        s.append("  chmod 444 /data/system/kazezygisk/module.prop /data/system/kazezygisk/config.prop /data/system/kazezygisk/quarantine 2>/dev/null\n");
        s.append("fi\n");
        s.append("if \"$KSUD\" susfs status 2>/dev/null | grep -qi true; then\n");
        s.append("  \"$KSUD\" susfs add-sus-path /data/system/kazezygisk 2>&1\n");
        s.append("fi\n");
        s.append("mkdir -p /data/adb/modules/kazezygisk_hide\n");
        s.append("rm -f /data/adb/modules/kazezygisk_hide/post-fs-data.sh \\\n");
        s.append("  /data/adb/modules/kazezygisk_hide/").append(guardAsset).append(" \\\n");
        s.append("  /data/adb/modules/kazezygisk_hide/load.log\n");
        s.append("cat > /data/adb/modules/kazezygisk_hide/module.prop <<'PROP'\n");
        s.append("id=kazezygisk_hide\nname=KazeZygisk dir relabel\nversion=v1\nversionCode=1\nauthor=RebirthRoot\ndescription=Relabel /data/system/kazezygisk so untrusted apps cannot stat it\nPROP\n");
        s.append("cat > /data/adb/modules/kazezygisk_hide/service.sh <<'SVC'\n");
        s.append("#!/system/bin/sh\ni=0\nwhile [ $i -lt 30 ]; do\n  [ -d /data/system/kazezygisk ] && break\n  sleep 1\n  i=$((i+1))\ndone\nchcon u:object_r:keystore_data_file:s0 /data/system/kazezygisk 2>/dev/null\nSVC\n");
        s.append("chmod 644 /data/adb/modules/kazezygisk_hide/module.prop\n");
        s.append("chmod 755 /data/adb/modules/kazezygisk_hide/service.sh\n");
        s.append("# Restore SELinux enforcing (the exploit clears it for the ptrace handoff).\n");
        s.append("setenforce 1 2>&1\n");
        s.append("echo \"enforce=$(getenforce)\"\n");
        s.append("ls -ldZ /data/system/kazezygisk 2>&1\n");
        s.append(SuManagerSupport.lockStagingDirCommand());
        s.append("echo HARDEN_DONE\n");
        return s.toString();
    }

    /**
     * Shared SUSFS load + persistence tail used by both normal hardening and
     * Repair KazeZygisk. Expects $KSUD and $LKM to be set by the caller.
     */
    /**
     * Shell tail (expects $KSUD): wait until KazeZygisk is fully active and has
     * injected the running zygote. `kazezygisk on`/late-load start the monitor
     * asynchronously and it can lose the race against its own payload extraction
     * ("dlopen ... libkazezygisk.so not found"), leaving zygote_injected=false; a
     * rearm once the payload exists fixes that. Up to 8 s (the engine service
     * transport caps a root script at 20 s, and the hardening script needs the
     * rest of that budget).
     */
    private static final String KAZEZYGISK_WAIT_SCRIPT =
            "ST=$(\"$KSUD\" kazezygisk status 2>/dev/null)\n"
            + "i=0\n"
            + "while [ $i -lt 32 ]; do\n"
            + "  if echo \"$ST\" | grep -q '\"fully_active\":true' && echo \"$ST\" | grep -q '\"zygote_injected\":true'; then break; fi\n"
            + "  if [ $((i % 12)) -eq 11 ] && echo \"$ST\" | grep -q '\"enabled\":true' && echo \"$ST\" | grep -q '\"zygote_injected\":false'; then\n"
            + "    \"$KSUD\" kazezygisk rearm >/dev/null 2>&1\n"
            + "  fi\n"
            + "  sleep 0.25\n"
            + "  i=$((i+1))\n"
            + "  ST=$(\"$KSUD\" kazezygisk status 2>/dev/null)\n"
            + "done\n"
            + "ACTIVE=0; ZYGOTE=0\n"
            + "echo \"$ST\" | grep -q '\"fully_active\":true' && ACTIVE=1\n"
            + "echo \"$ST\" | grep -q '\"zygote_injected\":true' && ZYGOTE=1\n"
            + "echo \"KAZEZYGISK_STATE=active=${ACTIVE} zygote=${ZYGOTE}\"\n"
            + "echo \"kazezygisk: $(echo \"$ST\" | tr -d '\\n ' | cut -c1-160)\"\n";

    /**
     * Shell tail (expects $KSUD): hide /data/system/kazezygisk with a FRESH
     * sus_path entry (the folder is recreated on every KazeZygisk start, which
     * makes older entries stale), lock it to 555/444 like the known-good setup,
     * and remove the world-readable exploit marker that handoff leaves in
     * /data/local/tmp.
     */
    private static final String KAZEZYGISK_HIDE_SCRIPT =
            "\"$KSUD\" susfs add-sus-path /data/system/kazezygisk 2>&1\n"
            + "if [ -d /data/system/kazezygisk ]; then\n"
            + "  chown system:system /data/system/kazezygisk 2>/dev/null\n"
            + "  chcon u:object_r:system_file:s0 /data/system/kazezygisk 2>&1\n"
            + "  chmod 555 /data/system/kazezygisk\n"
            + "  chmod 444 /data/system/kazezygisk/module.prop /data/system/kazezygisk/config.prop /data/system/kazezygisk/quarantine 2>/dev/null\n"
            + "fi\n"
            + "ls -ldZ /data/system/kazezygisk 2>&1\n"
            + "rm -f /data/local/tmp/ROOTED_FLAG\n";

    private static void appendSusfsHardenCore(StringBuilder s, String guardModulePath,
                                              boolean ensureZygisk) {
        s.append("# Load the guard LKM only when SUSFS is not already active. Never\n");
        s.append("# unload the active guard or clear existing sus_paths: repeated\n");
        s.append("# unload/insmod has coincided with device reboots.\n");
        s.append("if \"$KSUD\" susfs status 2>/dev/null | grep -qi true; then\n");
        s.append("  echo SUSFS_ALREADY_ACTIVE\n");
        s.append("else\n");
        s.append("  \"$KSUD\" susfs autoload disable >/dev/null 2>&1 || true\n");
        s.append("  \"$KSUD\" susfs config set auto_start_enabled false >/dev/null 2>&1 || true\n");
        s.append("  \"$KSUD\" susfs module remove >/dev/null 2>&1 || true\n");
        s.append("  \"$KSUD\" insmod \"$LKM\" 2>&1\n");
        s.append("  i=0\n");
        s.append("  while [ $i -lt 25 ]; do\n");
        s.append("    \"$KSUD\" susfs status 2>/dev/null | grep -qi true && break\n");
        s.append("    sleep 0.2\n");
        s.append("    i=$((i+1))\n");
        s.append("  done\n");
        s.append("fi\n");
        s.append("\"$KSUD\" susfs status 2>&1\n");
        // Stealth hides the manager flag from KazeSU itself (UI shows Not installed).
        s.append("if [ \"$(cat /data/adb/ksu/stealth 2>/dev/null)\" != \"0\" ]; then \"$KSUD\" stealth disable 2>&1; fi\n");
        s.append("\"$KSUD\" feature set avc_spoof 0 2>&1\n");
        s.append("\"$KSUD\" feature set selinux_hide 1 2>&1\n");
        s.append("\"$KSUD\" feature save >/dev/null 2>&1\n");
        if (ensureZygisk) {
            s.append("if ! \"$KSUD\" kazezygisk status 2>/dev/null | grep -q '\"enabled\":true'; then\n");
            s.append("  \"$KSUD\" kazezygisk on 2>&1\n");
            s.append("else\n");
            s.append("  echo kazezygisk_already_enabled\n");
            s.append("fi\n");
        }
        s.append(KAZEZYGISK_WAIT_SCRIPT);
        s.append("\n");
        // Add a fresh sus_path only AFTER KazeZygisk has finished bootstrapping:
        // every `kazezygisk on`/rearm/start recreates /data/system/kazezygisk,
        // which makes an earlier entry stale and leaves the folder visible.
        s.append(KAZEZYGISK_HIDE_SCRIPT);
        s.append("\n");
        s.append("# Persist the patched LKM load + sus_path at boot via a KazeSU module.\n");
        s.append("rm -rf /data/adb/modules/kazezygisk_hide\n");
        s.append("mkdir -p /data/adb/modules/kazezygisk_hide\n");
        s.append("cp \"$LKM\" ").append(guardModulePath).append("\n");
        s.append("chmod 644 ").append(guardModulePath).append("\n");
        s.append("cat > /data/adb/modules/kazezygisk_hide/module.prop <<'PROP'\n");
        s.append("id=kazezygisk_hide\nname=KazeZygisk SUSFS hide\nversion=v2\nversionCode=2\nauthor=RebirthRoot\ndescription=Load patched KazeSU guard LKM and hide /data/system/kazezygisk with sus_path\nPROP\n");
        s.append("cat > /data/adb/modules/kazezygisk_hide/post-fs-data.sh <<'SVC'\n");
        s.append("#!/system/bin/sh\nLOG=/data/adb/modules/kazezygisk_hide/load.log\nKSUD=/data/adb/ksu/bin/ksud\n[ -x \"$KSUD\" ] || KSUD=/data/adb/ksud\n[ -x \"$KSUD\" ] || KSUD=$(find /data/app -path '*/com.kazesu.manager*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n[ -z \"$KSUD\" ] && exit 0\n\"$KSUD\" susfs autoload disable >/dev/null 2>&1\nif ! \"$KSUD\" susfs status 2>/dev/null | grep -qi true; then\n  \"$KSUD\" insmod ");
        s.append(guardModulePath).append(" >> \"$LOG\" 2>&1\nfi\ni=0\nwhile [ $i -lt 25 ]; do\n  \"$KSUD\" susfs status 2>/dev/null | grep -qi true && break\n  sleep 0.2\n  i=$((i+1))\ndone\n{\n");
        s.append(KAZEZYGISK_WAIT_SCRIPT);
        s.append(KAZEZYGISK_HIDE_SCRIPT);
        s.append("} >> \"$LOG\" 2>&1\nSVC\n");
        s.append("chmod 644 /data/adb/modules/kazezygisk_hide/module.prop\n");
        s.append("chmod 755 /data/adb/modules/kazezygisk_hide/post-fs-data.sh\n");
        s.append("\n");
    }

    private static String buildSusfsHardenScript(String cacheLkmPath, String ksudPath,
                                                 boolean auto, boolean ensureZygisk) {
        String guardAsset = EngineManager.activeSusfsLkmAsset();
        String guardPath = EngineManager.lkmPath(guardAsset);
        String guardModulePath = "/data/adb/modules/kazezygisk_hide/" + guardAsset;
        StringBuilder s = new StringBuilder();
        s.append(SuManagerSupport.ksudPrelude(ksudPath));
        s.append("if [ -z \"$KSUD\" ]; then echo 'SUSFS_HARDEN: no ksud found'; exit 0; fi\n");
        s.append("LKM=").append(guardPath).append("\n");
        s.append("if [ ! -s \"$LKM\" ]; then\n");
        s.append("  mkdir -p /data/local/tmp/rebirthroot 2>/dev/null\n");
        s.append(SuManagerSupport.lockStagingDirCommand());
        s.append("  cp ").append(SuManagerSupport.shellQuote(cacheLkmPath == null ? "" : cacheLkmPath)).append(" \"$LKM\" 2>/dev/null\n");
        s.append("  chmod 644 \"$LKM\" 2>/dev/null\n");
        s.append("fi\n");
        s.append("if [ ! -s \"$LKM\" ]; then\n");
        s.append("  echo 'SUSFS_HARDEN: patched LKM missing'\n");
        s.append("  echo SUSFS_HARDEN_FAILED\n");
        s.append("  exit 0\n");
        s.append("fi\n");
        appendSusfsHardenCore(s, guardModulePath, ensureZygisk);
        s.append("setenforce 1 2>&1\n");
        s.append("echo \"enforce=$(getenforce)\"\n");
        s.append("ls -ldZ /data/system/kazezygisk 2>&1\n");
        s.append("echo \"VERIFY_SUSFS=$(\"$KSUD\" susfs status 2>/dev/null)\"\n");
        s.append("echo \"VERIFY_ENFORCE=$(getenforce 2>/dev/null)\"\n");
        s.append(SuManagerSupport.lockStagingDirCommand());
        s.append("if \"$KSUD\" susfs status 2>/dev/null | grep -qi true && [ \"$(getenforce 2>/dev/null)\" = \"Enforcing\" ]; then\n");
        s.append("  echo SUSFS_HARDEN_DONE\n");
        s.append("else\n");
        s.append("  echo SUSFS_HARDEN_FAILED\n");
        s.append("fi\n");
        return s.toString();
    }

    private static final String ADB_OFF_SCRIPT =
            "settings put global adb_enabled 0\n" +
            "settings put global adb_wifi_enabled 0\n" +
            "settings put global development_settings_enabled 0\n" +
            "setprop persist.sys.usb.config mtp\n" +
            "setprop sys.usb.config mtp\n" +
            "setprop ctl.stop adbd\n" +
            "echo adb_enabled=$(settings get global adb_enabled)\n" +
            "echo adb_wifi_enabled=$(settings get global adb_wifi_enabled)\n" +
            "echo development_settings_enabled=$(settings get global development_settings_enabled)\n" +
            "echo persist.sys.usb.config=$(getprop persist.sys.usb.config)\n" +
            "if [ \"$(settings get global adb_enabled)\" = \"0\" ] && [ \"$(settings get global adb_wifi_enabled)\" = \"0\" ] && [ \"$(settings get global development_settings_enabled)\" = \"0\" ]; then\n" +
            "  echo ADB_OFF_DONE\n" +
            "else\n" +
            "  echo ADB_OFF_FAILED\n" +
            "fi\n";

    private static final String ADB_ON_SCRIPT =
            "settings put global development_settings_enabled 1\n" +
            "settings put global adb_enabled 1\n" +
            "settings put global adb_wifi_enabled 1\n" +
            "setprop persist.sys.usb.config adb\n" +
            "setprop sys.usb.config adb\n" +
            "setprop ctl.start adbd\n" +
            "echo development_settings_enabled=$(settings get global development_settings_enabled)\n" +
            "echo adb_enabled=$(settings get global adb_enabled)\n" +
            "echo adb_wifi_enabled=$(settings get global adb_wifi_enabled)\n" +
            "echo persist.sys.usb.config=$(getprop persist.sys.usb.config)\n" +
            "if [ \"$(settings get global adb_enabled)\" = \"1\" ] && [ \"$(settings get global adb_wifi_enabled)\" = \"1\" ] && [ \"$(settings get global development_settings_enabled)\" = \"1\" ]; then\n" +
            "  echo ADB_ON_DONE\n" +
            "else\n" +
            "  echo ADB_ON_FAILED\n" +
            "fi\n";

    private String suManagerId = "auto";
    private String suCustomPackage = "";
    private String resolvedManagerPackage;
    private RootMethod rootMethod = RootMethod.DEFAULT;

    private final StringBuilder terminalBuffer = new StringBuilder();
    private String lastEngineLog = "";
    private boolean runActive;
    private boolean runDone;
    private boolean runSuccess;

    private boolean diagnosticsRequested;
    private String selinuxState = "—";
    private AlertDialog suPickerDialog;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        ViewCompat.setOnApplyWindowInsetsListener(b.getRoot(), (view, windowInsets) -> {
            Insets insets = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout()
                    | WindowInsetsCompat.Type.ime());
            view.setPadding(insets.left, insets.top, insets.right, insets.bottom);
            return windowInsets;
        });

        prefs = getSharedPreferences("rebirth", MODE_PRIVATE);
        if (!prefs.getBoolean("hardening_mode_reset_1429fix9", false)) {
            // fix4-fix8 migrated some installs to manual hide, which lost
            // SUSFS stealth. Restore the fix1 SUSFS default once.
            hardeningMode = "susfs";
            prefs.edit().putString("hardening_mode", hardeningMode)
                    .putBoolean("hardening_mode_reset_1429fix9", true).apply();
        } else {
            hardeningMode = prefs.getString("hardening_mode", "susfs");
            if (!"manual".equals(hardeningMode)) hardeningMode = "susfs";
        }
        autoHardening = prefs.getBoolean("auto_hardening", true);
        long failedBootWall = prefs.getLong("failed_boot_wall", Long.MIN_VALUE);
        if (failedBootWall != Long.MIN_VALUE) {
            long nowBootWall = System.currentTimeMillis() - SystemClock.elapsedRealtime();
            if (Math.abs(nowBootWall - failedBootWall) < 5000L) {
                failedThisBoot = true;
            } else {
                prefs.edit().remove("failed_boot_wall").apply();
            }
        }
        suManagerId = prefs.getString("su_manager", "auto");
        if (SuManagerSupport.indexOf(suManagerId) == 0 && !"auto".equals(suManagerId)) {
            suManagerId = "auto";
        }
        suCustomPackage = prefs.getString("su_custom_package", "");
        rootMethod = RootMethod.fromId(
                prefs.getString("root_method", RootMethod.DEFAULT.id));

        engine = EngineManager.get(this);
        setupDevice();
        setupSuManagerUi();
        setupRootMethodUi();
        engine.setSelectedMethod(rootMethod.id);
        setupActions();
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (b.terminalContainer.getVisibility() == View.VISIBLE
                        || b.rootTerminalContainer.getVisibility() == View.VISIBLE) {
                    showHome();
                } else {
                    finish();
                }
            }
        });

        engine.setListener(engineListener);
        renderAll();
        checkForUpdates(false);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (b != null) {
            renderAll();
            checkForUpdates(false);
            rootProbeActive = true;
            main.removeCallbacks(rootProbeTicker);
            main.post(rootProbeTicker);
            readinessActive = true;
            main.removeCallbacks(readinessTicker);
            main.post(readinessTicker);
        }
    }

    @Override
    protected void onPause() {
        rootProbeActive = false;
        main.removeCallbacks(rootProbeTicker);
        readinessActive = false;
        main.removeCallbacks(readinessTicker);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (engine != null) engine.clearListener(engineListener);
        main.removeCallbacks(rootProbeTicker);
        main.removeCallbacks(readinessTicker);
        main.removeCallbacks(rootTerminalDraftRender);
        main.removeCallbacks(rebootWatchdog);
        if (suPickerDialog != null) suPickerDialog.dismiss();
        diagnosticsExecutor.shutdownNow();
        updateExecutor.shutdownNow();
        socketHolderExecutor.shutdownNow();
        super.onDestroy();
    }

    private void setupDevice() {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        String deviceName = model;
        if (!manufacturer.isEmpty() && !model.toLowerCase().startsWith(manufacturer.toLowerCase())) {
            deviceName = manufacturer + " " + model;
        }
        b.deviceModel.setText(deviceName.isEmpty() ? "—" : deviceName);
        b.deviceAndroid.setText(Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        String kernel = System.getProperty("os.version");
        b.deviceKernel.setText(kernel == null || kernel.isEmpty() ? "—" : kernel);
        b.deviceAbi.setText(Build.SUPPORTED_ABIS.length == 0 ? "—" : Build.SUPPORTED_ABIS[0]);
        b.deviceSelinux.setText(selinuxState);
    }

    private void renderDeviceProfile() {
        DeviceProfile profile = DeviceProfile.current();
        int green = ContextCompat.getColor(this, R.color.success_green);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int primary = ContextCompat.getColor(this, R.color.text_primary);
        b.deviceProfile.setTextColor(primary);
        if (profile == null) {
            b.deviceProfile.setText("Unsupported kernel");
            b.deviceProfile.setTextColor(red);
            b.deviceProfileDetail.setText("No profile matches this device and kernel.");
        } else if (!profile.hasExploitProfile()) {
            b.deviceProfile.setText(profile.label + " · survey only");
            b.deviceProfileDetail.setText("Profile recognized; root support is not enabled in this build.");
        } else {
            b.deviceProfile.setText(profile.label);
            b.deviceProfile.setTextColor(green);
            b.deviceProfileDetail.setText("Device and kernel profile matched.");
        }
    }

    private void collectDeviceSurvey() {
        if (surveyRunning) return;
        surveyRunning = true;
        b.btnDeviceSurvey.setEnabled(false);
        b.btnDeviceSurvey.setText("Collecting…");
        final String command =
                "echo '## id'; id; " +
                "echo '## selinux'; getenforce; " +
                "echo '## uname'; uname -a; " +
                "echo '## version'; cat /proc/version; " +
                "echo '## cmdline'; cat /proc/cmdline 2>&1; " +
                "echo '## sysctls'; for f in /proc/sys/kernel/io_uring_disabled " +
                "/proc/sys/kernel/kptr_restrict /proc/sys/kernel/randomize_va_space " +
                "/proc/sys/kernel/unprivileged_userns_clone /proc/sys/net/core/optmem_max " +
                "/proc/sys/kernel/yama/ptrace_scope; do printf '%s=' \"$f\"; " +
                "cat \"$f\" 2>&1; done; " +
                "echo '## status'; grep -E '^(Uid|Gid|Groups|CapEff|Seccomp):' /proc/self/status; " +
                "echo '## cpu features'; grep -m1 '^Features' /proc/cpuinfo; " +
                "echo '## slabinfo'; grep -E '^(skbuff_fclone_cache|skbuff_head_cache|" +
                "kmalloc-(1k|2k|512|256)) ' /proc/slabinfo 2>&1; " +
                "echo '## btf'; wc -c /sys/kernel/btf/vmlinux 2>&1; " +
                "sha256sum /sys/kernel/btf/vmlinux 2>&1; " +
                "echo '## kallsyms'; head -3 /proc/kallsyms; " +
                "echo '## boot'; getprop ro.boot.verifiedbootstate; " +
                "getprop ro.boot.flash.locked; " +
                "echo '## binaries'; ls -lZ /system/bin/ueventd /system/bin/su 2>&1";
        readinessExecutor.execute(() -> {
            StringBuilder out = new StringBuilder();
            out.append("RebirthRoot device survey\n");
            out.append("timestamp=").append(new java.util.Date()).append('\n');
            out.append("app=").append(BuildConfig.VERSION_NAME)
                    .append(" (").append(BuildConfig.VERSION_CODE).append(")\n");
            out.append("manufacturer=").append(Build.MANUFACTURER).append('\n');
            out.append("device=").append(Build.DEVICE).append('\n');
            out.append("model=").append(Build.MODEL).append('\n');
            out.append("product=").append(Build.PRODUCT).append('\n');
            out.append("display=").append(Build.DISPLAY).append('\n');
            out.append("fingerprint=").append(Build.FINGERPRINT).append('\n');
            out.append("hardware=").append(Build.HARDWARE).append('\n');
            out.append("board=").append(Build.BOARD).append('\n');
            out.append("android=").append(Build.VERSION.RELEASE)
                    .append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
            out.append("security_patch=").append(Build.VERSION.SECURITY_PATCH).append('\n');
            out.append("abi=").append(TextUtils.join(",", Build.SUPPORTED_ABIS)).append('\n');
            out.append("java_os_version=").append(System.getProperty("os.version")).append('\n');
            DeviceProfile profile = DeviceProfile.current();
            out.append("profile=").append(profile == null ? "none" : profile.id).append('\n');
            out.append("profile_exploit_enabled=")
                    .append(profile != null && profile.hasExploitProfile()).append('\n');
            out.append("\n# shell via Shizuku\n");
            if (engine.hasService()) {
                out.append(engine.runShellCommandBlocking(command));
            } else {
                out.append("engine_service=unavailable; start Shizuku and allow RebirthRoot access, then retry.\n");
            }
            final String text = out.toString();
            main.post(() -> {
                if (b == null) return;
                surveyRunning = false;
                b.btnDeviceSurvey.setEnabled(true);
                b.btnDeviceSurvey.setText("Copy device survey");
                showSurveyDialog(text);
            });
        });
    }

    private void showSurveyDialog(String text) {
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("RebirthRoot device survey")
                .setMessage(text)
                .setNegativeButton("Close", null)
                .setPositiveButton("Copy", (d, which) -> {
                    ClipboardManager clipboard =
                            (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (clipboard != null) {
                        clipboard.setPrimaryClip(ClipData.newPlainText(
                                "RebirthRoot device survey", text));
                        Toast.makeText(this, "Device survey copied", Toast.LENGTH_SHORT).show();
                    }
                })
                .create();
        dialog.show();
        TextView message = dialog.findViewById(android.R.id.message);
        if (message != null) message.setTextIsSelectable(true);
    }

    private void diagnoseAndRequestDeviceSupport() {
        if (deviceDiagnosisRunning) return;
        deviceDiagnosisRunning = true;
        b.btnDeviceDiagnoseRequest.setEnabled(false);
        b.btnDeviceDiagnoseRequest.setText("Diagnosing device…");
        if (isDeviceUnsupported()) {
            b.btnExploit.setEnabled(false);
            b.btnExploit.setText("Diagnosing…");
        }
        diagnosticsExecutor.execute(() -> {
            DeviceDiagnostics.Result result;
            try {
                result = DeviceDiagnostics.collect(engine);
            } catch (Throwable t) {
                String msg = "RebirthRoot device diagnostics failed: " + t;
                String title = "Device support request: " + Build.MANUFACTURER + " " + Build.MODEL;
                String url = Uri.parse(DeviceDiagnostics.REPO_URL + "/issues/new")
                        .buildUpon()
                        .appendQueryParameter("title", title)
                        .appendQueryParameter("body", msg)
                        .build()
                        .toString();
                result = new DeviceDiagnostics.Result(title, msg, url, false);
            }
            final DeviceDiagnostics.Result finalResult = result;
            main.post(() -> {
                if (b == null) return;
                deviceDiagnosisRunning = false;
                b.btnDeviceDiagnoseRequest.setEnabled(true);
                b.btnDeviceDiagnoseRequest.setText("Diagnose & request device support (GitHub)");
                renderExploitButton();
                ClipboardManager clipboard =
                        (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (clipboard != null) {
                    clipboard.setPrimaryClip(ClipData.newPlainText(
                            "RebirthRoot device diagnostics", finalResult.fullReport));
                }
                boolean opened = openUrl(finalResult.issueUrl);
                if (opened) {
                    Toast.makeText(this, finalResult.shellAvailable
                                    ? "GitHub device request opened — full diagnostics copied to clipboard"
                                    : "GitHub request opened — Shizuku not connected, shell checks skipped",
                            Toast.LENGTH_LONG).show();
                } else {
                    showSurveyDialog(finalResult.fullReport);
                }
            });
        });
    }

    private void runBankingDiagnosis() {
        if (bankingDiagnosisRunning) return;
        bankingDiagnosisRunning = true;
        b.btnBankingDiagnose.setEnabled(false);
        b.btnBankingDiagnose.setText("Diagnosing banking…");
        diagnosticsExecutor.execute(() -> {
            BankingDiagnostics.Result result;
            try {
                result = BankingDiagnostics.collect(this, (script, timeoutMs) ->
                        executeRootScriptStreaming(script, timeoutMs, null, true));
            } catch (Throwable t) {
                result = BankingDiagnostics.failure(this, t.toString());
            }
            final BankingDiagnostics.Result finalResult = result;
            main.post(() -> {
                if (b == null) return;
                bankingDiagnosisRunning = false;
                b.btnBankingDiagnose.setEnabled(true);
                b.btnBankingDiagnose.setText("Diagnose banking compatibility");
                ClipboardManager clipboard =
                        (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (clipboard != null) {
                    clipboard.setPrimaryClip(ClipData.newPlainText(
                            "RebirthRoot banking diagnosis", finalResult.report));
                }
                showBankingReportDialog(finalResult.report, finalResult.savedPath);
                Toast.makeText(this, "Banking diagnosis copied — saved to "
                        + finalResult.savedPath, Toast.LENGTH_LONG).show();
            });
        });
    }

    private void showBankingReportDialog(String report, String savedPath) {
        TextView tv = new TextView(this);
        tv.setText(report);
        tv.setTextIsSelectable(true);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        int pad = dp(12);
        tv.setPadding(pad, pad, pad, pad);
        ScrollView sv = new ScrollView(this);
        sv.addView(tv);
        new AlertDialog.Builder(this)
                .setTitle("Banking compatibility diagnosis")
                .setView(sv)
                .setPositiveButton("Copy", (d, which) -> {
                    ClipboardManager clipboard =
                            (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (clipboard != null) {
                        clipboard.setPrimaryClip(ClipData.newPlainText(
                                "RebirthRoot banking diagnosis", report));
                    }
                    Toast.makeText(this, "Report copied", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void setupSuManagerUi() {
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this,
                android.R.layout.simple_spinner_item, SuManagerSupport.LABELS);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        b.spinnerSuManager.setAdapter(adapter);
        b.spinnerSuManager.setSelection(SuManagerSupport.indexOf(suManagerId), false);
        updateCustomRowVisibility();

        b.spinnerSuManager.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                String selected = SuManagerSupport.idAt(position);
                if (!selected.equals(suManagerId)) {
                    suManagerId = selected;
                    prefs.edit().putString("su_manager", selected).apply();
                    renderAll();
                    if ("other".equals(selected)) showSuAppPicker();
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
    }

    private void setupRootMethodUi() {
        b.spinnerRootMethod.setAdapter(new RootMethodAdapter());
        b.spinnerRootMethod.setSelection(RootMethod.indexOf(rootMethod.id), false);
        b.spinnerRootMethod.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (runActive) return;
                RootMethod selected = RootMethod.ALL[position];
                if (selected == rootMethod) return;
                rootMethod = selected;
                prefs.edit().putString("root_method", selected.id).apply();
                engine.setSelectedMethod(selected.id);
                readinessChecked = false;
                requestReadinessCheck();
                renderAll();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
    }

    private void renderRootMethodCard() {
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        int green = ContextCompat.getColor(this, R.color.success_green);
        b.methodDescription.setText(rootMethod.description);
        b.methodDescription.setTextColor(rootMethod.requiresBootSettle ? neutral : green);
        b.spinnerRootMethod.setEnabled(!runActive);
        int wanted = RootMethod.indexOf(rootMethod.id);
        if (b.spinnerRootMethod.getSelectedItemPosition() != wanted) {
            b.spinnerRootMethod.setSelection(wanted, false);
        }
    }

    private void setupActions() {
        b.btnShizukuAccess.setOnClickListener(v -> handleShizukuAccess());
        b.btnSuPick.setOnClickListener(v -> showSuAppPicker());
        b.suCustomRow.setOnClickListener(v -> showSuAppPicker());
        b.btnExploit.setOnClickListener(v -> handleExploitClick());
        b.btnExploitAnyway.setOnClickListener(v -> confirmExploitAnyway());
        b.btnReduceLoad.setOnClickListener(v -> reduceCpuLoad());
        b.btnHandoffRoot.setOnClickListener(v -> assignRootToManager());
        b.btnSocketHolder.setOnClickListener(v -> requestSocketHolder());
        b.btnRepairKazeSu.setOnClickListener(v -> repairKazeSuManager());
        b.btnTerminalBack.setOnClickListener(v -> showHome());
        b.btnDone.setOnClickListener(v -> {
            runDone = false;
            runSuccess = false;
            showHome();
        });
        b.btnCopyLogs.setOnClickListener(v -> copyTerminalLog());
        b.btnUnrootReboot.setOnClickListener(v -> confirmUnrootAndReboot());
        b.btnHardenApply.setOnClickListener(v -> runSusfsHardening());
        b.btnHardenManual.setOnClickListener(v -> {
            setHardeningMode("manual");
            String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
            String ksud = SuManagerSupport.resolveKsudPath(this, pkg);
            SuManagerSupport.ManagerKind kind = SuManagerSupport.managerKind(pkg);
            String script = kind == SuManagerSupport.ManagerKind.KAZESU
                    ? buildManualHardenScript(ksud, false, true)
                    : buildGenericHardenScript(ksud, SuManagerSupport.supportsAvcSpoof(kind));
            runHardeningScript("Manual patch", "HARDEN_DONE",
                    "Manual SELinux patch applied", script, 45_000);
        });
        b.btnHardenRepairZygisk.setOnClickListener(v -> repairKazeZygisk());
        b.btnHardenDisableAdb.setOnClickListener(v -> runHardeningScript("Disable ADB",
                "ADB_OFF_DONE", "ADB disabled", ADB_OFF_SCRIPT, 25_000));
        b.btnHardenEnableAdb.setOnClickListener(v -> runHardeningScript("Enable ADB",
                "ADB_ON_DONE", "ADB enabled", ADB_ON_SCRIPT, 25_000));
        b.switchAutoHardening.setChecked(autoHardening);
        b.switchAutoHardening.setOnCheckedChangeListener((buttonView, isChecked) -> {
            autoHardening = isChecked;
            if (prefs != null) prefs.edit().putBoolean("auto_hardening", isChecked).apply();
            renderHandoffCard();
        });
        b.radioHardenSusfs.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (isChecked) {
                setHardeningMode("susfs");
                renderHardeningCard();
            }
        });
        b.radioHardenManual.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (isChecked) {
                setHardeningMode("manual");
                renderHardeningCard();
            }
        });
        b.headerGithub.setOnClickListener(v -> openUrl(REPO_URL));
        b.btnAboutGithub.setOnClickListener(v ->
                openUrl(REPO_URL));
        b.btnCheckUpdate.setOnClickListener(v -> checkForUpdates(true));
        b.btnUpdateDownload.setOnClickListener(v -> handleUpdateDownloadClick());
        b.btnUpdateRelease.setOnClickListener(v -> openUrl(updateReleaseUrl));
        b.btnUpdateDismiss.setOnClickListener(v -> dismissUpdate());
        b.btnDeviceSurvey.setOnClickListener(v -> collectDeviceSurvey());
        b.btnDeviceDiagnoseRequest.setOnClickListener(v -> diagnoseAndRequestDeviceSupport());
        b.btnBankingDiagnose.setOnClickListener(v -> runBankingDiagnosis());
        b.aboutRepoText.setOnClickListener(v ->
                openUrl(REPO_URL));
        b.tabHome.setOnClickListener(v -> {
            if (b.terminalContainer.getVisibility() == View.VISIBLE
                    || b.rootTerminalContainer.getVisibility() == View.VISIBLE) {
                showHome();
            }
        });
        b.tabRootTerminal.setOnClickListener(v -> showRootTerminal());
        b.rootTerminalTyping.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                if (rootTerminalWatcherGuard) return;
                rootTerminalDraft = s.toString();
                main.removeCallbacks(rootTerminalDraftRender);
                main.postDelayed(rootTerminalDraftRender, 40);
            }
        });
        b.rootTerminalTyping.setOnEditorActionListener((v, actionId, event) -> {
            submitRootTerminalLine();
            return true;
        });
        b.rootTerminalTyping.setOnKeyListener((v, keyCode, event) -> {
            if (event.getAction() == KeyEvent.ACTION_DOWN
                    && (keyCode == KeyEvent.KEYCODE_ENTER
                    || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER)) {
                submitRootTerminalLine();
                return true;
            }
            return false;
        });
        b.rootTerminalLog.setOnClickListener(v -> focusRootTerminalInput());
        b.rootTerminalLog.setTextIsSelectable(false);
        b.rootTerminalLog.setOnLongClickListener(v -> {
            copyRootTerminalLog();
            return true;
        });
        b.rootTerminalScroll.setOnClickListener(v -> focusRootTerminalInput());
        // The keyboard resizes the window; follow the prompt back to the bottom.
        b.rootTerminalScroll.addOnLayoutChangeListener(
                (v, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
                    if ((bottom - top) != (oldBottom - oldTop)) scrollRootTerminalToBottom();
                });
        b.btnCmdId.setOnClickListener(v -> runRootCommand("id"));
        b.btnCmdGetprop.setOnClickListener(v -> runRootCommand(
                "getprop ro.product.model; getprop ro.build.fingerprint"));
        b.btnCmdGetenforce.setOnClickListener(v -> runRootCommand("getenforce"));
        b.btnCmdUname.setOnClickListener(v -> runRootCommand("uname -a"));
        b.btnCmdBootState.setOnClickListener(v -> runRootCommand(
                "getprop ro.boot.verifiedbootstate; getprop ro.boot.flash.locked"));
        b.btnCmdClear.setOnClickListener(v -> clearRootTerminal());
    }

    private boolean openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            return true;
        } catch (Throwable t) {
            Toast.makeText(this, "No browser available", Toast.LENGTH_SHORT).show();
            return false;
        }
    }

    private static final class UpdateInfo {
        final String tag;
        final String name;
        final String releaseUrl;
        final String apkUrl;
        final String apkName;
        final String shaUrl;

        UpdateInfo(String tag, String name, String releaseUrl, String apkUrl,
                   String apkName, String shaUrl) {
            this.tag = tag;
            this.name = name;
            this.releaseUrl = releaseUrl;
            this.apkUrl = apkUrl;
            this.apkName = apkName;
            this.shaUrl = shaUrl;
        }
    }

    private void checkForUpdates(boolean manual) {
        if (updateChecking || prefs == null) return;
        long now = System.currentTimeMillis();
        if (!manual) {
            long last = prefs.getLong("update_last_check_at", 0L);
            if (last > 0L && now - last < UPDATE_CHECK_INTERVAL_MS) return;
        }
        updateChecking = true;
        main.post(() -> {
            if (b == null) return;
            b.btnCheckUpdate.setEnabled(false);
            b.btnCheckUpdate.setText("Checking…");
        });
        updateExecutor.execute(() -> {
            UpdateInfo info = fetchLatestRelease();
            main.post(() -> {
                updateChecking = false;
                if (b == null) return;
                b.btnCheckUpdate.setEnabled(true);
                b.btnCheckUpdate.setText("Check for updates");
                if (info == null) {
                    if (manual) {
                        Toast.makeText(this, "Update check failed (GitHub/network unavailable)",
                                Toast.LENGTH_SHORT).show();
                    }
                    return;
                }
                prefs.edit().putLong("update_last_check_at", System.currentTimeMillis()).apply();
                if (isNewerVersionTag(info.tag, BuildConfig.VERSION_NAME)) {
                    if (!info.tag.equals(updateTag)) {
                        updateDownloadedTag = "";
                        updateProgressText = "";
                        try {
                            File old = updateApkFile();
                            if (old.exists()) old.delete();
                        } catch (Throwable ignored) {}
                    }
                    updateAvailable = true;
                    updateTag = info.tag;
                    updateReleaseUrl = info.releaseUrl;
                    updateDownloadUrl = info.apkUrl;
                    updateSha256Url = info.shaUrl;
                    String nameLine = (info.name.isEmpty() || info.name.equals(info.tag))
                            ? "" : "\nRelease: " + info.name;
                    String apkLine = info.apkUrl.isEmpty()
                            ? "" : "\nAPK asset: " + info.apkName;
                    updateDetailText = "Installed: " + BuildConfig.VERSION_NAME
                            + " (" + BuildConfig.VERSION_CODE + ")\nLatest: " + info.tag
                            + nameLine + apkLine
                            + (info.apkUrl.isEmpty() ? "\nTap Open release." : "\nTap Download update to install in-app.");
                    if (manual) prefs.edit().remove("update_dismissed_tag").apply();
                    renderUpdateCard();
                    if (manual && b.updateCard.getVisibility() != View.VISIBLE) {
                        Toast.makeText(this, "Update available: " + info.tag, Toast.LENGTH_SHORT).show();
                    }
                } else {
                    updateAvailable = false;
                    updateTag = "";
                    updateDetailText = "";
                    updateDownloadUrl = "";
                    updateSha256Url = "";
                    updateProgressText = "";
                    updateDownloadedTag = "";
                    renderUpdateCard();
                    if (manual) {
                        Toast.makeText(this, "RebirthRoot is up to date", Toast.LENGTH_SHORT).show();
                    }
                }
            });
        });
    }

    private void renderUpdateCard() {
        if (b == null) return;
        boolean dismissed = prefs != null
                && !updateTag.isEmpty()
                && updateTag.equals(prefs.getString("update_dismissed_tag", ""));
        boolean show = updateAvailable && !updateTag.isEmpty() && !dismissed;
        b.updateCard.setVisibility(show ? View.VISIBLE : View.GONE);
        if (!show) return;
        b.updateStatus.setText(updateDownloading
                ? "Downloading update: " + updateTag
                : "Update available: " + updateTag);
        b.updateDetail.setText(updateDetailText
                + (updateProgressText.isEmpty() ? "" : "\n" + updateProgressText));
        if (updateDownloading) {
            b.btnUpdateDownload.setEnabled(false);
            b.btnUpdateDownload.setText("Downloading…");
        } else {
            b.btnUpdateDownload.setEnabled(true);
            File apk = updateApkFile();
            boolean ready = !updateTag.isEmpty()
                    && updateTag.equals(updateDownloadedTag)
                    && apk.isFile() && apk.length() > 1024;
            b.btnUpdateDownload.setText(ready ? "Install update"
                    : (updateDownloadUrl.isEmpty() ? "Open release" : "Download update"));
        }
    }

    private File updateApkFile() {
        File dir = new File(getCacheDir(), "updates");
        if (!dir.exists()) dir.mkdirs();
        return new File(dir, "RebirthRoot-cm7-update.apk");
    }

    private void handleUpdateDownloadClick() {
        if (updateDownloading) return;
        if (updateDownloadUrl.isEmpty()) {
            openUrl(updateReleaseUrl);
            return;
        }
        File apk = updateApkFile();
        if (!updateTag.isEmpty() && updateTag.equals(updateDownloadedTag)
                && apk.isFile() && apk.length() > 1024) {
            installUpdateApk(apk);
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                && !getPackageManager().canRequestPackageInstalls()) {
            Toast.makeText(this,
                    "Allow RebirthRoot to install unknown apps, then tap Download update again",
                    Toast.LENGTH_LONG).show();
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + getPackageName())));
            } catch (Throwable ignored) {}
            return;
        }
        startUpdateDownload(apk);
    }

    private void startUpdateDownload(final File target) {
        updateDownloading = true;
        updateProgressText = "Downloading…";
        renderUpdateCard();
        final String url = updateDownloadUrl;
        final String shaUrl = updateSha256Url;
        final String tag = updateTag;
        updateExecutor.execute(() -> {
            File part = new File(target.getParentFile(), target.getName() + ".part");
            try {
                String expected = null;
                if (!shaUrl.isEmpty()) {
                    expected = fetchSha256(shaUrl);
                    if (expected == null) throw new Exception("checksum unavailable");
                }
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                if (part.exists()) part.delete();
                HttpURLConnection conn = openHttp(url, 15000, 30000);
                long total = conn.getContentLengthLong();
                long done = 0;
                long lastPost = 0;
                try (InputStream in = conn.getInputStream();
                     FileOutputStream out = new FileOutputStream(part)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                        digest.update(buf, 0, n);
                        done += n;
                        long now = SystemClock.elapsedRealtime();
                        if (now - lastPost >= 300) {
                            lastPost = now;
                            final int pct = total > 0 ? (int) Math.min(100, done * 100 / total) : -1;
                            final long doneKb = done / 1024;
                            main.post(() -> {
                                if (!updateDownloading) return;
                                updateProgressText = pct >= 0
                                        ? "Downloading… " + pct + "%"
                                        : "Downloading… " + doneKb + " KB";
                                renderUpdateCard();
                            });
                        }
                    }
                    out.getFD().sync();
                } finally {
                    conn.disconnect();
                }
                String actual = hex(digest.digest());
                if (expected != null && !expected.equalsIgnoreCase(actual)) {
                    throw new Exception("SHA-256 mismatch");
                }
                if (target.exists()) target.delete();
                if (!part.renameTo(target)) {
                    throw new Exception("could not finalize download");
                }
                PackageInfo pi = getPackageManager().getPackageArchiveInfo(
                        target.getAbsolutePath(), 0);
                if (pi == null || !getPackageName().equals(pi.packageName)) {
                    target.delete();
                    throw new Exception("downloaded file is not a RebirthRoot APK");
                }
                final File apk = target;
                main.post(() -> {
                    updateDownloading = false;
                    updateProgressText = "";
                    updateDownloadedTag = tag;
                    renderUpdateCard();
                    Toast.makeText(this, "Update downloaded — opening installer",
                            Toast.LENGTH_SHORT).show();
                    installUpdateApk(apk);
                });
            } catch (Throwable t) {
                try { if (part.exists()) part.delete(); } catch (Throwable ignored) {}
                final String msg = t.getMessage() == null ? t.toString() : t.getMessage();
                main.post(() -> {
                    updateDownloading = false;
                    updateProgressText = "";
                    renderUpdateCard();
                    Toast.makeText(this, "Update download failed: " + msg,
                            Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void installUpdateApk(File apk) {
        try {
            Uri uri = FileProvider.getUriForFile(this,
                    getPackageName() + ".updates", apk);
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                    | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
        } catch (Throwable t) {
            Toast.makeText(this, "Could not open installer: " + t, Toast.LENGTH_LONG).show();
        }
    }

    private static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    private static HttpURLConnection openHttp(String url, int connectMs, int readMs)
            throws Exception {
        String current = url;
        for (int i = 0; i < 8; i++) {
            HttpURLConnection conn = (HttpURLConnection) new URL(current).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(connectMs);
            conn.setReadTimeout(readMs);
            conn.setRequestProperty("Accept", "application/octet-stream");
            conn.setRequestProperty("User-Agent", "RebirthRoot-cm7/" + BuildConfig.VERSION_NAME);
            int code = conn.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String location = conn.getHeaderField("Location");
                conn.disconnect();
                if (location == null || location.isEmpty()) break;
                current = new URL(new URL(current), location).toString();
                continue;
            }
            if (code != 200) {
                conn.disconnect();
                throw new Exception("HTTP " + code);
            }
            return conn;
        }
        throw new Exception("too many redirects");
    }

    private String fetchSha256(String url) {
        HttpURLConnection conn = null;
        try {
            conn = openHttp(url, 10000, 10000);
            StringBuilder sb = new StringBuilder();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(
                    conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null && sb.length() < 512) {
                    sb.append(line).append('\n');
                }
            }
            String first = sb.toString().trim().split("\\s+")[0].toLowerCase(Locale.ROOT);
            return first.matches("[0-9a-f]{64}") ? first : null;
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void dismissUpdate() {
        if (prefs != null && !updateTag.isEmpty()) {
            prefs.edit().putString("update_dismissed_tag", updateTag).apply();
        }
        renderUpdateCard();
    }

    private UpdateInfo fetchLatestRelease() {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(LATEST_RELEASE_API);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(8000);
            conn.setRequestProperty("Accept", "application/vnd.github+json");
            conn.setRequestProperty("User-Agent", "RebirthRoot-cm7/" + BuildConfig.VERSION_NAME);
            if (conn.getResponseCode() != 200) return null;
            StringBuilder raw = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) raw.append(line).append('\n');
            }
            if (raw.length() == 0) return null;
            JSONObject root = new JSONObject(raw.toString());
            String tag = root.optString("tag_name", "").trim();
            if (tag.isEmpty()) return null;
            String name = root.optString("name", "").trim();
            String html = root.optString("html_url", REPO_URL).trim();
            if (html.isEmpty()) html = REPO_URL;
            String apkUrl = "";
            String apkName = "";
            String apkShaUrl = "";
            JSONArray assets = root.optJSONArray("assets");
            if (assets != null) {
                for (int i = 0; i < assets.length(); i++) {
                    JSONObject asset = assets.optJSONObject(i);
                    if (asset == null) continue;
                    String assetName = asset.optString("name", "");
                    String assetUrl = asset.optString("browser_download_url", "");
                    if (assetName.toLowerCase(Locale.ROOT).endsWith(".apk")
                            && !assetUrl.isEmpty()
                            && (apkUrl.isEmpty()
                            || assetName.equalsIgnoreCase("RebirthRoot-cm7.apk"))) {
                        apkUrl = assetUrl;
                        apkName = assetName;
                    }
                }
                for (int i = 0; i < assets.length(); i++) {
                    JSONObject asset = assets.optJSONObject(i);
                    if (asset == null) continue;
                    String assetName = asset.optString("name", "");
                    String assetUrl = asset.optString("browser_download_url", "");
                    if (assetUrl.isEmpty()) continue;
                    String lower = assetName.toLowerCase(Locale.ROOT);
                    if ((!apkName.isEmpty() && assetName.equalsIgnoreCase(apkName + ".sha256"))
                            || lower.endsWith(".apk.sha256")) {
                        apkShaUrl = assetUrl;
                        break;
                    }
                }
            }
            return new UpdateInfo(tag, name, html, apkUrl, apkName, apkShaUrl);
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static boolean isNewerVersionTag(String latest, String current) {
        List<Integer> a = versionNumbers(latest);
        List<Integer> b = versionNumbers(current);
        int count = Math.max(a.size(), b.size());
        for (int i = 0; i < count; i++) {
            int va = i < a.size() ? a.get(i) : 0;
            int vb = i < b.size() ? b.get(i) : 0;
            if (va != vb) return va > vb;
        }
        return false;
    }

    private static List<Integer> versionNumbers(String value) {
        List<Integer> out = new ArrayList<>();
        if (value == null) return out;
        StringBuilder num = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c >= '0' && c <= '9') {
                num.append(c);
            } else if (num.length() > 0) {
                try { out.add(Integer.parseInt(num.toString())); } catch (Throwable ignored) {}
                num.setLength(0);
            }
        }
        if (num.length() > 0) {
            try { out.add(Integer.parseInt(num.toString())); } catch (Throwable ignored) {}
        }
        return out;
    }

    private void updateCustomRowVisibility() {
        b.suCustomRow.setVisibility("other".equals(suManagerId) ? View.VISIBLE : View.GONE);
    }

    private void handleShizukuAccess() {
        if (!engine.hasShizukuBinder()) {
            if (!engine.isShizukuInstalled()) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW,
                            Uri.parse("https://shizuku.rikka.app/download/")));
                } catch (Throwable t) {
                    Toast.makeText(this, "Shizuku is not installed", Toast.LENGTH_SHORT).show();
                }
                return;
            }
            String shizukuPkg = engine.getShizukuPackage();
            Intent launch = shizukuPkg == null ? null
                    : getPackageManager().getLaunchIntentForPackage(shizukuPkg);
            if (launch != null) {
                startActivity(launch);
            } else {
                Toast.makeText(this, "Open Shizuku to start its service", Toast.LENGTH_SHORT).show();
            }
            return;
        }
        if (!engine.hasShizukuPermission()) {
            engine.requestShizukuPermission();
            return;
        }
        if (!engine.hasService()) {
            engine.ensureBound();
        }
    }

    private boolean isDeviceUnsupported() {
        DeviceProfile profile = DeviceProfile.current();
        return profile == null || !profile.supportsMethod(rootMethod.id);
    }

    private void handleExploitClick() {
        if (runActive || runDone) {
            showTerminal();
            return;
        }
        if (isDeviceUnsupported()) {
            diagnoseAndRequestDeviceSupport();
            return;
        }
        if (!readyToExploit) {
            renderExploitReadiness();
            Toast.makeText(this, readinessMessage, Toast.LENGTH_SHORT).show();
            return;
        }
        if (!engine.hasService()) {
            Toast.makeText(this, "Allow Shizuku access first", Toast.LENGTH_SHORT).show();
            return;
        }
        beginRun();
    }

    private void beginRun() {
        DeviceProfile profile = DeviceProfile.current();
        if (profile == null || !profile.supportsMethod(rootMethod.id)) {
            Toast.makeText(this, "Selected root method is not enabled for this device",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        runActive = true;
        runDone = false;
        runSuccess = false;
        lastEngineLog = "";
        terminalBuffer.setLength(0);
        resolvedManagerPackage = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);

        terminalBuffer.append(buildDeviceLogHeader());
        terminalBuffer.append(rootMethod == RootMethod.CVE_2026_143466
                ? EXPLOIT_SCRIPT_143466 : EXPLOIT_SCRIPT_143204);
        terminalBuffer.append("# SU manager: ")
                .append(resolvedManagerPackage == null ? "none detected" : resolvedManagerPackage)
                .append("\n");

        b.terminalResult.setVisibility(View.GONE);
        b.btnCopyLogs.setVisibility(View.GONE);
        b.btnDone.setVisibility(View.GONE);
        b.terminalStatus.setText("Starting");
        updateTerminalText(true);
        showTerminal();
        engine.setSelectedMethod(rootMethod.id);
        engine.startExploit(PASSES);
        renderAll();
    }

    private String buildDeviceLogHeader() {
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        String device = model;
        if (!manufacturer.isEmpty()
                && !model.toLowerCase(Locale.ROOT).startsWith(manufacturer.toLowerCase(Locale.ROOT))) {
            device = manufacturer + " " + model;
        }
        String abi = Build.SUPPORTED_ABIS.length == 0 ? "—" : Build.SUPPORTED_ABIS[0];
        String manager = resolvedManagerPackage == null ? "none selected"
                : SuManagerSupport.packageLabel(resolvedManagerPackage)
                + " (" + resolvedManagerPackage + ")";
        return "# RebirthRoot device info\n" +
                "# Model: " + device + "\n" +
                "# Android: " + Build.VERSION.RELEASE
                + " (API " + Build.VERSION.SDK_INT + ")\n" +
                "# Kernel: " + System.getProperty("os.version") + "\n" +
                "# Method: " + rootMethod.shortName + " — " + rootMethod.tagline + "\n" +
                "# ABI: " + abi + "\n" +
                "# SELinux: " + selinuxState + "\n" +
                "# SU manager: " + manager + "\n" +
                "# App version: " + BuildConfig.VERSION_NAME
                + " (" + BuildConfig.VERSION_CODE + ")\n\n";
    }

    private void onEngineUpdate() {
        if (b == null) return;

        String log = engine.getLog();
        if (runActive && !log.equals(lastEngineLog)) {
            if (log.startsWith(lastEngineLog)) {
                String delta = log.substring(lastEngineLog.length());
                if (!delta.isEmpty()) appendTerminal(delta);
            } else {
                appendTerminal(log);
            }
            lastEngineLog = log;
            updateTerminalText(true);
        }

        if (!engine.hasService()) diagnosticsRequested = false;
        if (engine.hasService() && !diagnosticsRequested) {
            diagnosticsRequested = true;
            engine.runDiagnostics();
        }
        String diagnostics = engine.getDiagnosticsText();
        if (diagnostics != null) {
            if (diagnostics.contains("Permissive")) {
                selinuxState = "Permissive";
            } else if (diagnostics.contains("Enforcing")) {
                selinuxState = "Enforcing";
            }
        }

        if (runActive && !runDone && engine.isQuarantined()) {
            completeRun(false);
        } else if (runActive && !runDone) {
            if (engine.isRootAchieved()) {
                // The SU-manager handoff is manual: the user taps "Assign root" on Home.
                if (resolvedManagerPackage == null) {
                    appendTerminal("\n# No SU manager selected — root only. This in-memory "
                            + "session does not survive a reboot.\n");
                } else {
                    appendTerminal("\n# Root session is live. Handoff is manual —"
                            + " tap \"Assign root\" on Home to hand it to "
                            + resolvedManagerPackage + ".\n");
                }
                completeRun(true);
            } else if (engine.isFailed()
                    || (engine.getExitCode() != Integer.MIN_VALUE
                    && !engine.isStarting() && !engine.isRunning())) {
                String error = engine.getLastError();
                if (error != null && !error.isEmpty()) appendTerminal("\n# " + error + "\n");
                String phase = engine.getPhaseLine();
                if (phase != null && !phase.isEmpty()) appendTerminal("# " + phase + "\n");
                appendTerminal("\n# Exploit failed.\n");
                completeRun(false);
            }
        }

        renderAll();
    }

    private static String prefixScript(String script) {
        StringBuilder out = new StringBuilder();
        for (String line : script.split("\n")) {
            if (line.isEmpty()) continue;
            out.append("$ ").append(line).append('\n');
        }
        return out.toString();
    }

    private void completeRun(boolean success) {
        if (runDone) return;
        runDone = true;
        runActive = false;
        boolean quarantined = engine.isQuarantined();
        // A quarantined run keeps the policy pages it wrote, so it can never be
        // reported as a live root even if the log contains PWN_SUCCESS.
        boolean live = success && !quarantined;
        runSuccess = live;
        if (live) {
            appendTerminal("\n# Root successful.\n");
            failedThisBoot = false;
            prefs.edit().remove("failed_boot_wall").apply();
            rootProbeStarted = true;
            rootDetected = true;
            rootConfirmed = true;
            rootSticky = true;
            rootStatusDetail = engine.isKernelSuLoaded()
                    ? "SU module loaded" : "In-memory root session";
            // The SELinux write succeeded before PWN_SUCCESS; refresh the
            // diagnostics-backed label so the Device info card does not keep
            // the pre-root "Enforcing" value.
            selinuxState = "Permissive";
            diagnosticsRequested = false;
            engine.runDiagnostics();
        } else {
            failedThisBoot = true;
            prefs.edit().putLong("failed_boot_wall",
                    System.currentTimeMillis() - SystemClock.elapsedRealtime()).apply();
            if (quarantined) {
                appendTerminal("\n# Run quarantined: kernel pages were written but the root "
                        + "listener never came up. Reboot before trying again.\n");
            }
            rootDetected = false;
            rootSticky = false;
            rootConfirmed = false;
            rootStatusDetail = quarantined
                    ? "Last run was quarantined — reboot required"
                    : "No active root session";
        }
        b.terminalResult.setText(live ? "Success" : "Failed");
        b.terminalResult.setTextColor(ContextCompat.getColor(this,
                live ? R.color.success_green : R.color.nothing_red_bright));
        b.terminalResult.setVisibility(View.VISIBLE);
        b.btnCopyLogs.setVisibility(View.VISIBLE);
        b.btnDone.setVisibility(live ? View.VISIBLE : View.GONE);
        b.terminalStatus.setText(live ? "Success" : "Failed");
        updateTerminalText(true);
        renderAll();
    }

    private void renderAll() {
        if (b == null) return;
        renderDeviceProfile();
        renderTabs();
        renderRootStatusCard();
        renderRootMethodCard();
        renderShizukuState();
        renderSuStatus();
        renderCustomManagerRow();
        if (b.homeContainer.getVisibility() == View.VISIBLE) {
            renderExploitReadiness();
            renderExploitButton();
            renderHandoffCard();
            renderHardeningCard();
            renderSocketHolderCard();
            renderSteps();
            renderUpdateCard();
        }
        renderTerminalStatus();
        b.deviceSelinux.setText(selinuxState);
    }

    private void confirmUnrootAndReboot() {
        if (rebootRequested) return;
        new AlertDialog.Builder(this)
                .setTitle("Unroot & reboot?")
                .setMessage("Restart the phone. Live in-memory root normally clears on reboot, but persistent manager settings may remain.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Unroot & Reboot", (dialog, which) -> performUnrootAndReboot())
                .show();
    }

    private void performUnrootAndReboot() {
        if (rebootRequested) return;
        rebootRequested = true;
        b.btnUnrootReboot.setEnabled(false);
        b.btnUnrootReboot.setText("Requesting reboot…");
        final long attempt = ++rebootAttempt;
        main.removeCallbacks(rebootWatchdog);
        main.postDelayed(rebootWatchdog, 35_000);
        engine.rebootDevice(result -> {
            if (isFinishing() || isDestroyed() || !rebootRequested || attempt != rebootAttempt) return;
            if (result == RebootOutcome.REJECTED || result == RebootOutcome.UNAVAILABLE) {
                resetRebootButton();
                new AlertDialog.Builder(this)
                        .setTitle("Automatic reboot unavailable")
                        .setMessage("The available reboot request was denied or failed. Restart the phone using its system power menu.")
                        .setPositiveButton("OK", null)
                        .show();
                return;
            }
            b.btnUnrootReboot.setText("Waiting for restart…");
            main.removeCallbacks(rebootWatchdog);
            main.postDelayed(rebootWatchdog, 12_000);
        });
    }

    private void resetRebootButton() {
        rebootRequested = false;
        main.removeCallbacks(rebootWatchdog);
        if (b == null) return;
        b.btnUnrootReboot.setEnabled(true);
        b.btnUnrootReboot.setText("Unroot & Reboot");
    }

    private void onRebootNotObserved() {
        if (!rebootRequested || isFinishing() || isDestroyed()) return;
        resetRebootButton();
        Toast.makeText(this, "Restart not confirmed. Use the system power menu if the phone is still running.",
                Toast.LENGTH_LONG).show();
    }

    private void renderRootStatusCard() {
        if (!rootProbeStarted) {
            b.rootStatusTitle.setText("Checking…");
            b.rootStatusTitle.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
            b.rootStatusDetail.setText("Detecting root status");
        } else if (rootDetected) {
            b.rootStatusTitle.setText("Rooted");
            b.rootStatusTitle.setTextColor(ContextCompat.getColor(this, R.color.success_green));
            b.rootStatusDetail.setText(rootStatusDetail);
        } else {
            b.rootStatusTitle.setText("Not rooted");
            b.rootStatusTitle.setTextColor(ContextCompat.getColor(this, R.color.text_primary));
            b.rootStatusDetail.setText(engine.isQuarantined()
                    ? "Last run was quarantined — reboot required"
                    : "No active root session");
        }
        int dotColor = !rootProbeStarted ? R.color.text_muted
                : rootDetected ? R.color.success_green : R.color.text_muted;
        b.statusDot.setBackgroundTintList(
                ColorStateList.valueOf(ContextCompat.getColor(this, dotColor)));
        b.btnUnrootReboot.setVisibility(rootDetected ? View.VISIBLE : View.GONE);
        if (rootDetected && !rebootRequested) {
            b.btnUnrootReboot.setEnabled(true);
            b.btnUnrootReboot.setText("Unroot & Reboot");
        }
    }

    private void requestRootStatusProbe() {
        long now = SystemClock.uptimeMillis();
        if (rootProbeInFlight || now - lastRootProbeAt < 1200) return;
        lastRootProbeAt = now;
        rootProbeInFlight = true;
        rootProbeExecutor.execute(() -> {
            boolean shell = SuManagerSupport.probeRootShell();
            boolean ksu = engine.isKernelSuLoaded();
            boolean inMemory = engine.isPwnStageAlive();
            boolean sticky = rootSticky || (rootConfirmed && !engine.isQuarantined());
            boolean suRoot = false;
            if (!shell && !ksu && !inMemory && !sticky) {
                suRoot = SuManagerSupport.probeSuRoot();
            }
            boolean rooted = shell || ksu || inMemory || suRoot || sticky;
            final boolean suRootNow = suRoot;
            boolean quarantined = engine.isQuarantined();
            String detail = shell ? "Root shell available"
                    : ksu ? "SU module loaded"
                    : suRoot ? "SU root shell available"
                    : quarantined ? "No root — the last run was quarantined, reboot required"
                    : inMemory ? "In-memory root session (listener starting)"
                    : rootSticky ? "Root session retired"
                    : "No active root session";
            main.post(() -> {
                rootProbeInFlight = false;
                boolean changed = !rootProbeStarted || rooted != rootDetected
                        || !detail.equals(rootStatusDetail);
                rootProbeStarted = true;
                rootDetected = rooted;
                suRootAvailable = suRootNow;
                rootStatusDetail = detail;
                if (changed && b != null) renderAll();
            });
        });
    }

    private void renderShizukuState() {
        boolean service = engine.hasService();
        boolean binder = engine.hasShizukuBinder();
        boolean permission = engine.hasShizukuPermission();

        if (service) {
            int uid = engine.getShizukuUid();
            String identity = uid == 0 ? "root" : uid == 2000 ? "ADB shell" : "uid " + uid;
            b.shizukuStatus.setText("Connected  •  " + identity);
            b.btnShizukuAccess.setVisibility(View.GONE);
        } else if (!binder) {
            if (!engine.isShizukuInstalled()) {
                b.shizukuStatus.setText("Not installed");
                b.btnShizukuAccess.setText("Install");
            } else {
                b.shizukuStatus.setText("Not running");
                b.btnShizukuAccess.setText("Open");
            }
            b.btnShizukuAccess.setVisibility(View.VISIBLE);
        } else if (!permission) {
            b.shizukuStatus.setText("Permission required");
            b.btnShizukuAccess.setText("Allow");
            b.btnShizukuAccess.setVisibility(View.VISIBLE);
        } else {
            String status;
            if (engine.isBinding()) status = "Connecting…";
            else if (rootDetected) status = "Shizuku ready (not needed while rooted)";
            else status = "Shizuku running — tap Connect";
            b.shizukuStatus.setText(status);
            b.btnShizukuAccess.setText("Connect");
            b.btnShizukuAccess.setVisibility(View.VISIBLE);
        }
    }

    private void renderSuStatus() {
        String label = SuManagerSupport.labelOf(suManagerId);
        String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        boolean ksuActive = engine.isKernelSuLoaded();
        String status;
        if ("auto".equals(suManagerId)) {
            status = pkg == null ? "No supported manager detected"
                    : "Detected: " + SuManagerSupport.packageLabel(pkg) + " (" + pkg + ")";
        } else if ("other".equals(suManagerId)) {
            if (suCustomPackage.isEmpty()) {
                status = "No app selected";
            } else if (!SuManagerSupport.isValidPackageName(suCustomPackage)) {
                status = "Invalid app selection";
            } else if (!SuManagerSupport.isInstalled(this, suCustomPackage)) {
                status = "Not installed: " + suCustomPackage;
            } else {
                status = "Selected: " + SuManagerSupport.appLabel(this, suCustomPackage);
            }
        } else {
            status = pkg == null ? label + " is not installed"
                    : "Selected: " + SuManagerSupport.packageLabel(pkg);
        }
        // KernelSU backends only answer root after they load a module; a live
        // in-memory session means the module is already owned by the backend.
        if (ksuActive) {
            status += "  •  module loaded";
        } else if (rootDetected && pkg != null) {
            status += "  •  tap Assign root to load the module";
        }
        b.suStatusText.setText(status);
    }

    private void renderCustomManagerRow() {
        if (!"other".equals(suManagerId)) {
            b.suCustomRow.setVisibility(View.GONE);
            return;
        }
        b.suCustomRow.setVisibility(View.VISIBLE);
        int muted = ContextCompat.getColor(this, R.color.text_muted);
        if (suCustomPackage.isEmpty()) {
            b.suCustomIcon.setImageResource(R.drawable.ic_flame);
            b.suCustomIcon.setImageTintList(ColorStateList.valueOf(muted));
            b.suCustomName.setText("No app selected");
            b.suCustomPackageText.setText("Choose an installed app");
            b.btnSuPick.setText("Choose app");
            return;
        }
        try {
            PackageManager pm = getPackageManager();
            ApplicationInfo ai = pm.getApplicationInfo(suCustomPackage, 0);
            CharSequence label = ai.loadLabel(pm);
            b.suCustomIcon.setImageDrawable(ai.loadIcon(pm));
            b.suCustomIcon.setImageTintList(null);
            b.suCustomName.setText(label == null || label.length() == 0
                    ? suCustomPackage : label.toString());
            b.suCustomPackageText.setText(suCustomPackage);
        } catch (Throwable t) {
            b.suCustomIcon.setImageResource(R.drawable.ic_flame);
            b.suCustomIcon.setImageTintList(ColorStateList.valueOf(muted));
            b.suCustomName.setText("App not installed");
            b.suCustomPackageText.setText(suCustomPackage);
        }
        b.btnSuPick.setText("Change");
    }

    private void showSuAppPicker() {
        if (suPickerDialog != null && suPickerDialog.isShowing()) return;
        View content = LayoutInflater.from(this).inflate(R.layout.dialog_su_app_picker, null);
        EditText search = content.findViewById(R.id.appPickerSearch);
        ListView list = content.findViewById(R.id.appPickerList);
        SuAppPickerAdapter adapter = new SuAppPickerAdapter(loadInstalledApps());
        list.setAdapter(adapter);
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                adapter.filter(s.toString());
            }
        });

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Select SU manager")
                .setView(content)
                .setNegativeButton("Cancel", null)
                .create();
        list.setOnItemClickListener((parent, view, position, id) -> {
            AppEntry entry = adapter.getItem(position);
            dialog.dismiss();
            selectCustomManager(entry.info.packageName);
        });
        dialog.setOnDismissListener(d -> {
            if (suPickerDialog == dialog) suPickerDialog = null;
        });
        suPickerDialog = dialog;
        dialog.show();
        Window window = dialog.getWindow();
        if (window != null) {
            int width = (int) (getResources().getDisplayMetrics().widthPixels * 0.92f);
            window.setLayout(width, WindowManager.LayoutParams.WRAP_CONTENT);
        }
    }

    private List<AppEntry> loadInstalledApps() {
        PackageManager pm = getPackageManager();
        List<AppEntry> entries = new ArrayList<>();
        for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
            if (getPackageName().equals(ai.packageName)) continue;
            CharSequence label = ai.loadLabel(pm);
            String text = label == null ? "" : label.toString().trim();
            if (text.isEmpty()) text = ai.packageName;
            entries.add(new AppEntry(ai, text));
        }
        Collator collator = Collator.getInstance(Locale.getDefault());
        Collections.sort(entries, (a, b) -> collator.compare(a.label, b.label));
        return entries;
    }

    private void selectCustomManager(String pkg) {
        suManagerId = "other";
        suCustomPackage = pkg;
        prefs.edit().putString("su_manager", "other")
                .putString("su_custom_package", pkg).apply();
        int otherIndex = SuManagerSupport.indexOf("other");
        if (b.spinnerSuManager.getSelectedItemPosition() != otherIndex) {
            b.spinnerSuManager.setSelection(otherIndex, false);
        }
        renderAll();
    }

    private void requestReadinessCheck() {
        if (readinessInFlight) return;
        readinessInFlight = true;
        final boolean haveService = engine.hasService();
        final boolean checkPwn = engine.hasService() && !rootDetected;
        readinessExecutor.execute(() -> {
            float load = haveService ? engine.getLoad1() : -1f;
            boolean pwnAlive = checkPwn && engine.isPwnStageAlive();
            main.post(() -> {
                readinessInFlight = false;
                load1 = load;
                pwnStageAlive = pwnAlive;
                readinessChecked = true;
                if (b != null && readinessActive) {
                    renderExploitReadiness();
                    renderExploitButton();
                }
            });
        });
    }

    private void renderExploitReadiness() {
        int green = ContextCompat.getColor(this, R.color.success_green);
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int primary = ContextCompat.getColor(this, R.color.text_primary);
        DeviceProfile profile = DeviceProfile.current();
        boolean waitGated = rootMethod.requiresBootSettle;
        // Methods with no readiness gate should not show a "No wait required"
        // card at all. Hidden cards are skipped by renderSteps() numbering.
        b.readinessCard.setVisibility(
                rootDetected || !rootMethod.requiresBootSettle
                        ? View.GONE : View.VISIBLE);
        boolean ready = false;
        int color = neutral;
        String message = "Checking phone readiness…";
        String detail = waitGated
                ? "Reading boot time and CPU load…"
                : "No boot wait time and no CPU-load gate for this method.";
        float limit = cpuLoadLimit();
        long bootSeconds = Math.min(SystemClock.elapsedRealtime() / 1000L,
                MIN_BOOT_AGE_MS / 1000L);
        String loadText = load1 < 0f ? "—" : String.format(Locale.US, "%.1f", load1);
        if (waitGated) {
            b.readinessBootValue.setText(bootSeconds + "s");
            b.readinessBootValue.setTextColor(bootSeconds >= 120 ? green : primary);
            b.readinessBootSub.setText("120s required");
            b.readinessCpuValue.setText(loadText);
            b.readinessCpuValue.setTextColor(load1 < 0f ? primary
                    : (load1 > limit ? red : green));
            b.readinessCpuSub.setText(String.format(Locale.US, "limit %.1f", limit));
        } else {
            b.readinessBootValue.setText("No wait");
            b.readinessBootValue.setTextColor(green);
            b.readinessBootSub.setText("starts immediately");
            b.readinessCpuValue.setText("No gate");
            b.readinessCpuValue.setTextColor(green);
            b.readinessCpuSub.setText("load is not checked");
        }
        if (rootDetected) {
            message = "Already rooted";
            detail = "A root session is active. Use Unroot & Reboot to start over.";
            color = green;
        } else if (profile == null) {
            message = "Device not supported";
            detail = "No matching profile. Tap Diagnose to collect exploit prerequisites and request support on GitHub.";
            color = red;
        } else if (!profile.supportsMethod(rootMethod.id)) {
            message = "Device not supported";
            detail = profile.label + " is survey-only for " + rootMethod.shortName
                    + " in this build. Tap Diagnose to request support on GitHub.";
            color = red;
        } else if (runActive) {
            message = "Exploit running";
            detail = "Keep the phone idle until the attempt completes.";
        } else if (runDone && !runSuccess) {
            message = "Reboot required";
            detail = "The last attempt failed. Reboot before trying again.";
            color = red;
        } else if (failedThisBoot) {
            message = "Reboot required";
            detail = "A previous attempt failed on this boot. Reboot before trying again.";
            color = red;
        } else if (!readinessChecked) {
            message = "Checking phone readiness…";
            detail = waitGated
                    ? "Reading boot time and CPU load…"
                    : "No boot wait time and no CPU-load gate for this method.";
        } else if (pwnStageAlive) {
            message = "Reboot required";
            detail = "A previous exploit process is still running. Reboot before trying again.";
            color = red;
        } else if (!engine.hasService()) {
            message = "Shizuku not connected";
            detail = "Start Shizuku with ADB and allow RebirthRoot access.";
        } else if (!rootProbeStarted) {
            message = "Checking phone readiness…";
            detail = "Detecting the current root state.";
        } else if (waitGated && SystemClock.elapsedRealtime() < MIN_BOOT_AGE_MS) {
            message = "Waiting for boot to settle";
            detail = "Android is completing post-boot work. Exploit will enable when the settle period ends.";
        } else if (waitGated && load1 < 0f) {
            message = "CPU load unavailable";
            detail = "Could not read CPU load through Shizuku. Check the connection.";
        } else if (waitGated && load1 > limit) {
            message = "Waiting for CPU load to settle";
            detail = "CPU load is above the recommended limit.";
        } else {
            message = "Ready to exploit";
            detail = waitGated
                    ? "Device is idle. Tap Exploit and leave the phone untouched."
                    : "No wait required. Tap Exploit to run " + rootMethod.shortName + ".";
            color = green;
            ready = true;
        }
        readyToExploit = ready;
        readinessMessage = message;
        b.exploitReadiness.setText(message);
        b.exploitReadiness.setTextColor(color);
        b.exploitReadinessDetail.setText(detail);
    }

    private void confirmExploitAnyway() {
        if (!rootMethod.requiresBootSettle) {
            beginRun();
            return;
        }
        float limit = cpuLoadLimit();
        long bootSeconds = Math.min(SystemClock.elapsedRealtime() / 1000L,
                MIN_BOOT_AGE_MS / 1000L);
        String loadText = load1 < 0f
                ? "unavailable"
                : String.format(Locale.US, "%.1f (limit %.1f)", load1, limit);
        String message = "The recommended readiness checks have not passed yet.\n\n" +
                "Recommended before starting:\n" +
                "• Wait 120 s after boot.\n" +
                "• CPU load at or below " + String.format(Locale.US, "%.1f", limit) + ".\n" +
                "• Keep Shizuku connected and the phone idle during the run.\n\n" +
                "Current:\n" +
                "• Boot settle: " + bootSeconds + " / 120 s\n" +
                "• CPU load: " + loadText + "\n\n" +
                "This root method is timing-sensitive. Higher CPU load and a busy boot reduce the chance of success. Starting now may fail and require a reboot.";
        new AlertDialog.Builder(this)
                .setTitle("Exploit anyway?")
                .setMessage(message)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Exploit anyway", (dialog, which) -> beginRun())
                .show();
    }

    private void reduceCpuLoad() {
        if (reducingLoad) return;
        reducingLoad = true;
        b.btnReduceLoad.setEnabled(false);
        b.btnReduceLoad.setText("Reducing…");
        readinessExecutor.execute(() -> {
            String result;
            try {
                result = engine.runShellCommandBlocking(
                        "n=0; for p in $(pm list packages -3 | cut -d: -f2); do " +
                        "case \"$p\" in moe.shizuku.privileged.api|com.rebirthroot) continue;; esac; " +
                        "am kill \"$p\" >/dev/null 2>&1 && n=$((n+1)); done; " +
                        "echo background_requests=$n");
            } catch (Throwable t) {
                result = "SHELL_ERROR: " + t;
            }
            final String out = result;
            main.post(() -> {
                reducingLoad = false;
                b.btnReduceLoad.setText("Reduce CPU load");
                String toast = out != null && out.contains("background_requests=")
                        ? "Background apps stopped. CPU load is rechecked automatically."
                        : "Could not reduce CPU load: " + (out == null ? "unknown" : out.trim());
                Toast.makeText(this, toast, Toast.LENGTH_LONG).show();
                requestReadinessCheck();
                renderExploitButton();
            });
        });
    }

    private void renderExploitButton() {
        boolean viewing = runActive || runDone;
        DeviceProfile profile = DeviceProfile.current();
        boolean unsupported = profile == null || !profile.supportsMethod(rootMethod.id);
        boolean diagnose = unsupported && !viewing;
        boolean active = viewing || readyToExploit || diagnose;
        // Once root is live there is nothing left to exploit, so the whole step goes away.
        // While a run is open the button stays as the way back into its log.
        b.stepExploitCard.setVisibility(!rootDetected || viewing ? View.VISIBLE : View.GONE);
        b.btnExploit.setEnabled(active && !(diagnose && deviceDiagnosisRunning));
        b.btnExploit.setText(viewing ? "View Terminal"
                : (unsupported ? "Diagnose" : "Exploit"));
        b.btnExploit.setBackgroundTintList(ColorStateList.valueOf(ContextCompat.getColor(this,
                active ? R.color.nothing_red : R.color.surface_high)));
        b.btnExploit.setTextColor(ContextCompat.getColor(this,
                active ? R.color.white : R.color.text_secondary));
        b.btnExploit.setStrokeWidth(active ? 0 : dp(1.5f));
        b.btnExploit.setStrokeColor(ColorStateList.valueOf(ContextCompat.getColor(this,
                active ? R.color.nothing_red : R.color.stroke)));
        boolean canExploitAnyway = rootMethod.requiresBootSettle
                && readinessChecked && !readyToExploit
                && !rootDetected && !runActive && !runDone && !failedThisBoot
                && !pwnStageAlive && engine.hasService() && rootProbeStarted
                && profile != null && profile.supportsMethod(rootMethod.id);
        b.btnExploitAnyway.setVisibility(canExploitAnyway ? View.VISIBLE : View.GONE);
        b.btnExploitAnyway.setEnabled(canExploitAnyway);
        // Killing background apps only helps once the boot settle wait is over and CPU
        // load is the thing holding the run back.
        boolean loadIsBlocking = rootMethod.requiresBootSettle
                && SystemClock.elapsedRealtime() >= MIN_BOOT_AGE_MS
                && load1 > cpuLoadLimit();
        boolean canReduceLoad = canExploitAnyway && loadIsBlocking;
        b.btnReduceLoad.setVisibility(canReduceLoad ? View.VISIBLE : View.GONE);
        b.btnReduceLoad.setEnabled(canReduceLoad && !reducingLoad);
        if (!reducingLoad) b.btnReduceLoad.setText("Reduce CPU load");
    }

    private static float cpuLoadLimitFor(int cores) {
        return Math.max(2f, cores * 0.5f);
    }

    private float cpuLoadLimit() {
        return cpuLoadLimitFor(Runtime.getRuntime().availableProcessors());
    }

    private int dp(float value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics()));
    }

    /**
     * Paints the guided-flow badges. Steps that are finished show a green check, the first
     * unfinished step is highlighted in red, and later steps stay dim. Numbers are assigned
     * over the visible steps only, so hiding a step never leaves a gap in the sequence.
     */
    private void renderSteps() {
        boolean readyDone = rootDetected || readyToExploit;
        boolean exploitDone = rootDetected;
        boolean handoffDone = rootDetected && engine.isKernelSuLoaded();
        DeviceProfile profile = DeviceProfile.current();
        boolean exploitAllowed = profile != null && profile.supportsMethod(rootMethod.id);
        boolean waitGated = rootMethod.requiresBootSettle;
        String profileState = profile == null ? "Unsupported" : "Unavailable";
        boolean rootLive = rootDetected || engine.isPwnStageAlive();
        boolean shizukuDone = engine.hasService() || rootLive;
        b.step2Title.setText(waitGated ? "Device readiness" : "No wait required");
        b.step3Title.setText(exploitAllowed
                ? "Run " + rootMethod.shortName : "Diagnose device");

        boolean readyVisible = b.readinessCard.getVisibility() == View.VISIBLE;
        boolean exploitVisible = b.stepExploitCard.getVisibility() == View.VISIBLE;

        int[] number = new int[1];
        applyStep(b.step1Badge, b.step1State, number, true, shizukuDone, !shizukuDone,
                engine.hasService() ? "Connected" : (rootLive ? "Root active" : "Needed"));
        applyStep(b.step2Badge, b.step2State, number, readyVisible, readyDone,
                shizukuDone && !readyDone && exploitAllowed,
                readyDone ? (waitGated ? "Ready" : "No wait") : (!exploitAllowed ? profileState
                        : (readinessChecked ? "Waiting" : "Checking…")));
        applyStep(b.step3Badge, b.step3State, number, exploitVisible, rootLive,
                (readyDone || rootLive) && !rootLive && exploitAllowed,
                rootLive ? "Rooted" : (!exploitAllowed ? profileState
                        : (runActive ? "Running" : "Waiting")));
        applyStep(b.step4Badge, b.step4State, number, true, handoffDone,
                rootLive && !handoffDone,
                handoffDone ? "Assigned" : (rootLive ? "Ready" : "Waiting"));
    }

    private void applyStep(TextView badge, TextView state, int[] number,
                           boolean visible, boolean done, boolean active, String stateText) {
        if (visible) number[0]++;
        badge.setText(done ? "✓" : String.valueOf(number[0]));
        int badgeBg;
        int badgeText;
        int stateColor;
        if (done) {
            badgeBg = R.drawable.bg_step_done;
            badgeText = R.color.success_green;
            stateColor = R.color.success_green;
        } else if (active) {
            badgeBg = R.drawable.bg_step_active;
            badgeText = R.color.white;
            stateColor = R.color.text_secondary;
        } else {
            badgeBg = R.drawable.bg_step_idle;
            badgeText = R.color.text_muted;
            stateColor = R.color.text_muted;
        }
        badge.setBackgroundResource(badgeBg);
        badge.setTextColor(ContextCompat.getColor(this, badgeText));
        state.setText(stateText);
        state.setTextColor(ContextCompat.getColor(this, stateColor));
    }

    private void renderSocketHolderCard() {
        if (b == null) return;
        boolean show = rootDetected
                && RootMethod.CVE_2026_143466.id.equals(rootMethod.id)
                && !suRootAvailable;
        b.socketHolderCard.setVisibility(show ? View.VISIBLE : View.GONE);
        if (!show) {
            socketHolderRequestInFlight = false;
            return;
        }
        boolean active = engine.isSocketHolderActive();
        if (active) {
            b.socketHolderStatus.setText("Root-owned holder active");
            b.socketHolderStatus.setTextColor(ContextCompat.getColor(this, R.color.success_green));
            b.socketHolderDetail.setText("The trigger sockets are held by a uid 0 process. Keep the holder alive until reboot; do not kill it.");
            b.btnSocketHolder.setText("Root-owned holder active");
            b.btnSocketHolder.setEnabled(false);
        } else if (socketHolderRequestInFlight) {
            b.socketHolderStatus.setText("Moving trigger sockets…");
            b.socketHolderStatus.setTextColor(ContextCompat.getColor(this, R.color.text_secondary));
            b.socketHolderDetail.setText("Starting the root-owned holder and duplicating the open trigger-socket file descriptors.");
            b.btnSocketHolder.setText("Moving…");
            b.btnSocketHolder.setEnabled(false);
        } else {
            b.socketHolderStatus.setText("Trigger sockets are not held");
            b.socketHolderStatus.setTextColor(ContextCompat.getColor(this, R.color.text_primary));
            b.socketHolderDetail.setText("Stopping Shizuku or turning off USB debugging while root is active can panic the phone. Move the trigger sockets first if you need to do that.");
            b.btnSocketHolder.setText("Move the open trigger sockets to a root-owned holder");
            b.btnSocketHolder.setEnabled(true);
        }
    }

    private void requestSocketHolder() {
        if (socketHolderRequestInFlight || engine.isSocketHolderActive()) return;
        if (!rootDetected) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        socketHolderRequestInFlight = true;
        renderAll();
        socketHolderExecutor.execute(() -> {
            int pid = engine.getPwnPid();
            String result = pid > 1
                    ? runTerminalCommand(EngineManager.SOCKET_HOLDER_PATH + " " + pid)
                    : "ENGINE_PID_NOT_FOUND";
            boolean launched = pid > 1 && !isTerminalTransportDead(result);
            boolean active = false;
            if (launched) {
                for (int i = 0; i < 60; i++) {
                    if (engine.isSocketHolderActive()) { active = true; break; }
                    try { Thread.sleep(100); } catch (InterruptedException ignored) { }
                }
            }
            final boolean nowActive = active || engine.isSocketHolderActive();
            final boolean launchOk = launched;
            main.post(() -> {
                socketHolderRequestInFlight = false;
                if (nowActive) {
                    Toast.makeText(this, "Trigger sockets are now held by a uid 0 process.", Toast.LENGTH_SHORT).show();
                } else {
                    Toast.makeText(this, launchOk
                                    ? "Holder did not start — check the root transport"
                                    : "Could not reach the running engine", Toast.LENGTH_LONG).show();
                }
                renderAll();
            });
        });
    }

    private void renderHandoffCard() {
        String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        String label = pkg == null ? "No SU manager selected"
                : SuManagerSupport.packageLabel(pkg);
        boolean loaded = engine.isKernelSuLoaded();
        boolean assigned = rootDetected && (loaded || suRootAvailable);
        String status;
        String detail;
        boolean canAssign = false;
        if (handoffInProgress) {
            status = "Assigning root…";
            detail = handoffProgressText.isEmpty()
                    ? "Running the SU-manager handoff for " + label + "."
                    : handoffProgressText;
        } else if (pkg == null) {
            status = "No SU manager installed";
            detail = "Select an installed manager in the SU manager card.";
        } else if (!rootDetected) {
            status = "Root required";
            detail = "Run Exploit first, then assign the root session to " + label + ".";
        } else if (assigned) {
            status = "Root assigned";
            detail = label + " is managing the active root session."
                    + (lastHandoffDurationMs >= 0
                    ? " Last handoff: " + lastHandoffDurationMs + " ms." : "");
        } else if (engine.isPwnStageAlive()) {
            // pwn_stage parks forever after PWN_SUCCESS, so the in-memory
            // listener has to be stopped by the process exiting on attach.
            status = "Root ready to assign";
            detail = "Assign the active root session to " + label
                    + ". The engine shuts down once the module is loaded.";
            canAssign = true;
        } else {
            status = "Root ready to assign";
            detail = "Assign the active root session to " + label + ".";
            canAssign = true;
        }
        b.handoffStatus.setText(status);
        b.handoffDetail.setText(detail);
        boolean kazeSu = SuManagerSupport.managerKind(pkg) == SuManagerSupport.ManagerKind.KAZESU;
        if (b.switchAutoHardening.isChecked() != autoHardening) {
            b.switchAutoHardening.setChecked(autoHardening);
        }
        boolean susfs = "susfs".equals(hardeningMode);
        if (b.radioHardenSusfs.isChecked() != susfs) b.radioHardenSusfs.setChecked(susfs);
        if (b.radioHardenManual.isChecked() != !susfs) b.radioHardenManual.setChecked(!susfs);
        boolean controlsEnabled = !handoffInProgress && !assigned;
        b.switchAutoHardening.setEnabled(controlsEnabled);
        b.switchAutoHardening.setAlpha(controlsEnabled ? 1f : 0.45f);
        b.handoffHardenMethodGroup.setAlpha(autoHardening && controlsEnabled ? 1f : 0.45f);
        b.radioHardenSusfs.setEnabled(controlsEnabled && autoHardening && kazeSu);
        b.radioHardenManual.setEnabled(controlsEnabled && autoHardening);
        if (handoffInProgress) {
            b.btnHandoffRoot.setText("Assigning…");
        } else if (assigned) {
            b.btnHandoffRoot.setText("Root assigned ✓");
        } else {
            b.btnHandoffRoot.setText("Assign root");
        }
        b.btnHandoffRoot.setEnabled(canAssign && !handoffInProgress && !assigned);
        boolean showRepairKazeSu = kazeSu && rootDetected
                && (loaded || suRootAvailable);
        b.btnRepairKazeSu.setVisibility(showRepairKazeSu ? View.VISIBLE : View.GONE);
        b.btnRepairKazeSu.setEnabled(showRepairKazeSu && !handoffInProgress
                && !hardeningBusy);
    }

    private void renderHardeningCard() {
        if (b == null) return;
        boolean enabled = rootDetected && !hardeningBusy;
        String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        boolean kazeSu = SuManagerSupport.managerKind(pkg) == SuManagerSupport.ManagerKind.KAZESU;
        b.btnHardenApply.setEnabled(enabled && kazeSu);
        b.btnHardenManual.setEnabled(enabled);
        b.btnHardenRepairZygisk.setVisibility(kazeSu ? View.VISIBLE : View.GONE);
        b.btnHardenRepairZygisk.setEnabled(enabled && kazeSu);
        b.btnHardenDisableAdb.setEnabled(enabled);
        b.btnHardenEnableAdb.setEnabled(enabled);
        if (hardeningBusy) {
            b.hardeningStatus.setText("Running root fixes…");
        } else if (!rootDetected) {
            b.hardeningStatus.setText("Root required — run Exploit and assign root first.");
        } else {
            b.hardeningStatus.setText(hardeningStatusText);
        }
    }

    private File extractAssetToCache(String assetName, boolean force) throws Exception {
        File out = new File(getCacheDir(), assetName);
        if (!force && out.isFile() && out.length() > 0) return out;
        try (InputStream in = getAssets().open(assetName);
             FileOutputStream os = new FileOutputStream(out)) {
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = in.read(buffer)) > 0) os.write(buffer, 0, read);
        }
        return out;
    }

    private void stageAllAssetsToCache(SuManagerSupport.ManagerKind kind) throws Exception {
        int helperStaged = prefs == null ? -1 : prefs.getInt("staged_helper_version", -1);
        boolean helperForce = helperStaged != BuildConfig.VERSION_CODE;
        extractAssetToCache("rebirth_su", helperForce);
        if (helperForce && prefs != null) {
            prefs.edit().putInt("staged_helper_version", BuildConfig.VERSION_CODE).apply();
        }
        boolean kaze = kind == SuManagerSupport.ManagerKind.KAZESU;
        boolean baka = kind == SuManagerSupport.ManagerKind.BAKASU;
        if (!kaze && !baka) return;
        int lkmStaged = prefs == null ? -1 : prefs.getInt("staged_lkm_version", -1);
        boolean lkmForce = lkmStaged != BuildConfig.VERSION_CODE;
        if (kaze) {
            extractAssetToCache(EngineManager.activeKernelsuLkmAsset(), lkmForce);
            extractAssetToCache(EngineManager.activeSusfsLkmAsset(), lkmForce);
        } else {
            extractAssetToCache(EngineManager.activeBakasuLkmAsset(), lkmForce);
        }
        if (lkmForce && prefs != null) {
            prefs.edit().putInt("staged_lkm_version", BuildConfig.VERSION_CODE).apply();
        }
    }

    private File extractSusfsLkmAsset() throws Exception {
        int staged = prefs == null ? -1 : prefs.getInt("staged_lkm_version", -1);
        return extractAssetToCache(EngineManager.activeSusfsLkmAsset(),
                staged != BuildConfig.VERSION_CODE);
    }

    private static boolean rootScriptFailed(String out) {
        if (out == null || out.trim().isEmpty()) return true;
        return out.contains("REBIRTH_SU_CLIENT_ERROR")
                || out.contains("SU_ERROR:")
                || out.contains("SU_TIMEOUT")
                || out.contains("engine service not connected");
    }

    /**
     * Run a root script from the app process via /system/bin/su. The handoff
     * adds com.rebirthroot to KazeSU's allowlist before loading kernelsu.ko, so
     * this does not prompt for a root grant and works after Shizuku retires.
     */
    private String runSuDirect(String script, int timeoutMs) {
        Process p = null;
        try {
            p = new ProcessBuilder("/system/bin/su", "-M", "-c", script)
                    .redirectErrorStream(true).start();
            if (!p.waitFor(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                return "SU_TIMEOUT";
            }
            try (InputStream in = p.getInputStream()) {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buffer = new byte[4096];
                int count;
                while ((count = in.read(buffer)) > 0) out.write(buffer, 0, count);
                return new String(out.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            }
        } catch (Throwable t) {
            return "SU_ERROR: " + t;
        }
    }

    private String executeRootScript(String script, int timeoutMs) {
        String out = null;
        try {
            out = SuManagerSupport.runRootScript(script, timeoutMs);
            if (rootScriptFailed(out)) {
                String alt = engine.runSuCommandBlocking(script);
                if (!rootScriptFailed(alt)) out = alt;
            }
            if (rootScriptFailed(out)) {
                String alt = runSuDirect(script, timeoutMs);
                if (!rootScriptFailed(alt)) out = alt;
            }
        } catch (Throwable t) {
            out = "Error: " + t;
        }
        return out;
    }

    private String runSuDirectStreaming(String script, int timeoutMs,
                                        java.util.function.Consumer<String> sink) {
        Process p = null;
        final StringBuilder collected = new StringBuilder();
        try {
            p = new ProcessBuilder("/system/bin/su", "-M", "-c", script)
                    .redirectErrorStream(true).start();
            final Process proc = p;
            final java.io.BufferedReader reader = new java.io.BufferedReader(
                    new java.io.InputStreamReader(proc.getInputStream(),
                            java.nio.charset.StandardCharsets.UTF_8));
            Thread readerThread = new Thread(() -> {
                try {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        synchronized (collected) {
                            collected.append(line).append('\n');
                        }
                        if (sink != null) {
                            try { sink.accept(line); } catch (Throwable ignored) {}
                        }
                    }
                } catch (Throwable ignored) {}
            }, "rebirth-su-stream");
            readerThread.start();
            boolean finished = proc.waitFor(timeoutMs,
                    java.util.concurrent.TimeUnit.MILLISECONDS);
            if (!finished) {
                proc.destroyForcibly();
                readerThread.join(1200);
                synchronized (collected) {
                    return "SU_TIMEOUT\n" + collected;
                }
            }
            readerThread.join(1500);
            synchronized (collected) {
                return collected.toString();
            }
        } catch (Throwable t) {
            return "SU_ERROR: " + t;
        } finally {
            if (p != null) {
                try { p.getInputStream().close(); } catch (Throwable ignored) {}
            }
        }
    }

    private String executeRootScriptStreaming(String script, int timeoutMs,
                                              java.util.function.Consumer<String> sink) {
        return executeRootScriptStreaming(script, timeoutMs, sink, false);
    }

    private void ensureEngineServiceForRoot() {
        if (engine == null || engine.hasService()) return;
        try {
            if (!engine.hasShizukuBinder() || !engine.hasShizukuPermission()) return;
            if (Looper.myLooper() == Looper.getMainLooper()) {
                engine.ensureBound();
                return;
            }
            main.post(() -> {
                if (!engine.hasService()) engine.ensureBound();
            });
            long deadline = SystemClock.elapsedRealtime() + 3500;
            while (!engine.hasService() && SystemClock.elapsedRealtime() < deadline) {
                try { Thread.sleep(50); } catch (InterruptedException ignored) { return; }
            }
        } catch (Throwable ignored) {}
    }

    private String executeRootScriptStreaming(String script, int timeoutMs,
                                              java.util.function.Consumer<String> sink,
                                              boolean preferSu) {
        String out = null;
        try {
            boolean triedRoot = false;
            boolean triedSu = false;
            if (preferSu) {
                // After a successful handoff the Shizuku engine service is retired
                // once; manual Hardening-card actions need it rebound to run su
                // from shell uid 2000 through KazeSU su_compat.
                ensureEngineServiceForRoot();
                // The engine service (shell uid) can run `su` through KazeSU su_compat
                // and is the transport that still works right after late-load.
                // /system/bin/su is not visible from the app process (error=2) and the
                // legacy TCP root-shell socket can be stale after late-load, which used
                // to burn the full timeout (50 s in SUSFS hardening) before falling back.
                String viaEngine = engine.runSuCommandBlocking(script);
                if (!rootScriptFailed(viaEngine)) {
                    if (sink != null && viaEngine != null) {
                        for (String ln : viaEngine.split("\\R")) {
                            if (!ln.isEmpty()) {
                                try { sink.accept(ln); } catch (Throwable ignored) {}
                            }
                        }
                    }
                    return viaEngine;
                }
                out = runSuDirectStreaming(script, timeoutMs, sink);
                triedSu = true;
            } else {
                out = SuManagerSupport.runRootScriptStreaming(script, timeoutMs, sink);
                triedRoot = true;
            }
            if (rootScriptFailed(out) && !triedSu) {
                String alt = runSuDirectStreaming(script, timeoutMs, sink);
                triedSu = true;
                if (!rootScriptFailed(alt)) out = alt;
            }
            if (rootScriptFailed(out) && !triedRoot) {
                String alt = SuManagerSupport.runRootScriptStreaming(script, timeoutMs, sink);
                triedRoot = true;
                if (!rootScriptFailed(alt)) out = alt;
            }
            if (rootScriptFailed(out)) {
                String alt = engine.runSuCommandBlocking(script);
                if (!rootScriptFailed(alt)) out = alt;
            }
        } catch (Throwable t) {
            out = "Error: " + t;
        }
        return out;
    }

    private static boolean verifySusfsLines(String out) {
        if (out == null) return false;
        String lower = out.toLowerCase(Locale.US);
        return lower.contains("verify_susfs=true")
                && out.contains("VERIFY_ENFORCE=Enforcing");
    }

    private boolean verifySusfsActive(String ksudPath, String hardeningOut) {
        if (verifySusfsLines(hardeningOut)) return true;
        return verifySusfsActive(ksudPath);
    }

    private static boolean isKazeZygiskFresh(String hardeningOut) {
        if (hardeningOut == null) return false;
        int idx = hardeningOut.lastIndexOf("KAZEZYGISK_STATE=");
        if (idx < 0) return false;
        int end = hardeningOut.indexOf('\n', idx);
        String line = end < 0 ? hardeningOut.substring(idx)
                : hardeningOut.substring(idx, end);
        return line.contains("active=1") && line.contains("zygote=1");
    }

    private boolean verifySusfsActive(String ksudPath) {
        try {
            String script = SuManagerSupport.ksudPrelude(ksudPath)
                    + "if [ -z \"$KSUD\" ]; then echo VERIFY_NO_KSUD; exit 0; fi\n"
                    + "echo VERIFY_SUSFS=$(\"$KSUD\" susfs status 2>/dev/null)\n"
                    + "echo VERIFY_ENFORCE=$(getenforce 2>/dev/null)\n";
            String out = executeRootScriptStreaming(script, 6_000, null, true);
            if (out == null) return false;
            String lower = out.toLowerCase(Locale.US);
            return lower.contains("verify_susfs=true")
                    && out.contains("VERIFY_ENFORCE=Enforcing");
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean waitForLateMarker(String cacheDir, long timeoutMs, long handoffStart) {
        final File cacheMarker = new File(cacheDir, "rebirth_late/late-load-done");
        final long deadline = SystemClock.elapsedRealtime() + timeoutMs;
        long nextBeat = SystemClock.elapsedRealtime() + 2000;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (cacheMarker.exists()) return true;
            long now = SystemClock.elapsedRealtime();
            if (now >= nextBeat) {
                nextBeat = now + 2000;
                appendHandoffLogLine(handoffStart, "handoff", "late-load marker pending…");
            }
            try { Thread.sleep(25); } catch (InterruptedException e) {
                return cacheMarker.exists();
            }
        }
        if (cacheMarker.exists()) return true;
        // Last-resort check through su in case the marker script could not
        // write into the app cache directory.
        String viaSu = runSuDirect(
                "test -f /data/local/tmp/rebirthroot/late-load-done && echo REBIRTH_MARKER_OK",
                2500);
        return viaSu != null && viaSu.contains("REBIRTH_MARKER_OK");
    }

    /** Persistent handoff log (app-private files dir; readable by root for diagnosis). */
    private static final String HANDOFF_LOG_NAME = "handoff.log";

    private void writeHandoffLogFile(String text, boolean append) {
        if (text == null) return;
        try {
            File f = new File(getFilesDir(), HANDOFF_LOG_NAME);
            FileOutputStream fos = new FileOutputStream(f, append);
            try {
                fos.write(text.getBytes(StandardCharsets.UTF_8));
            } finally {
                fos.close();
            }
        } catch (Throwable ignored) {}
    }

    private void appendHandoffLogLine(long handoffStart, String tag, String line) {
        if (line == null) return;
        String t = line.trim();
        if (t.isEmpty()) return;
        if (t.startsWith("NormalPerm") || t.startsWith("AtomicStatement")
                || t.startsWith("PolicyStatement") || t.startsWith("Type ")) {
            return;
        }
        long elapsed = Math.max(0, SystemClock.elapsedRealtime() - handoffStart);
        String entry = String.format(Locale.US, "[%5.2fs] %s%s\n",
                elapsed / 1000.0, tag == null || tag.isEmpty() ? "" : tag + ": ", t);
        writeHandoffLogFile(entry, true);
        synchronized (liveHandoffLog) {
            liveHandoffLog.append(entry);
            if (liveHandoffLog.length() > 4000) {
                liveHandoffLog.delete(0, liveHandoffLog.length() - 4000);
            }
        }
        long now = SystemClock.elapsedRealtime();
        if (now - lastLiveLogPostAt < 80) return;
        lastLiveLogPostAt = now;
        final String snap;
        synchronized (liveHandoffLog) {
            snap = liveHandoffLog.toString();
        }
        main.post(() -> {
            if (b == null) return;
            b.handoffLiveLog.setText(snap);
            b.handoffLiveLog.setVisibility(View.VISIBLE);
        });
    }

    private void finishHardening(String label, String doneMarker, String successMessage,
                                 String out) {
        String clean = out == null ? "" : out.replace("__REBIRTH_SU_END__", "").trim();
        if (clean.isEmpty()) clean = label + ": no output (root transport unavailable)";
        if (clean.length() > 1500) {
            clean = clean.substring(clean.length() - 1500);
        }
        final String text = clean;
        final String shortMsg = clean.contains(doneMarker) ? successMessage : label + " finished";
        main.post(() -> {
            hardeningBusy = false;
            hardeningStatusText = text;
            renderHardeningCard();
            Toast.makeText(this, shortMsg, Toast.LENGTH_SHORT).show();
            renderAll();
        });
    }

    private void setHardeningMode(String mode) {
        hardeningMode = "manual".equals(mode) ? "manual" : "susfs";
        if (prefs != null) {
            prefs.edit().putString("hardening_mode", hardeningMode).apply();
        }
    }

    /**
     * Runs the selected hide mode with whichever root transport is alive.
     * Auto mode (handoff) skips steps already handled by preload and leaves
     * KazeZygisk repair to the background thread so Assign root finishes fast.
     */
    private String applyHardeningNow(String mode, String ksudPath, boolean auto,
                                     SuManagerSupport.ManagerKind kind) {
        return applyHardeningNow(mode, ksudPath, auto, kind, null);
    }

    private String applyHardeningNow(String mode, String ksudPath, boolean auto,
                                     SuManagerSupport.ManagerKind kind,
                                     java.util.function.Consumer<String> sink) {
        try {
            ensureEngineServiceForRoot();
            if (kind != SuManagerSupport.ManagerKind.KAZESU) {
                String script = buildGenericHardenScript(
                        ksudPath, SuManagerSupport.supportsAvcSpoof(kind));
                return executeRootScriptStreaming(script, 30_000, sink, true);
            }
            if ("manual".equals(mode)) {
                String script = buildManualHardenScript(ksudPath, auto, !auto);
                return executeRootScriptStreaming(script, 45_000, sink, true);
            }
            File cached = extractSusfsLkmAsset();
            if (!auto) engine.installSusfsLkmBlocking();
            String script = buildSusfsHardenScript(cached.getAbsolutePath(),
                    ksudPath, auto, !auto);
            return executeRootScriptStreaming(script, 50_000, sink, true);
        } catch (Throwable t) {
            return "Error: " + t;
        }
    }

    private String buildKazeSuRepairScript(String pkg, String ksudPath) {
        return SuManagerSupport.ksudPrelude(ksudPath)
                + "if [ -z \"$KSUD\" ]; then echo KAZE_REPAIR_NO_KSUD; exit 0; fi\n"
                + "PKG=" + SuManagerSupport.shellQuote(pkg) + "\n"
                + "echo '## before'\n"
                + "\"$KSUD\" stealth status 2>&1 || true\n"
                + "echo \"stealth_file_before=$(cat /data/adb/ksu/stealth 2>/dev/null)\"\n"
                + "echo '## disable stealth'\n"
                + "\"$KSUD\" stealth disable 2>&1 || true\n"
                + "if [ \"$(cat /data/adb/ksu/stealth 2>/dev/null)\" != \"0\" ]; then\n"
                + "  printf '0' > /data/adb/ksu/stealth 2>/dev/null\n"
                + "  chmod 644 /data/adb/ksu/stealth 2>/dev/null\n"
                + "  echo KAZE_STEALTH_FILE_FORCED_0\n"
                + "fi\n"
                + "echo '## restart manager'\n"
                + "am force-stop \"$PKG\" 2>&1 || true\n"
                + "sleep 1\n"
                + "am start -n \"$PKG/com.kazesu.manager.ui.MainActivity\" 2>&1 || true\n"
                + "sleep 1\n"
                + "echo KAZE_REPAIR_DONE\n";
    }

    private void repairKazeSuManager() {
        if (hardeningBusy) return;
        if (!rootDetected) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        if (SuManagerSupport.managerKind(pkg) != SuManagerSupport.ManagerKind.KAZESU) {
            Toast.makeText(this, "KazeSU repair is available for KazeSU only",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        String ksudPath = SuManagerSupport.resolveKsudPath(this, pkg);
        String script = buildKazeSuRepairScript(pkg, ksudPath);
        runHardeningScript("Repair KazeSU manager", "KAZE_REPAIR_DONE",
                "KazeSU manager repaired", script, 45_000);
    }

    private String buildKazeZygiskRepairScript(String ksudPath, boolean restoreSusfs) {
        String guardAsset = EngineManager.activeSusfsLkmAsset();
        String guardPath = EngineManager.lkmPath(guardAsset);
        String guardModulePath = "/data/adb/modules/kazezygisk_hide/" + guardAsset;
        StringBuilder s = new StringBuilder();
        s.append(SuManagerSupport.ksudPrelude(ksudPath));
        s.append("if [ -z \"$KSUD\" ]; then echo KAZEZYGISK_REPAIR_NO_KSUD; exit 0; fi\n");
        s.append("echo '## before'\n");
        s.append("\"$KSUD\" kazezygisk status 2>&1\n");
        s.append("ST0=$(\"$KSUD\" kazezygisk status 2>/dev/null)\n");
        s.append("ACTIVE=0\n");
        s.append("if echo \"$ST0\" | grep -q '\"fully_active\":true' && echo \"$ST0\" | grep -q '\"zygote_injected\":true'; then\n");
        s.append("  echo '## already active; keeping late injection (no on/rearm)'\n");
        s.append("  ACTIVE=1\n");
        s.append("else\n");
        s.append("  echo '## keep current SUSFS/sus_path while attaching (no unload)'\n");
        s.append("  echo '## allow zygote/system_server to dlopen kazezygisk libs'\n");
        s.append("  [ -d /data/system/kazezygisk ] && chcon u:object_r:system_file:s0 /data/system/kazezygisk 2>&1 || true\n");
        s.append("  echo '## guard clear'\n");
        s.append("  \"$KSUD\" kazezygisk guard clear 2>&1\n");
        s.append("  echo '## quarantine clear'\n");
        s.append("  \"$KSUD\" kazezygisk quarantine clear 2>&1\n");
        s.append("  echo '## verify'\n");
        s.append("  \"$KSUD\" kazezygisk verify 2>&1\n");
        s.append("  echo '## enable (late attach only; no rearm)'\n");
        s.append("  \"$KSUD\" kazezygisk on 2>&1\n");
        s.append("  i=0\n");
        s.append("  while [ $i -lt 150 ]; do\n");
        s.append("    ST=$(\"$KSUD\" kazezygisk status 2>/dev/null)\n");
        s.append("    TR=$(ps -A -o NAME,ARGS 2>/dev/null | grep -cE '^kazezygisk-ptrace(32|64)?[[:space:]].* trace ' || true)\n");
        s.append("    if echo \"$ST\" | grep -q '\"fully_active\":true' && echo \"$ST\" | grep -q '\"zygote_injected\":true' && [ \"$TR\" = \"0\" ]; then break; fi\n");
        s.append("    sleep 0.2\n");
        s.append("    i=$((i+1))\n");
        s.append("  done\n");
        s.append("  ST=$(\"$KSUD\" kazezygisk status 2>/dev/null)\n");
        s.append("  if echo \"$ST\" | grep -q '\"fully_active\":true'; then\n");
        s.append("    echo KAZEZYGISK_REPAIR_ACTIVE\n");
        s.append("    ACTIVE=1\n");
        s.append("  else\n");
        s.append("    echo KAZEZYGISK_REPAIR_INCOMPLETE\n");
        s.append("  fi\n");
        s.append("fi\n");
        s.append("if [ \"$ACTIVE\" = \"1\" ]; then\n");
        if (restoreSusfs) {
            // Repair KazeZygisk must not leave the device in manual hide mode.
            // Re-arm the profile's SUSFS guard LKM and sus_path after repair.
            s.append("  LKM=").append(guardPath).append("\n");
            s.append("  if [ ! -s \"$LKM\" ] && [ -s /data/adb/modules/kazezygisk_hide/")
                    .append(guardAsset).append(" ]; then\n");
            s.append("    cp /data/adb/modules/kazezygisk_hide/").append(guardAsset)
                    .append(" \"$LKM\" 2>/dev/null; chmod 644 \"$LKM\" 2>/dev/null\n");
            s.append("  fi\n");
            s.append("  if [ -s \"$LKM\" ]; then\n");
            appendSusfsHardenCore(s, guardModulePath, false);
            s.append("  else\n");
            s.append("    echo KAZEZYGISK_REPAIR_NO_GUARD_LKM\n");
            s.append("  fi\n");
            s.append("  setenforce 1 2>&1\n");
            s.append("  echo \"enforce=$(getenforce)\"\n");
            s.append("  \"$KSUD\" susfs status 2>&1\n");
            s.append("  ls -ldZ /data/system/kazezygisk 2>&1\n");
            s.append("  if \"$KSUD\" susfs status 2>/dev/null | grep -qi true && [ \"$(getenforce 2>/dev/null)\" = \"Enforcing\" ]; then\n");
            s.append("    echo SUSFS_HARDEN_DONE\n");
            s.append("  else\n");
            s.append("    echo KAZEZYGISK_REPAIR_SUSFS_FAILED\n");
            s.append("  fi\n");
        } else {
            s.append("  if [ -d /data/system/kazezygisk ]; then\n");
            s.append("    chown system:system /data/system/kazezygisk 2>/dev/null\n");
            s.append("    chcon u:object_r:keystore_data_file:s0 /data/system/kazezygisk 2>&1 || true\n");
            s.append("    chmod 555 /data/system/kazezygisk\n");
            s.append("    chmod 444 /data/system/kazezygisk/module.prop /data/system/kazezygisk/config.prop /data/system/kazezygisk/quarantine 2>/dev/null\n");
            s.append("  fi\n");
        }
        s.append("fi\n");
        s.append(SuManagerSupport.lockStagingDirCommand());
        s.append("echo KAZEZYGISK_REPAIR_DONE\n");
        return s.toString();
    }

    private void repairKazeZygisk() {
        if (hardeningBusy) return;
        if (!rootDetected) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        if (SuManagerSupport.managerKind(pkg) != SuManagerSupport.ManagerKind.KAZESU) {
            Toast.makeText(this, "KazeZygisk repair is available for KazeSU only",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        String ksudPath = SuManagerSupport.resolveKsudPath(this, pkg);
        boolean restoreSusfs = !"manual".equals(hardeningMode);
        String script = buildKazeZygiskRepairScript(ksudPath, restoreSusfs);
        String marker = restoreSusfs ? "SUSFS_HARDEN_DONE" : "KAZEZYGISK_REPAIR_DONE";
        String success = restoreSusfs
                ? "KazeZygisk repaired; SUSFS restored"
                : "KazeZygisk repaired";
        runHardeningScript("Repair KazeZygisk", marker, success, script, 90_000);
    }

    private String buildKazeZygiskEnsureScript(String ksudPath) {
        // Only turn KazeZygisk on when it is actually disabled. If it is already
        // enabled, late-load already ran bootstrap/rearm; calling `on` again
        // would rearm and dump policy logs for no reason. Then wait for a real
        // injection (rearm if the first one lost the payload race) and refresh
        // the sus_path entry afterwards, because every (re)start recreates the
        // /data/system/kazezygisk folder and invalidates the previous entry.
        return SuManagerSupport.ksudPrelude(ksudPath) +
                "if [ -z \"$KSUD\" ]; then echo KAZEZYGISK_ENSURE_NO_KSUD; exit 0; fi\n" +
                "ST=$(\"$KSUD\" kazezygisk status 2>/dev/null)\n" +
                "if echo \"$ST\" | grep -q '\"enabled\":true'; then\n" +
                "  echo KAZEZYGISK_ENSURE_ALREADY_ENABLED\n" +
                "else\n" +
                "  if \"$KSUD\" kazezygisk on >/dev/null 2>&1; then\n" +
                "    echo KAZEZYGISK_ENSURE_ENABLED\n" +
                "  else\n" +
                "    echo KAZEZYGISK_ENSURE_ENABLE_FAILED\n" +
                "  fi\n" +
                "fi\n" +
                KAZEZYGISK_WAIT_SCRIPT +
                "if echo \"$ST\" | grep -q '\"zygote_injected\":true'; then\n" +
                "  echo KAZEZYGISK_ENSURE_ACTIVE\n" +
                "else\n" +
                "  echo KAZEZYGISK_ENSURE_NOT_INJECTED\n" +
                "fi\n" +
                KAZEZYGISK_HIDE_SCRIPT +
                "echo KAZEZYGISK_ENSURE_DONE\n";
    }

    /** Run the KazeZygisk ensure through the still-connected engine service. */
    private String runKazeZygiskEnsureBlocking(String ksudPath) {
        String out;
        try {
            out = engine.runSuCommandBlocking(buildKazeZygiskEnsureScript(ksudPath));
        } catch (Throwable t) {
            out = "SU_ERROR: " + t;
        }
        String clean = out == null ? "" : out.replace("__REBIRTH_SU_END__", "").trim();
        writeHandoffLogFile("[" + new java.text.SimpleDateFormat("HH:mm:ss", Locale.US)
                .format(new java.util.Date()) + "] zygisk-ensure: " + clean + "\n", true);
        StringBuilder concise = new StringBuilder();
        for (String ln : clean.split("\\R")) {
            String t = ln.trim();
            if (t.startsWith("KAZEZYGISK_ENSURE") && !t.equals("KAZEZYGISK_ENSURE_DONE")) {
                if (concise.length() > 0) concise.append(' ');
                concise.append(t);
            }
        }
        String text = concise.length() > 0 ? concise.toString() : clean;
        if (text.length() > 300) text = text.substring(text.length() - 300);
        final String status = text;
        main.post(() -> {
            if (b == null || status.isEmpty()) return;
            hardeningStatusText = (hardeningStatusText == null ? "" : hardeningStatusText)
                    + "\nKazeZygisk ensure: " + status;
            if (hardeningStatusText.length() > 2000) {
                hardeningStatusText = hardeningStatusText.substring(
                        hardeningStatusText.length() - 2000);
            }
            renderHardeningCard();
        });
        return out;
    }

    private void scheduleKazeZygiskEnsure(String ksudPath) {
        new Thread(() -> {
            try { Thread.sleep(2000); } catch (InterruptedException ignored) {}
            String out = executeRootScriptStreaming(
                    buildKazeZygiskEnsureScript(ksudPath), 45_000, null, true);
            String clean = out == null ? "" : out.replace("__REBIRTH_SU_END__", "").trim();
            writeHandoffLogFile("[" + new java.text.SimpleDateFormat("HH:mm:ss", Locale.US)
                    .format(new java.util.Date()) + "] zygisk-ensure: " + clean + "\n", true);
            StringBuilder concise = new StringBuilder();
            for (String ln : clean.split("\\R")) {
                String t = ln.trim();
                if (t.startsWith("KAZEZYGISK_ENSURE") && !t.equals("KAZEZYGISK_ENSURE_DONE")) {
                    if (concise.length() > 0) concise.append(' ');
                    concise.append(t);
                }
            }
            String text = concise.length() > 0 ? concise.toString() : clean;
            if (text.length() > 300) text = text.substring(text.length() - 300);
            final String status = text;
            main.post(() -> {
                if (b == null || status.isEmpty()) return;
                hardeningStatusText = (hardeningStatusText == null ? "" : hardeningStatusText)
                        + "\nKazeZygisk ensure: " + status;
                if (hardeningStatusText.length() > 2000) {
                    hardeningStatusText = hardeningStatusText.substring(
                            hardeningStatusText.length() - 2000);
                }
                renderHardeningCard();
            });
        }, "rebirth-zygisk-ensure").start();
    }

    private void runSusfsHardening() {
        if (hardeningBusy) return;
        if (!rootDetected) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        setHardeningMode("susfs");
        hardeningBusy = true;
        renderHardeningCard();
        final String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        final String ksudPath = SuManagerSupport.resolveKsudPath(this, pkg);
        final SuManagerSupport.ManagerKind kind = SuManagerSupport.managerKind(pkg);
        new Thread(() -> {
            String out = applyHardeningNow("susfs", ksudPath, false, kind);
            String marker = kind == SuManagerSupport.ManagerKind.KAZESU
                    ? "SUSFS_HARDEN_DONE" : "HARDEN_DONE";
            finishHardening("Hardening", marker, "Hardening applied", out);
        }, "rebirth-hardening-susfs").start();
    }

    private void runHardeningScript(String label, String doneMarker, String successMessage,
                                    String script, int timeoutMs) {
        if (hardeningBusy) return;
        if (!rootDetected) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        hardeningBusy = true;
        renderHardeningCard();
        new Thread(() -> {
            String out = executeRootScriptStreaming(script, timeoutMs, null, true);
            finishHardening(label, doneMarker, successMessage, out);
        }, "rebirth-hardening").start();
    }

    private void setHandoffProgress(String text) {
        handoffProgressText = text;
        main.post(() -> {
            if (b != null && handoffInProgress) {
                b.handoffStatus.setText("Assigning root…");
                b.handoffDetail.setText(text);
            }
        });
    }

    private void setHandoffProgressAt(String text, long handoffStart) {
        setHandoffProgress(text + String.format(Locale.US, "  (t=%.1fs)",
                Math.max(0, SystemClock.elapsedRealtime() - handoffStart) / 1000.0));
    }

    private String runHandoffScript(String script, int timeoutMs) {
        String out = "";
        for (int attempt = 0; attempt < 3; attempt++) {
            out = SuManagerSupport.runRootScript(script, timeoutMs);
            if (out != null && !out.trim().isEmpty()
                    && !out.contains("REBIRTH_SU_CLIENT_ERROR")) {
                return out;
            }
            try { Thread.sleep(500); } catch (InterruptedException ignored) {}
        }
        return out == null ? "" : out;
    }

    private String runHandoffScriptStreaming(String script, int timeoutMs,
                                             String tag, long handoffStart) {
        String out = "";
        for (int attempt = 0; attempt < 3; attempt++) {
            out = SuManagerSupport.runRootScriptStreaming(script, timeoutMs,
                    line -> appendHandoffLogLine(handoffStart, tag, line));
            if (out != null && !out.trim().isEmpty()
                    && !out.contains("REBIRTH_SU_CLIENT_ERROR")) {
                return out;
            }
            try { Thread.sleep(500); } catch (InterruptedException ignored) {}
        }
        return out == null ? "" : out;
    }

    private void assignRootToManager() {
        if (handoffInProgress) return;
        final String pkg = SuManagerSupport.resolvePackage(this, suManagerId, suCustomPackage);
        // The Shizuku diagnostics probe already reports a live in-memory root.
        final boolean liveRoot = rootDetected || engine.isPwnStageAlive();
        if (!liveRoot) {
            Toast.makeText(this, "Run Exploit first", Toast.LENGTH_SHORT).show();
            return;
        }
        if (pkg == null) {
            Toast.makeText(this, "Select an installed SU manager first", Toast.LENGTH_SHORT).show();
            return;
        }
        if (engine.isKernelSuLoaded()) return;
        final String label = SuManagerSupport.packageLabel(pkg);
        final String ksudPath = SuManagerSupport.resolveKsudPath(this, pkg);
        final String cacheDir = getCacheDir().getAbsolutePath();
        try {
            File lateDir = new File(cacheDir, "rebirth_late");
            if (!lateDir.exists()) lateDir.mkdirs();
            lateDir.setReadable(true, false);
            lateDir.setWritable(true, false);
            lateDir.setExecutable(true, false);
            try {
                android.system.Os.chmod(lateDir.getAbsolutePath(), 0777);
            } catch (Throwable ignored) {}
            new File(lateDir, "late-load-done").delete();
        } catch (Throwable ignored) {}
        final SuManagerSupport.ManagerKind kind = SuManagerSupport.managerKind(pkg);
        final boolean kazeSu = kind == SuManagerSupport.ManagerKind.KAZESU;
        final boolean bakaSu = kind == SuManagerSupport.ManagerKind.BAKASU;
        final boolean patchedLkm = kazeSu || bakaSu;
        final String patchedLkmAsset = kazeSu
                ? EngineManager.activeKernelsuLkmAsset()
                : EngineManager.activeBakasuLkmAsset();
        final boolean avcSpoof = SuManagerSupport.supportsAvcSpoof(kind);
        final boolean knownManager = SuManagerSupport.knownLateLoadManager(kind);
        final boolean doHardening = autoHardening;
        handoffInProgress = true;
        handoffProgressText = patchedLkm
                ? "Staging helper and kernel module assets…" : "Staging helper and manager setup…";
        synchronized (liveHandoffLog) {
            liveHandoffLog.setLength(0);
        }
        writeHandoffLogFile("=== handoff start "
                + new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
                .format(new java.util.Date())
                + " app=" + BuildConfig.VERSION_NAME + " (" + BuildConfig.VERSION_CODE + ")"
                + " device=" + Build.DEVICE + " " + Build.MODEL
                + " build=" + Build.DISPLAY
                + " hide=" + hardeningMode + " autoHardening=" + autoHardening + " ===\n", false);
        lastLiveLogPostAt = 0;
        main.post(() -> {
            if (b != null) {
                b.handoffLiveLog.setText("");
                b.handoffLiveLog.setVisibility(View.GONE);
            }
        });
        renderHandoffCard();

        new Thread(() -> {
            final long handoffStart = SystemClock.elapsedRealtime();
            long tStage = 0;
            long tPreload = 0;
            long tLate = 0;
            String result = "";
            String suResult = "";
            String hardeningResult = "";
            boolean loaded = false;
            boolean lateOk = true;
            try {
                appendHandoffLogLine(handoffStart, "handoff", "staging assets");
                stageAllAssetsToCache(kind);
                tStage = SystemClock.elapsedRealtime();
                appendHandoffLogLine(handoffStart, "handoff", "preload");
                setHandoffProgressAt(patchedLkm ? "Loading kernelsu.ko…"
                        : "Preparing manager setup…", handoffStart);
                result = runHandoffScriptStreaming(SuManagerSupport.buildPreloadKernelsuScript(
                        pkg, android.os.Process.myUid(), cacheDir, ksudPath,
                        patchedLkm, kazeSu, patchedLkmAsset, !kazeSu,
                        avcSpoof, knownManager), 15_000, "preload", handoffStart);
                if (result.contains("REBIRTH_SU_STAGE_MISSING")) {
                    // Fallback if the root shell could not read the app cache.
                    appendHandoffLogLine(handoffStart, "handoff", "staging fallback via Shizuku");
                    engine.installSuHelperBlocking();
                    if (kazeSu) {
                        engine.installKernelsuLkmBlocking();
                        engine.installSusfsLkmBlocking();
                    } else if (bakaSu) {
                        engine.installBakasuLkmBlocking();
                    }
                    result = runHandoffScriptStreaming(SuManagerSupport.buildPreloadKernelsuScript(
                            pkg, android.os.Process.myUid(), cacheDir, ksudPath,
                            patchedLkm, kazeSu, patchedLkmAsset, !kazeSu,
                            avcSpoof, knownManager), 15_000, "preload", handoffStart);
                }
                boolean preloadLoaded = false;
                if (patchedLkm && !result.contains("REBIRTH_SU_NO_LIB")) {
                    appendHandoffLogLine(handoffStart, "handoff", "loading kernelsu.ko");
                    String loadScript = SuManagerSupport.buildModuleLoadScript(patchedLkmAsset);
                    String loadOut = SuManagerSupport.runRootScriptStreaming(loadScript, 3_000,
                            line -> appendHandoffLogLine(handoffStart, "load", line));
                    if (loadOut.contains("REBIRTH_SU_STAGE_MISSING")) {
                        appendHandoffLogLine(handoffStart, "handoff", "staging fallback via Shizuku");
                        engine.installSuHelperBlocking();
                        if (kazeSu) {
                            engine.installKernelsuLkmBlocking();
                            engine.installSusfsLkmBlocking();
                        } else {
                            engine.installBakasuLkmBlocking();
                        }
                        loadOut = SuManagerSupport.runRootScriptStreaming(loadScript, 3_000,
                                line -> appendHandoffLogLine(handoffStart, "load", line));
                    }
                    result += "\n" + loadOut;
                    preloadLoaded = loadOut.contains("REBIRTH_SU_LOADED")
                            || loadOut.contains("insmod: loaded")
                            || loadOut.contains("REBIRTH_SU_ALREADY_LOADED")
                            || loadOut.contains("REBIRTH_SU_PATCHED_RC=0");
                }
                tPreload = SystemClock.elapsedRealtime();
                if (!result.contains("REBIRTH_SU_NO_LIB")) {
                    boolean lateStarted = result.contains("REBIRTH_SU_LATE_STARTED");
                    boolean ksuLoadedAfterPreload = preloadLoaded
                            || result.contains("REBIRTH_SU_LOADED")
                            || result.contains("REBIRTH_SU_PATCHED_RC=0")
                            || result.contains("REBIRTH_SU_ALREADY_LOADED");
                    String lateScript = SuManagerSupport.buildLateLoadScript(
                            pkg, ksudPath, knownManager);
                    boolean lateViaSu = false;
                    String lateOut;
                    if (kazeSu && lateStarted) {
                        appendHandoffLogLine(handoffStart, "handoff",
                                "late-load running in ksu domain");
                        setHandoffProgressAt("Finalizing " + label + " late-load…", handoffStart);
                        lateOut = "";
                    } else if (ksuLoadedAfterPreload && (kazeSu || bakaSu)) {
                        lateViaSu = true;
                        appendHandoffLogLine(handoffStart, "handoff", "late-load start via su");
                        setHandoffProgressAt("Starting " + label + " late-load…", handoffStart);
                        lateOut = executeRootScriptStreaming(lateScript, 45_000,
                                line -> appendHandoffLogLine(handoffStart, "late", line), true);
                        result += lateOut;
                    } else {
                        appendHandoffLogLine(handoffStart, "handoff", "late-load start");
                        setHandoffProgressAt("Starting " + label + " late-load…", handoffStart);
                        lateOut = runHandoffScriptStreaming(lateScript, 45_000, "late", handoffStart);
                        result += lateOut;
                    }
                    if (lateOut == null) lateOut = "";
                    boolean lateEarlyFailure = lateOut.contains("REBIRTH_SU_LATE_RC=126")
                            || lateOut.contains("REBIRTH_SU_LATE_RC=127")
                            || lateOut.contains("can't execute: Permission denied");
                    boolean markerSeen = false;
                    if (!lateEarlyFailure) {
                        markerSeen = waitForLateMarker(cacheDir, 15_000, handoffStart);
                    } else {
                        appendHandoffLogLine(handoffStart, "handoff",
                                "late-load execution denied — retrying with standalone ksud");
                    }
                    if ((lateEarlyFailure || !markerSeen) && patchedLkm && ksuLoadedAfterPreload) {
                        appendHandoffLogLine(handoffStart, "handoff",
                                "late-load marker timeout — retrying with standalone ksud");
                        try { new File(cacheDir, "rebirth_late/late-load-done").delete(); } catch (Throwable ignored) {}
                        String retryOut = executeRootScriptStreaming(lateScript, 45_000,
                                line -> appendHandoffLogLine(handoffStart, "late", line), true);
                        result += retryOut;
                        boolean retryFailed = retryOut.contains("REBIRTH_SU_LATE_RC=126")
                                || retryOut.contains("REBIRTH_SU_LATE_RC=127")
                                || retryOut.contains("REBIRTH_SU_NO_LIB");
                        markerSeen = !retryFailed && waitForLateMarker(cacheDir, 12_000, handoffStart);
                    }
                    lateOk = markerSeen;
                    appendHandoffLogLine(handoffStart, "handoff",
                            markerSeen ? "late-load marker seen" : "late-load failed/marker timeout");
                }
                tLate = SystemClock.elapsedRealtime();
                appendHandoffLogLine(handoffStart, "handoff", "late-load wait done");
                boolean allowShell = result.contains("REBIRTH_SU_ALLOW_SHELL=--allow-shell");
                loaded = result.contains("REBIRTH_SU_LOADED")
                        || result.contains("REBIRTH_SU_PATCHED_RC=0")
                        || result.contains("REBIRTH_SU_ALREADY_LOADED");
                if (!loaded) {
                    loaded = engine.checkKernelSuLoadedBlocking();
                }
                if (!loaded) {
                    // Root-listener script output can be lost; confirm through
                    // any live root transport.
                    String check = executeRootScript(
                            "grep -q '^kernelsu ' /proc/modules && echo REBIRTH_KSU_PRESENT",
                            5_000);
                    if (check != null && check.contains("REBIRTH_KSU_PRESENT")) {
                        loaded = true;
                    }
                }
                result = result + "\nREBIRTH_SU_ALLOW_SHELL=" + (allowShell ? "--allow-shell" : "");
                if (loaded && doHardening && !lateOk) {
                    appendHandoffLogLine(handoffStart, "handoff",
                            "hardening skipped — late-load did not complete");
                    hardeningResult = "LATE_LOAD_FAILED";
                } else if (loaded && doHardening) {
                    // Apply selected hide mode after late-load setup completed.
                    String hLabel = !kazeSu ? "generic hardening"
                            : ("manual".equals(hardeningMode)
                            ? "manual SELinux hide" : "SUSFS (profile guard LKM)");
                    appendHandoffLogLine(handoffStart, "handoff", "hardening: " + hLabel);
                    setHandoffProgressAt("Applying " + hLabel + "…", handoffStart);
                    long hStart = SystemClock.elapsedRealtime();
                    String hardeningOut = applyHardeningNow(hardeningMode, ksudPath, true, kind,
                            line -> appendHandoffLogLine(handoffStart, "harden", line));
                    appendHandoffLogLine(handoffStart, "handoff",
                            "hardening script done in "
                                    + (SystemClock.elapsedRealtime() - hStart) + "ms");
                    long vStart = SystemClock.elapsedRealtime();
                    boolean susfsVerified = kazeSu && "susfs".equals(hardeningMode)
                            && verifySusfsActive(ksudPath, hardeningOut);
                    if (kazeSu && "susfs".equals(hardeningMode)) {
                        appendHandoffLogLine(handoffStart, "handoff",
                                "SUSFS verify=" + susfsVerified + " in "
                                        + (SystemClock.elapsedRealtime() - vStart) + "ms");
                    }
                    if (kazeSu && "susfs".equals(hardeningMode)
                            && !susfsVerified) {
                        appendHandoffLogLine(handoffStart, "handoff",
                                "SUSFS verification failed — retrying once");
                        try { Thread.sleep(1_200); } catch (InterruptedException ignored) {}
                        String retryOut = applyHardeningNow(hardeningMode, ksudPath, true, kind,
                                line -> appendHandoffLogLine(handoffStart, "harden-retry", line));
                        hardeningOut = hardeningOut + "\n--- SUSFS retry ---\n" + retryOut;
                        if (!verifySusfsActive(ksudPath, hardeningOut)) {
                            hardeningOut = hardeningOut + "\nSUSFS_VERIFY_FAILED";
                            appendHandoffLogLine(handoffStart, "handoff",
                                    "SUSFS verification still failed after retry");
                        } else {
                            appendHandoffLogLine(handoffStart, "handoff",
                                    "SUSFS verification passed after retry");
                        }
                    }
                    hardeningResult = hardeningOut;
                    result = result + "\n--- auto hardening (" + hardeningMode + ") ---\n"
                            + hardeningOut;
                } else if (loaded) {
                    appendHandoffLogLine(handoffStart, "handoff",
                            "hardening disabled — root handoff only");
                }
                final boolean hardenedNow = hardeningResult.contains("SUSFS_HARDEN_DONE")
                        || hardeningResult.contains("HARDEN_DONE");
                if (loaded && !hardenedNow) {
                    // Non-blocking fallback: at most two quick probes to decide
                    // which toast to show; hardening itself does not wait for su.
                    for (int attempt = 0; attempt < 2; attempt++) {
                        suResult = engine.runSuCommandBlocking("getenforce; id");
                        if (suResult.contains("uid=0")) break;
                        try { Thread.sleep(300); } catch (InterruptedException ignored) {}
                    }
                }
            } catch (Throwable t) {
                result = result + "\nREBIRTH_SU_ERROR: " + t;
                appendHandoffLogLine(handoffStart, "handoff", "error: " + t);
                tPreload = tLate = SystemClock.elapsedRealtime();
            }
            final long finalDuration = SystemClock.elapsedRealtime() - handoffStart;
            final long preloadMs = Math.max(0, tPreload - tStage);
            final long lateMs = Math.max(0, tLate - tPreload);
            final long stageMs = Math.max(0, tStage - handoffStart);
            final String out = result + "\n# handoff timing: stage=" + stageMs
                    + "ms preload=" + preloadMs + "ms late=" + lateMs
                    + "ms total=" + finalDuration + "ms";
            writeHandoffLogFile("=== handoff end ===\n" + out
                    + "\n--- su probe ---\n" + suResult
                    + "\n--- hardening (" + hardeningMode + ") ---\n" + hardeningResult
                    + "\n", true);
            final String su = suResult;
            final String hardeningOut = hardeningResult;
            final boolean nowLoaded = loaded;
            final boolean lateLoadFailed = loaded && !lateOk;
            final boolean hardened = !lateLoadFailed
                    && !hardeningOut.contains("SUSFS_VERIFY_FAILED")
                    && (hardeningOut.contains("SUSFS_HARDEN_DONE")
                    || hardeningOut.contains("HARDEN_DONE"));
            final boolean shellOk = (su != null && su.contains("uid=0")) || hardened;
            final boolean hardeningSkipped = nowLoaded && !doHardening;
            setHandoffProgressAt("Finalizing handoff…", handoffStart);
            // Unloading the engine releases the pwn_stage binary so later
            // attempts do not report "previous attempt is still running".
            if (nowLoaded) {
                // Ensure KazeZygisk really injected the zygote and that the
                // /data/system/kazezygisk sus_path is fresh BEFORE the engine
                // service is retired (the engine is the only root transport that
                // still works at this point; /system/bin/su is not visible from
                // the app and the legacy TCP root-shell socket is stale).
                if (hardened && kazeSu) {
                    if (isKazeZygiskFresh(hardeningOut)) {
                        appendHandoffLogLine(handoffStart, "handoff",
                                "zygisk ensure skipped — hardening confirmed active+injected+fresh sus_path");
                        writeHandoffLogFile("[" + new java.text.SimpleDateFormat("HH:mm:ss", Locale.US)
                                .format(new java.util.Date())
                                + "] zygisk-ensure: skipped (hardening confirmed active+injected+fresh)\n", true);
                    } else {
                        runKazeZygiskEnsureBlocking(ksudPath);
                    }
                }
                engine.retireEngine();
            }
            final String finalLog;
            synchronized (liveHandoffLog) {
                finalLog = liveHandoffLog.toString();
            }
            main.post(() -> {
                handoffInProgress = false;
                if (nowLoaded) {
                    lastHandoffDurationMs = finalDuration;
                    rootDetected = true;
                    rootConfirmed = true;
                    rootSticky = true;
                    if (kazeSu) suRootAvailable = true;
                }
                if (b != null && !finalLog.isEmpty()) {
                    b.handoffLiveLog.setText(finalLog);
                    b.handoffLiveLog.setVisibility(View.VISIBLE);
                }
                if (hardeningOut.contains("enforce=Enforcing")) selinuxState = "Enforcing";
                else if (hardeningOut.contains("enforce=Permissive")) selinuxState = "Permissive";
                else if (su.contains("Permissive")) selinuxState = "Permissive";
                else if (su.contains("Enforcing")) selinuxState = "Enforcing";
                if (!hardeningOut.trim().isEmpty()) {
                    String clean = hardeningOut.replace("__REBIRTH_SU_END__", "").trim();
                    if (clean.length() > 1500) clean = clean.substring(clean.length() - 1500);
                    hardeningStatusText = clean;
                } else if (hardeningSkipped) {
                    hardeningStatusText = "Hardening skipped (auto hardening disabled in Hardening card).";
                }
                String toast;
                if (out.contains("REBIRTH_SU_HELPER_FAILED")) {
                    toast = "Handoff failed: SU helper install failed";
                } else if (out.contains("REBIRTH_SU_NO_LIB")) {
                    toast = "Handoff failed: libksud.so not found";
                } else if (!nowLoaded) {
                    toast = "Handoff failed: manager did not load";
                } else if (lateLoadFailed) {
                    toast = "Root loaded but late-load failed — reboot and retry";
                } else if (hardeningSkipped) {
                    toast = "Root assigned to " + label + " (hardening skipped)";
                } else if (hardeningOut.contains("SUSFS_VERIFY_FAILED")) {
                    toast = "Root assigned, but SUSFS hardening failed — apply manually";
                } else if (hardened) {
                    toast = "Root assigned to " + label + " + hardening applied";
                } else if (shellOk) {
                    toast = "Root assigned to " + label;
                } else {
                    toast = label + " loaded — grant root to RebirthRoot in the manager";
                }
                Toast.makeText(this, toast, Toast.LENGTH_LONG).show();
                requestRootStatusProbe();
                renderHardeningCard();
                renderAll();
            });
        }, "rebirth-manual-handoff").start();
    }

    private void renderTerminalStatus() {
        if (b.terminalContainer.getVisibility() != View.VISIBLE) return;
        int green = ContextCompat.getColor(this, R.color.success_green);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        if (runDone) {
            b.terminalStatus.setText(runSuccess ? "Success" : "Failed");
            b.terminalStatus.setTextColor(runSuccess ? green : red);
        } else if (engine.isRootAchieved()) {
            b.terminalStatus.setText("Rooted");
            b.terminalStatus.setTextColor(green);
        } else if (engine.isFailed()) {
            b.terminalStatus.setText("Failed");
            b.terminalStatus.setTextColor(red);
        } else if (engine.isStarting()) {
            b.terminalStatus.setText("Starting");
            b.terminalStatus.setTextColor(neutral);
        } else if (engine.isRunning()) {
            int attempt = engine.getAttempt();
            b.terminalStatus.setText(attempt >= 0 ? "pwn_stage · " + attempt : "pwn_stage");
            b.terminalStatus.setTextColor(neutral);
        } else {
            b.terminalStatus.setText(runActive ? "Running" : "");
            b.terminalStatus.setTextColor(neutral);
        }
    }

    private void showTerminal() {
        b.homeContainer.setVisibility(View.GONE);
        b.rootTerminalContainer.setVisibility(View.GONE);
        b.terminalContainer.setVisibility(View.VISIBLE);
        b.bottomTabs.setVisibility(View.GONE);
        renderTerminalStatus();
    }

    private void showHome() {
        hideKeyboard();
        b.terminalContainer.setVisibility(View.GONE);
        b.rootTerminalContainer.setVisibility(View.GONE);
        b.homeContainer.setVisibility(View.VISIBLE);
        renderAll();
    }

    private void showRootTerminal() {
        if (!rootDetected) return;
        hideKeyboard();
        b.homeContainer.setVisibility(View.GONE);
        b.terminalContainer.setVisibility(View.GONE);
        b.rootTerminalContainer.setVisibility(View.VISIBLE);
        if (rootTerminalBuffer.length() == 0) {
            rootTerminalBuffer.append("RebirthRoot root terminal\n");
            rootTerminalBuffer.append(engine.isKernelSuLoaded()
                    ? "# uid 0 via /system/bin/su — managed root session.\n"
                    : "# uid 0 via 127.0.0.1:14444 — in-memory root shell.\n");
            rootTerminalBuffer.append("# Tap the terminal and type. Quick commands are above.\n\n$ ");
        }
        renderRootTerminal();
        renderTabs();
    }

    private void renderTabs() {
        if (b.rootTerminalContainer.getVisibility() == View.VISIBLE && !rootDetected) {
            hideKeyboard();
            b.rootTerminalContainer.setVisibility(View.GONE);
            b.homeContainer.setVisibility(View.VISIBLE);
        }
        // Until root is active, Home is the only tab, so the whole bar is hidden.
        boolean exploitLogOpen = b.terminalContainer.getVisibility() == View.VISIBLE;
        b.bottomTabs.setVisibility(rootDetected && !exploitLogOpen ? View.VISIBLE : View.GONE);
        b.tabRootTerminal.setVisibility(rootDetected ? View.VISIBLE : View.GONE);
        boolean rootOpen = b.rootTerminalContainer.getVisibility() == View.VISIBLE;
        b.tabHome.setTextColor(ContextCompat.getColor(this,
                rootOpen ? R.color.text_secondary : R.color.nothing_red_bright));
        b.tabRootTerminal.setTextColor(ContextCompat.getColor(this,
                rootOpen ? R.color.nothing_red_bright : R.color.text_secondary));
        b.tabHome.setTypeface(null, rootOpen ? Typeface.NORMAL : Typeface.BOLD);
        b.tabRootTerminal.setTypeface(null, rootOpen ? Typeface.BOLD : Typeface.NORMAL);
    }

    private void hideKeyboard() {
        rootTerminalKeyboardWanted = false;
        View focus = getCurrentFocus();
        if (focus == null) return;
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.hideSoftInputFromWindow(focus.getWindowToken(), 0);
    }

    private void focusRootTerminalInput() {
        rootTerminalKeyboardWanted = true;
        b.rootTerminalTyping.requestFocus();
        InputMethodManager imm = (InputMethodManager)
                getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.showSoftInput(b.rootTerminalTyping, InputMethodManager.SHOW_IMPLICIT);
    }

    /** Keeps the caret in the hidden input after a command, so typing continues immediately. */
    private void restoreRootTerminalInput() {
        if (!rootTerminalKeyboardWanted) return;
        if (b.rootTerminalContainer.getVisibility() != View.VISIBLE) return;
        focusRootTerminalInput();
    }

    private void renderRootTerminal() {
        String display = rootTerminalBuffer.toString();
        if (!rootTerminalBusy || !rootTerminalDraft.isEmpty()) {
            display = display + rootTerminalDraft + "▌";
        }
        boolean hadFocus = b.rootTerminalTyping.hasFocus();
        b.rootTerminalLog.setText(display);
        // The log TextView is selectable (focusable), so a re-render can pull focus
        // away from the hidden input and drop the keyboard. Put it back.
        if (hadFocus && !b.rootTerminalTyping.hasFocus()) {
            b.rootTerminalTyping.requestFocus();
        }
        scrollRootTerminalToBottom();
    }

    /**
     * Scrolls the root terminal to the newest prompt. Runs on the next pre-draw so the
     * log has been measured with the new text; ScrollView.fullScroll() is avoided on
     * purpose because it moves focus to the selectable log view.
     */
    private void scrollRootTerminalToBottom() {
        final ScrollView scroll = b.rootTerminalScroll;
        if (rootTerminalScrollPending) return;
        rootTerminalScrollPending = true;
        scroll.getViewTreeObserver().addOnPreDrawListener(
                new ViewTreeObserver.OnPreDrawListener() {
                    @Override
                    public boolean onPreDraw() {
                        scroll.getViewTreeObserver().removeOnPreDrawListener(this);
                        rootTerminalScrollPending = false;
                        View child = scroll.getChildCount() > 0 ? scroll.getChildAt(0) : null;
                        if (child == null) return true;
                        int visible = scroll.getHeight()
                                - scroll.getPaddingTop() - scroll.getPaddingBottom();
                        int target = child.getBottom() - visible;
                        scroll.scrollTo(0, Math.max(0, target));
                        return true;
                    }
                });
        scroll.invalidate();
    }

    private void clearRootTerminalDraft() {
        main.removeCallbacks(rootTerminalDraftRender);
        rootTerminalWatcherGuard = true;
        b.rootTerminalTyping.setText("");
        rootTerminalWatcherGuard = false;
        rootTerminalDraft = "";
    }

    private void submitRootTerminalLine() {
        if (rootTerminalBusy) return;
        final String cmd = rootTerminalDraft.trim();
        if (cmd.isEmpty()) return;
        if (!rootDetected) {
            Toast.makeText(this, "Root is not active", Toast.LENGTH_SHORT).show();
            return;
        }
        if (cmd.length() > 4096) {
            Toast.makeText(this, "Command is too long", Toast.LENGTH_SHORT).show();
            return;
        }
        clearRootTerminalDraft();
        rootTerminalKeyboardWanted = true;
        executeRootCommand(cmd);
    }

    private void runRootCommand(String command) {
        if (!rootDetected) {
            Toast.makeText(this, "Root is not active", Toast.LENGTH_SHORT).show();
            return;
        }
        if (rootTerminalBusy) {
            Toast.makeText(this, "A command is still running", Toast.LENGTH_SHORT).show();
            return;
        }
        final String cmd = command == null ? "" : command.trim();
        if (cmd.isEmpty()) return;
        if (cmd.length() > 4096) {
            Toast.makeText(this, "Command is too long", Toast.LENGTH_SHORT).show();
            return;
        }
        clearRootTerminalDraft();
        executeRootCommand(cmd);
    }

    private void setRootTerminalControlsEnabled(boolean enabled) {
        b.btnCmdId.setEnabled(enabled);
        b.btnCmdGetprop.setEnabled(enabled);
        b.btnCmdGetenforce.setEnabled(enabled);
        b.btnCmdUname.setEnabled(enabled);
        b.btnCmdBootState.setEnabled(enabled);
        b.btnCmdClear.setEnabled(enabled);
    }

    private void executeRootCommand(final String cmd) {
        if (isClearCommand(cmd)) {
            clearRootTerminal();
            restoreRootTerminalInput();
            return;
        }
        rootTerminalBusy = true;
        setRootTerminalControlsEnabled(false);
        rootTerminalBuffer.append(cmd).append('\n');
        if (rootTerminalBuffer.length() > 200_000) {
            rootTerminalBuffer.delete(0, rootTerminalBuffer.length() - 200_000);
        }
        renderRootTerminal();
        rootTerminalExecutor.execute(() -> {
            String out;
            try {
                out = runTerminalCommand(cmd);
            } catch (Throwable t) {
                out = "Error: " + t + "\n";
            }
            final String output = out.replace("__REBIRTH_SU_END__", "");
            main.post(() -> {
                if (!output.isEmpty()) {
                    rootTerminalBuffer.append(output);
                    if (!output.endsWith("\n")) rootTerminalBuffer.append('\n');
                }
                rootTerminalBuffer.append("$ ");
                if (rootTerminalBuffer.length() > 200_000) {
                    rootTerminalBuffer.delete(0, rootTerminalBuffer.length() - 200_000);
                }
                rootTerminalBusy = false;
                setRootTerminalControlsEnabled(true);
                renderRootTerminal();
                restoreRootTerminalInput();
            });
        });
    }

    /**
     * Runs one terminal command as root over whichever transport is alive.
     *
     * <p>The exploit's in-memory listener on 127.0.0.1:14444 does not outlive the SU-manager
     * handoff (and dies with the payload process), but once a manager owns the session
     * /system/bin/su works through the Shizuku service. Prefer whichever matches the current
     * state and fall back to the other, so the terminal keeps working either way.
     */
    private String runTerminalCommand(String cmd) {
        boolean suFirst = engine.isKernelSuLoaded();
        String out = suFirst ? runViaSu(cmd) : runViaSocket(cmd);
        if (isTerminalTransportDead(out)) {
            String fallback = suFirst ? runViaSocket(cmd) : runViaSu(cmd);
            if (!isTerminalTransportDead(fallback)) {
                return fallback;
            }
            return "No root transport available.\n"
                    + "# The in-memory root shell is gone and /system/bin/su did not answer.\n"
                    + "# Run Exploit again to start a new root session.\n";
        }
        return out;
    }

    private String runViaSocket(String cmd) {
        setRootTerminalTransport("local shell");
        return SuManagerSupport.runRootScript(cmd, 8000);
    }

    private String runViaSu(String cmd) {
        setRootTerminalTransport("su");
        ensureEngineServiceForRoot();
        String raw = engine.runSuCommandBlocking(cmd);
        if (raw == null || raw.startsWith("SU_ERROR") || raw.startsWith("SU_TIMEOUT")
                || raw.contains("engine service not connected")) {
            return runSuDirect(cmd, 8000);
        }
        if (!raw.startsWith("SU_RC=")) return raw;
        int newline = raw.indexOf('\n');
        String rc = newline < 0 ? raw.substring(6) : raw.substring(6, newline);
        String body = newline < 0 ? "" : raw.substring(newline + 1);
        if (!"0".equals(rc.trim())) {
            if (!body.isEmpty() && !body.endsWith("\n")) body += "\n";
            body += "# exit " + rc.trim() + "\n";
        }
        return body;
    }

    private static boolean isTerminalTransportDead(String out) {
        if (out == null) return true;
        return out.contains("REBIRTH_SU_CLIENT_ERROR")
                || out.contains("SU_ERROR:")
                || out.contains("SU_TIMEOUT")
                || out.contains("engine service not connected");
    }

    private void setRootTerminalTransport(String transport) {
        main.post(() -> {
            if (b != null) b.rootTerminalStatus.setText("uid 0 · " + transport);
        });
    }

    /** "clear" (and "cls") wipe the log instead of being handed to the shell. */
    private boolean isClearCommand(String cmd) {
        String c = cmd.trim().toLowerCase(Locale.US);
        return c.equals("clear") || c.equals("cls");
    }

    private void clearRootTerminal() {
        if (rootTerminalBusy) return;
        rootTerminalBuffer.setLength(0);
        rootTerminalBuffer.append("RebirthRoot root terminal\n# cleared\n\n$ ");
        clearRootTerminalDraft();
        renderRootTerminal();
    }

    private void appendTerminal(String text) {
        if (text == null || text.isEmpty()) return;
        terminalBuffer.append(text);
        if (terminalBuffer.length() > 600_000) {
            terminalBuffer.delete(0, terminalBuffer.length() - 600_000);
        }
    }

    private void updateTerminalText(boolean scroll) {
        CharSequence colored = colorizeTerminal(terminalBuffer.toString());
        b.terminalLog.setText(colored);
        if (scroll) {
            b.terminalScroll.post(() -> b.terminalScroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private CharSequence colorizeTerminal(String text) {
        SpannableStringBuilder ssb = new SpannableStringBuilder(text);
        int red = ContextCompat.getColor(this, R.color.nothing_red_bright);
        int green = ContextCompat.getColor(this, R.color.success_green);
        int neutral = ContextCompat.getColor(this, R.color.text_secondary);
        int start = 0;
        while (start < text.length()) {
            int end = text.indexOf('\n', start);
            if (end < 0) end = text.length();
            String line = text.substring(start, end);
            if (line.contains("PWN_SUCCESS") || line.contains("REBIRTH_SU_LOADED")
                    || line.contains("Root successful") || line.contains("SU manager loaded.")) {
                ssb.setSpan(new StyleSpan(Typeface.BOLD), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                ssb.setSpan(new ForegroundColorSpan(green), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            } else if (line.startsWith("$ ") || line.startsWith("# ")) {
                ssb.setSpan(new ForegroundColorSpan(neutral), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            } else if (line.contains("FAILED") || line.contains("ERROR")
                    || line.contains("QUARANTINE") || line.contains("Aborted")) {
                ssb.setSpan(new ForegroundColorSpan(red), start, end,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            start = end + 1;
        }
        return ssb;
    }

    private void copyRootTerminalLog() {
        String text = rootTerminalBuffer.toString();
        if (text.isEmpty()) return;
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) return;
        clipboard.setPrimaryClip(ClipData.newPlainText("RebirthRoot terminal", text));
        Toast.makeText(this, "Terminal output copied", Toast.LENGTH_SHORT).show();
    }

    private void copyTerminalLog() {
        String text = terminalBuffer.toString();
        if (!text.startsWith("# RebirthRoot device info")) {
            text = buildDeviceLogHeader() + text;
        }
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("RebirthRoot log", text));
            Toast.makeText(this, "Logs copied", Toast.LENGTH_SHORT).show();
        }
    }
    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private static final class AppEntry {
        final ApplicationInfo info;
        final String label;

        AppEntry(ApplicationInfo info, String label) {
            this.info = info;
            this.label = label;
        }
    }

    private final class SuAppPickerAdapter extends BaseAdapter {
        private final List<AppEntry> all = new ArrayList<>();
        private final List<AppEntry> shown = new ArrayList<>();
        SuAppPickerAdapter(List<AppEntry> entries) {
            all.addAll(entries);
            shown.addAll(entries);
        }

        void filter(String query) {
            String q = query == null ? "" : query.trim().toLowerCase(Locale.getDefault());
            shown.clear();
            if (q.isEmpty()) {
                shown.addAll(all);
            } else {
                for (AppEntry entry : all) {
                    if (entry.label.toLowerCase(Locale.getDefault()).contains(q)
                            || entry.info.packageName.toLowerCase(Locale.ROOT).contains(q)) {
                        shown.add(entry);
                    }
                }
            }
            notifyDataSetChanged();
        }

        @Override public int getCount() { return shown.size(); }
        @Override public AppEntry getItem(int position) { return shown.get(position); }
        @Override public long getItemId(int position) { return position; }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            AppEntry entry = getItem(position);
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(4), dp(8), dp(4), dp(8));
            row.setMinimumHeight(dp(56));
            TypedValue tv = new TypedValue();
            getTheme().resolveAttribute(android.R.attr.selectableItemBackground, tv, true);
            if (tv.resourceId != 0) row.setBackgroundResource(tv.resourceId);

            ImageView icon = new ImageView(MainActivity.this);
            icon.setLayoutParams(new LinearLayout.LayoutParams(dp(38), dp(38)));
            icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            icon.setImageDrawable(entry.info.loadIcon(getPackageManager()));
            row.addView(icon);

            LinearLayout texts = new LinearLayout(MainActivity.this);
            texts.setOrientation(LinearLayout.VERTICAL);
            texts.setLayoutParams(new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            texts.setPadding(dp(12), 0, 0, 0);

            TextView name = new TextView(MainActivity.this);
            name.setText(entry.label);
            name.setTextColor(ContextCompat.getColor(MainActivity.this, R.color.text_primary));
            name.setTextSize(15);
            name.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            name.setSingleLine(true);
            name.setEllipsize(TextUtils.TruncateAt.END);
            texts.addView(name);

            TextView pkg = new TextView(MainActivity.this);
            pkg.setText(entry.info.packageName);
            pkg.setTextColor(ContextCompat.getColor(MainActivity.this, R.color.text_secondary));
            pkg.setTextSize(11);
            pkg.setSingleLine(true);
            pkg.setEllipsize(TextUtils.TruncateAt.END);
            texts.addView(pkg);
            row.addView(texts);
            return row;
        }
    }

    private final class RootMethodAdapter extends BaseAdapter {
        @Override public int getCount() { return RootMethod.ALL.length; }
        @Override public RootMethod getItem(int position) { return RootMethod.ALL[position]; }
        @Override public long getItemId(int position) { return position; }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            RootMethod method = getItem(position);
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(4), dp(5), dp(4), dp(5));
            row.setMinimumHeight(dp(44));

            TextView title = new TextView(MainActivity.this);
            title.setText(method.shortName);
            title.setTextColor(ContextCompat.getColor(MainActivity.this, R.color.text_primary));
            title.setTextSize(14);
            title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            title.setSingleLine(true);
            title.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(title);

            TextView tagline = new TextView(MainActivity.this);
            tagline.setText(method.tagline);
            tagline.setTextColor(ContextCompat.getColor(MainActivity.this,
                    R.color.text_secondary));
            tagline.setTextSize(11);
            tagline.setSingleLine(true);
            tagline.setEllipsize(TextUtils.TruncateAt.END);
            row.addView(tagline);
            return row;
        }
    }

}
