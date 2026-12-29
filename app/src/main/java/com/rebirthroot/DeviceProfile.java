package com.rebirthroot;

import android.os.Build;

import java.util.Locale;

/**
 * Exact device/kernel profiles. A rooted engine is only allowed when both the
 * device codename and the kernel release select a profile whose exploit is
 * enabled for this app build.
 */
final class DeviceProfile {
    static final String PONG_KERNEL =
            "5.10.252-android12-9-00029-g6315c5776365-ab15925896";
    static final String TETRIS_KERNEL =
            "6.1.162-android14-11-g65896c4edca1-ab15242664";
    static final String CM7_KERNEL =
            "6.1.157-android14-11-ga8b0b542991e-ab15601211";
    static final String X6880_KERNEL =
            "5.10.246-android12-9-00016-g101c234ed89f-ab15260231";

    static final DeviceProfile PONG = new DeviceProfile(
            "pong-b41-261014-1615",
            "Nothing Phone 2 — Pong",
            "Pong",
            "B4.1-261014-1615",
            PONG_KERNEL,
            "pwn_stage",
            "pwn_stage_143466",
            true);

    static final DeviceProfile TETRIS = new DeviceProfile(
            "tetris-b41-261028-1606-ind",
            "CMF Phone 1 — Tetris",
            "Tetris",
            "B4.1-261028-1606",
            TETRIS_KERNEL,
            "profiles/tetris-b41-261028-1606/pwn_stage",
            null,
            false);

    static final DeviceProfile CM7 = new DeviceProfile(
            "cm7-16.3.0.165",
            "TECNO Camon 40 Pro 5G — CM7",
            "TECNO-CM7",
            "CM7-16.3.0.165SP07(OP006PF001AZ)",
            CM7_KERNEL,
            "profiles/cm7-16.3.0.165/pwn_stage",
            "profiles/cm7-16.3.0.165/pwn_stage_143466",
            true);

    static final DeviceProfile X6880 = new DeviceProfile(
            "infinix-x6880-15.1.2.200",
            "Infinix Hot 50 Pro+ — X6880",
            "Infinix-X6880",
            "X6880-15.1.2.200(OP001PF001AZ)",
            X6880_KERNEL,
            null,
            "profiles/infinix-x6880-15.1.2.200/pwn_stage_143466",
            true,
            "android12-5.10_kernelsu.ko",
            "android14-6.1_kernelsu_bakasu.ko",
            "android12-5.10_susfs_guard_lkm.ko");

    final String id;
    final String label;
    final String codename;
    final String expectedBuild;
    final String kernelRelease;
    final String exploitAsset;
    final String exploitAsset143466;
    final boolean exploitEnabled;
    final String kernelSuLkmAsset;
    final String bakasuLkmAsset;
    final String susfsGuardLkmAsset;

    private DeviceProfile(String id, String label, String codename, String expectedBuild,
                          String kernelRelease, String exploitAsset,
                          String exploitAsset143466, boolean exploitEnabled) {
        this(id, label, codename, expectedBuild, kernelRelease, exploitAsset,
                exploitAsset143466, exploitEnabled,
                "android14-6.1_kernelsu.ko",
                "android14-6.1_kernelsu_bakasu.ko",
                "android14-6.1_susfs_guard_lkm.ko");
    }

    private DeviceProfile(String id, String label, String codename, String expectedBuild,
                          String kernelRelease, String exploitAsset,
                          String exploitAsset143466, boolean exploitEnabled,
                          String kernelSuLkmAsset, String bakasuLkmAsset,
                          String susfsGuardLkmAsset) {
        this.id = id;
        this.label = label;
        this.codename = codename;
        this.expectedBuild = expectedBuild;
        this.kernelRelease = kernelRelease;
        this.exploitAsset = exploitAsset;
        this.exploitAsset143466 = exploitAsset143466;
        this.exploitEnabled = exploitEnabled;
        this.kernelSuLkmAsset = kernelSuLkmAsset;
        this.bakasuLkmAsset = bakasuLkmAsset;
        this.susfsGuardLkmAsset = susfsGuardLkmAsset;
    }

    /** Returns null when this device/kernel has no known profile. */
    static DeviceProfile current() {
        String kernel = System.getProperty("os.version", "");
        if (PONG_KERNEL.equals(kernel) && matchesDevice("Pong")) return PONG;
        if (TETRIS_KERNEL.equals(kernel) && matchesDevice("Tetris")) return TETRIS;
        if (CM7_KERNEL.equals(kernel) && matchesDevice("TECNO-CM7")) return CM7;
        if (X6880_KERNEL.equals(kernel) && matchesDevice("Infinix-X6880")) return X6880;
        return null;
    }

    private static boolean matchesDevice(String codename) {
        String wanted = codename.toLowerCase(Locale.ROOT);
        String device = lower(Build.DEVICE);
        String product = lower(Build.PRODUCT);
        return device.equals(wanted)
                || device.startsWith(wanted)
                || product.startsWith(wanted);
    }

    private static String lower(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    /** True only when a compiled exploit is both bundled and enabled for this build. */
    boolean hasExploitProfile() {
        return exploitEnabled
                && ((exploitAsset != null && !exploitAsset.isEmpty())
                || (exploitAsset143466 != null && !exploitAsset143466.isEmpty()));
    }

    /** Asset for a specific exploit method, or null when this profile cannot run it. */
    String exploitAssetForMethod(String methodId) {
        if (RootMethod.CVE_2026_143466.id.equals(methodId))
            return exploitAsset143466;
        return exploitAsset;
    }

    boolean supportsMethod(String methodId) {
        if (!exploitEnabled) return false;
        String asset = exploitAssetForMethod(methodId);
        return asset != null && !asset.isEmpty();
    }
}
