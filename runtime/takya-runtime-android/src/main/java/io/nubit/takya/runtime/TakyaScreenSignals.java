package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Host-testable heuristics for overlay, accessibility, screen capture, app clone,
 * developer options and VPN signals. Free of Android APIs so JVM tests can load it.
 */
final class TakyaScreenSignals {
    static final int OVERLAY_OBSCURED = 1;
    static final int OVERLAY_PARTIAL = 1 << 1;

    static final int A11Y_UNTRUSTED = 1;
    static final int A11Y_NOT_TOOL = 1 << 1;

    static final int CAPTURE_CALLBACK = 1;
    static final int CAPTURE_DISPLAY = 1 << 1;

    static final int CLONE_DATADIR = 1;
    static final int CLONE_UID = 1 << 1;
    static final int CLONE_MAPS = 1 << 2;
    static final int CLONE_PACKAGE = 1 << 3;

    static final int DEV_OPTIONS = 1;
    static final int DEV_ADB = 1 << 1;

    static final int VPN_TRANSPORT = 1;
    static final int VPN_IFACE = 1 << 1;

    /** {@code MotionEvent.FLAG_WINDOW_IS_OBSCURED}. */
    static final int FLAG_WINDOW_IS_OBSCURED = 0x1;
    /** {@code MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED} (API 29). */
    static final int FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x2;

    static final String[] DEFAULT_A11Y_ALLOWLIST = {
        "com.google.android.marvin.talkback",
        "com.android.talkback",
        "com.samsung.android.accessibility.talkback",
        "com.samsung.android.app.talkback",
        "com.google.android.accessibility.switchaccess",
        "com.android.switchaccess",
        "com.google.android.apps.accessibility.voiceaccess",
        "com.android.server.telecom",
        "com.google.android.marvin.talkback.overlay"
    };

    static final String[] CLONE_PATH_MARKERS = {
        "parallel",
        "dualaid",
        "dualspace",
        "dual_space",
        "cloneapp",
        "appclone",
        "virtualapp",
        "lody.virtual",
        "io.va.exposed",
        "multiaccount",
        "privatespace",
        "/chaos/",
        "dkplat"
    };

    static final String[] CLONE_MAP_MARKERS = {
        "libva",
        "virtualapp",
        "libchaos",
        "libdk",
        "parallel",
        "dualspace"
    };

    static final String[] KNOWN_CLONER_PACKAGES = {
        "com.lbe.parallel",
        "com.lbe.parallel.intl",
        "com.excelliance.dualaid",
        "com.excelliance.multiaccounts",
        "com.parallel.space.lite",
        "com.parallel.space.pro",
        "com.ludashi.dualspace",
        "com.qihoo.magic",
        "info.red.virtual",
        "com.polestar.super.clone",
        "com.applisto.appcloner",
        "com.jumobile.multiapp",
        "com.trigtech.privateme",
        "com.bly.dkplat",
        "com.lody.virtual",
        "io.va.exposed",
        "com.pengyou.cloneapp",
        "com.cloneapp.parallelspace.dualspace",
        "com.dual.dualspace",
        "com.jiubang.commerce.gomultiple"
    };

    private TakyaScreenSignals() {}

    static boolean touchObscured(int flags) {
        return (flags & FLAG_WINDOW_IS_OBSCURED) != 0;
    }

    static boolean touchPartiallyObscured(int flags) {
        return (flags & FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0;
    }

    static int overlayBitsFromFlags(int flags) {
        int bits = 0;
        if (touchObscured(flags)) {
            bits |= OVERLAY_OBSCURED;
        }
        if (touchPartiallyObscured(flags)) {
            bits |= OVERLAY_PARTIAL;
        }
        return bits;
    }

    static boolean packageAllowlisted(String packageName, String[] extraAllowlist) {
        if (packageName == null || packageName.isEmpty()) {
            return false;
        }
        String needle = packageName.toLowerCase(Locale.US);
        for (int i = 0; i < DEFAULT_A11Y_ALLOWLIST.length; i++) {
            if (needle.equals(DEFAULT_A11Y_ALLOWLIST[i])) {
                return true;
            }
        }
        if (extraAllowlist != null) {
            for (int i = 0; i < extraAllowlist.length; i++) {
                if (extraAllowlist[i] != null
                        && needle.equals(extraAllowlist[i].toLowerCase(Locale.US))) {
                    return true;
                }
            }
        }
        return false;
    }

    static String packageFromComponent(String component) {
        if (component == null) {
            return null;
        }
        String trimmed = component.trim();
        int slash = trimmed.indexOf('/');
        if (slash <= 0) {
            return trimmed.isEmpty() ? null : trimmed;
        }
        return trimmed.substring(0, slash);
    }

    static String[] packagesFromEnabledServices(String setting) {
        if (setting == null || setting.trim().isEmpty()) {
            return new String[0];
        }
        String[] parts = setting.split(":");
        List<String> packages = new ArrayList<String>();
        for (int i = 0; i < parts.length; i++) {
            String pkg = packageFromComponent(parts[i]);
            if (pkg != null && !packages.contains(pkg)) {
                packages.add(pkg);
            }
        }
        return packages.toArray(new String[packages.size()]);
    }

    static boolean dataDirLooksCloned(String dataDir, String packageName, int uid) {
        if (dataDir == null || dataDir.isEmpty()) {
            return false;
        }
        String lower = dataDir.toLowerCase(Locale.US);
        for (int i = 0; i < CLONE_PATH_MARKERS.length; i++) {
            if (lower.contains(CLONE_PATH_MARKERS[i])) {
                return true;
            }
        }
        if (packageName != null && !packageName.isEmpty() && !lower.contains(packageName.toLowerCase(Locale.US))) {
            return true;
        }
        int userId = userIdFromUid(uid);
        Integer pathUser = userIdFromDataDir(dataDir);
        if (pathUser != null && pathUser.intValue() != userId) {
            return true;
        }
        // User 999 is a common virtual-space id; work profiles (10+) stay unflagged.
        return pathUser != null && pathUser.intValue() == 999;
    }

    static int userIdFromUid(int uid) {
        if (uid < 0) {
            return 0;
        }
        return uid / 100000;
    }

    static Integer userIdFromDataDir(String dataDir) {
        if (dataDir == null) {
            return null;
        }
        String marker = "/data/user/";
        int idx = dataDir.indexOf(marker);
        if (idx < 0) {
            if (dataDir.startsWith("/data/data/")) {
                return Integer.valueOf(0);
            }
            return null;
        }
        int start = idx + marker.length();
        int end = start;
        while (end < dataDir.length() && dataDir.charAt(end) >= '0' && dataDir.charAt(end) <= '9') {
            end++;
        }
        if (end == start) {
            return null;
        }
        try {
            return Integer.valueOf(dataDir.substring(start, end));
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    static String firstCloneMapMarker(String maps) {
        if (maps == null) {
            return null;
        }
        String lower = maps.toLowerCase(Locale.US);
        for (int i = 0; i < CLONE_MAP_MARKERS.length; i++) {
            if (lower.contains(CLONE_MAP_MARKERS[i])) {
                return CLONE_MAP_MARKERS[i];
            }
        }
        return null;
    }

    static boolean vpnInterfaceName(String name) {
        if (name == null) {
            return false;
        }
        String lower = name.toLowerCase(Locale.US);
        return lower.startsWith("tun")
                || lower.startsWith("ppp")
                || lower.startsWith("pptp")
                || lower.startsWith("ipsec")
                || lower.contains("vpn");
    }

    static boolean displayLooksCaptured(int displayId, int defaultDisplayId, int flags, String name) {
        if (displayId == defaultDisplayId) {
            return false;
        }
        // FLAG_PRESENTATION = 8, FLAG_PRIVATE = 4. Extra public displays often mean mirroring.
        if ((flags & 8) != 0 || (flags & 4) != 0) {
            return true;
        }
        if (name != null) {
            String lower = name.toLowerCase(Locale.US);
            if (lower.contains("overlay")
                    || lower.contains("virtual")
                    || lower.contains("cast")
                    || lower.contains("wifi")
                    || lower.contains("mirror")) {
                return true;
            }
        }
        return displayId != defaultDisplayId;
    }

    static void appendOverlayFindings(int bits, String detail, List<String> findings) {
        append(bits, "OVERLAY_DETECTED", overlayLabels(bits), detail, findings);
    }

    static void appendAccessibilityFindings(int bits, String detail, List<String> findings) {
        append(bits, "ACCESSIBILITY_DETECTED", accessibilityLabels(bits), detail, findings);
    }

    static void appendScreenCaptureFindings(int bits, String detail, List<String> findings) {
        append(bits, "SCREEN_CAPTURE_DETECTED", captureLabels(bits), detail, findings);
    }

    static void appendCloneFindings(int bits, String detail, List<String> findings) {
        append(bits, "APP_CLONE_DETECTED", cloneLabels(bits), detail, findings);
    }

    static void appendDeveloperFindings(int bits, String detail, List<String> findings) {
        append(bits, "DEVELOPER_OPTIONS_DETECTED", developerLabels(bits), detail, findings);
    }

    static void appendVpnFindings(int bits, String detail, List<String> findings) {
        append(bits, "VPN_DETECTED", vpnLabels(bits), detail, findings);
    }

    private static void append(
            int bits, String code, String labels, String detail, List<String> findings) {
        if (bits == 0) {
            return;
        }
        StringBuilder sb = new StringBuilder(code);
        sb.append(" bits=0x").append(Integer.toHexString(bits));
        if (labels != null && !labels.isEmpty()) {
            sb.append(" signals=").append(labels);
        }
        if (detail != null && !detail.isEmpty()) {
            sb.append(" detail=").append(detail);
        }
        findings.add(sb.toString());
    }

    private static String overlayLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & OVERLAY_OBSCURED) != 0) {
            labels.add("obscured");
        }
        if ((bits & OVERLAY_PARTIAL) != 0) {
            labels.add("partial");
        }
        return join(labels);
    }

    private static String accessibilityLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & A11Y_UNTRUSTED) != 0) {
            labels.add("untrusted");
        }
        if ((bits & A11Y_NOT_TOOL) != 0) {
            labels.add("not_tool");
        }
        return join(labels);
    }

    private static String captureLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & CAPTURE_CALLBACK) != 0) {
            labels.add("callback");
        }
        if ((bits & CAPTURE_DISPLAY) != 0) {
            labels.add("display");
        }
        return join(labels);
    }

    private static String cloneLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & CLONE_DATADIR) != 0) {
            labels.add("datadir");
        }
        if ((bits & CLONE_UID) != 0) {
            labels.add("uid");
        }
        if ((bits & CLONE_MAPS) != 0) {
            labels.add("maps");
        }
        if ((bits & CLONE_PACKAGE) != 0) {
            labels.add("package");
        }
        return join(labels);
    }

    private static String developerLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & DEV_OPTIONS) != 0) {
            labels.add("developer");
        }
        if ((bits & DEV_ADB) != 0) {
            labels.add("adb");
        }
        return join(labels);
    }

    private static String vpnLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & VPN_TRANSPORT) != 0) {
            labels.add("transport");
        }
        if ((bits & VPN_IFACE) != 0) {
            labels.add("iface");
        }
        return join(labels);
    }

    private static String join(List<String> labels) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < labels.size(); i++) {
            if (i > 0) {
                sb.append('|');
            }
            sb.append(labels.get(i));
        }
        return sb.toString();
    }
}
