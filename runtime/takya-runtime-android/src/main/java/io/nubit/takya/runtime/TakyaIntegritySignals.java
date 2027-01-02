package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Host-testable decoding of root / hooking / emulator signals and of the
 * {@code report_only} / {@code callback} / {@code fail_fast} policy. Free of
 * Android APIs so JVM tests can load it.
 */
final class TakyaIntegritySignals {
    interface Sink {
        void onResult(TakyaIntegrityResult result);
    }

    static final int ROOT_SU_PATH = 1;
    static final int ROOT_MAGISK_KSU = 1 << 1;
    static final int ROOT_MOUNTS = 1 << 2;
    static final int ROOT_PROPS = 1 << 3;

    static final int HOOK_MAPS = 1;
    static final int HOOK_THREADS = 1 << 1;
    static final int HOOK_TRACER = 1 << 2;

    static final int EMU_PROPS = 1;
    static final int EMU_DEVICES = 1 << 1;

    static final String[] SU_PATHS = {
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/system/bin/failsafe/su",
        "/system/sd/xbin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/su/bin/su",
        "/system/app/Superuser.apk",
        "/system/app/SuperSU.apk"
    };

    static final String[] MAGISK_KSU_PATHS = {
        "/data/adb/magisk",
        "/data/adb/ksu",
        "/sbin/.magisk",
        "/data/adb/modules"
    };

    static final String[] HOOK_MAP_MARKERS = {
        "frida-agent",
        "frida-gadget",
        "libfrida",
        "zygisk",
        "lsposed",
        "liblspd",
        "xposed",
        "substrate",
        "libsubstrate",
        "cynject"
    };

    static final String[] HOOK_CLASS_NAMES = {
        "de.robv.android.xposed.XposedBridge",
        "de.robv.android.xposed.XposedHelpers",
        "org.lsposed.lspd.core.Main",
        "com.saurik.substrate.MS$2"
    };

    private TakyaIntegritySignals() {}

    static boolean tagsLookRooted(String tags) {
        return tags != null && tags.toLowerCase(Locale.US).contains("test-keys");
    }

    static boolean fingerprintLooksEmulator(String fingerprint, String model, String hardware) {
        return tokenHit(fingerprint) || tokenHit(model) || hardwareLooksEmulator(hardware);
    }

    static boolean hardwareLooksEmulator(String hardware) {
        if (hardware == null) {
            return false;
        }
        String lower = hardware.toLowerCase(Locale.US);
        return "goldfish".equals(lower) || "ranchu".equals(lower) || "cutf_cvm".equals(lower);
    }

    static boolean tokenHit(String value) {
        if (value == null) {
            return false;
        }
        String lower = value.toLowerCase(Locale.US);
        return lower.contains("generic")
                || lower.contains("emulator")
                || lower.contains("sdk_gphone")
                || lower.contains("vbox86");
    }

    static String firstMapMarker(String maps) {
        if (maps == null) {
            return null;
        }
        String lower = maps.toLowerCase(Locale.US);
        for (int i = 0; i < HOOK_MAP_MARKERS.length; i++) {
            if (lower.contains(HOOK_MAP_MARKERS[i])) {
                return HOOK_MAP_MARKERS[i];
            }
        }
        return null;
    }

    static boolean stackLooksHooked(String stack) {
        if (stack == null) {
            return false;
        }
        String lower = stack.toLowerCase(Locale.US);
        return lower.contains("de.robv.android.xposed")
                || lower.contains("org.lsposed")
                || lower.contains("com.saurik.substrate")
                || lower.contains("frida");
    }

    static int parseTracerPid(String status) {
        if (status == null) {
            return -1;
        }
        String[] lines = status.split("\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.startsWith("TracerPid:")) {
                String value = line.substring("TracerPid:".length()).trim();
                try {
                    return Integer.parseInt(value);
                } catch (NumberFormatException ignored) {
                    return -1;
                }
            }
        }
        return -1;
    }

    static void appendRootFindings(int bits, String detail, List<String> findings) {
        if (bits == 0) {
            return;
        }
        findings.add(formatSignal("ROOT_DETECTED", bits, detail, rootLabels(bits)));
    }

    static void appendHookingFindings(int bits, String detail, List<String> findings) {
        if (bits == 0) {
            return;
        }
        findings.add(formatSignal("HOOKING_DETECTED", bits, detail, hookLabels(bits)));
    }

    static void appendEmulatorFindings(int bits, String detail, List<String> findings) {
        if (bits == 0) {
            return;
        }
        findings.add(formatSignal("EMULATOR_DETECTED", bits, detail, emulatorLabels(bits)));
    }

    /** Token of {@link TakyaIntegrity#probeExpected}: source 1 reads the pin, 0 the certificate. */
    static boolean expectedProbeReadsPin(int token) {
        return (token & 0x4000) != 0;
    }

    /**
     * Whether the app has the byte a {@link TakyaIntegrity#probeExpected} token expects. Token,
     * low bit first: {@code expected:8 | index:6 | source:1 | policy:2}; the bits above carry
     * nothing. {@code cert} is the SHA-256 of the signing certificate, or {@code null} when it
     * could not be read: that is no finding here. A pin without that byte is one.
     */
    static boolean expectedProbeHolds(int token, byte[] pin, byte[] cert) {
        int expected = token & 0xff;
        int index = (token >>> 8) & 63;
        if (expectedProbeReadsPin(token)) {
            return pin != null && index < pin.length && (pin[index] & 0xff) == expected;
        }
        return cert == null || index >= cert.length || (cert[index] & 0xff) == expected;
    }

    /**
     * The policy for a {@link TakyaIntegrity#probeExpected} token that does not hold: the one of
     * the build, which the token carries. Not the pinned one: the pin is what these probes do
     * not trust.
     */
    static TakyaIntegrityPolicy expectedProbePolicy(int token) {
        int policy = (token >>> 15) & 3;
        return policy == 2
                ? TakyaIntegrityPolicy.FAIL_FAST
                : policy == 1 ? TakyaIntegrityPolicy.CALLBACK : TakyaIntegrityPolicy.REPORT_ONLY;
    }

    /**
     * Apply the pinned policy. {@code report_only} never throws. {@code callback}
     * invokes the host callback when present. {@code fail_fast} throws only when
     * the result is invalid.
     */
    static void applyPolicy(
            TakyaIntegrityPolicy policy,
            TakyaIntegrityResult result,
            Sink callback) {
        if (policy == TakyaIntegrityPolicy.CALLBACK && callback != null) {
            callback.onResult(result);
        }
        if (policy == TakyaIntegrityPolicy.FAIL_FAST && result != null && !result.valid) {
            throw new TakyaIntegrityException(result);
        }
    }

    private static String formatSignal(String code, int bits, String detail, String labels) {
        StringBuilder sb = new StringBuilder(code);
        sb.append(" bits=0x").append(Integer.toHexString(bits));
        if (labels != null && !labels.isEmpty()) {
            sb.append(" signals=").append(labels);
        }
        if (detail != null && !detail.isEmpty()) {
            sb.append(" detail=").append(detail);
        }
        return sb.toString();
    }

    private static String rootLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & ROOT_SU_PATH) != 0) {
            labels.add("su_path");
        }
        if ((bits & ROOT_MAGISK_KSU) != 0) {
            labels.add("magisk_ksu");
        }
        if ((bits & ROOT_MOUNTS) != 0) {
            labels.add("mounts");
        }
        if ((bits & ROOT_PROPS) != 0) {
            labels.add("props");
        }
        return join(labels);
    }

    private static String hookLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & HOOK_MAPS) != 0) {
            labels.add("maps");
        }
        if ((bits & HOOK_THREADS) != 0) {
            labels.add("threads");
        }
        if ((bits & HOOK_TRACER) != 0) {
            labels.add("tracer");
        }
        return join(labels);
    }

    private static String emulatorLabels(int bits) {
        List<String> labels = new ArrayList<String>();
        if ((bits & EMU_PROPS) != 0) {
            labels.add("props");
        }
        if ((bits & EMU_DEVICES) != 0) {
            labels.add("devices");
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
