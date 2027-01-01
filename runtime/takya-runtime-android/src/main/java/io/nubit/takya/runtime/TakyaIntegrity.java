package io.nubit.takya.runtime;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.hardware.display.DisplayManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Debug;
import android.os.Process;
import android.provider.Settings;
import android.view.Display;
import android.view.accessibility.AccessibilityManager;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Runtime integrity checks. The policy, the checks and the expected certificate come from
 * {@link TakyaIntegrityPin}, pinned in the DEX at build time; the embedded
 * {@code assets/takya-integrity.json} only supplies the DEX hashes.
 *
 * <p>Checks: APK signing certificate, {@code classes*.dex} SHA-256 of the installed
 * base APK ({@code sourceDir}) and feature splits ({@code splitSourceDirs}),
 * {@code FLAG_DEBUGGABLE}, {@link Debug#isDebuggerConnected()}
 * and, when the native library is packaged, {@code TracerPid} / {@code /proc/self/maps}.
 * Optional {@code checkRoot}, {@code checkHooking} and {@code checkEmulator} flags
 * (pinned in the DEX, default off) add environment heuristics with Java fallbacks.
 * Optional on-screen checks ({@code checkOverlay}, {@code checkAccessibility},
 * {@code checkScreenCapture}, {@code checkAppClone}, {@code checkDeveloperOptions},
 * {@code checkVpn}) are also default-off and never require {@code QUERY_ALL_PACKAGES}.
 *
 * <p>These controls raise the cost of casual repackaging. They do not replace
 * Play Integrity API or server-side authorization.
 */
public final class TakyaIntegrity {
    public interface Callback {
        void onResult(TakyaIntegrityResult result);
    }

    private TakyaIntegrity() {}

    public static TakyaIntegrityResult check(Context context) {
        return check(context, null);
    }

    /**
     * Distributed integrity probe injected by {@code takya protect}. {@code token}
     * selects a fragment kind and index so each call-site checks a different
     * slice of the signature, DEX hash or pin. A mismatch follows the pinned
     * policy. Host / missing-pin environments return without reacting.
     */
    public static void probe(int token) {
        try {
            TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(TakyaIntegrityPin.CONFIG);
            if (config == null) {
                return;
            }
            Context context = currentApplication();
            if (context == null) {
                return;
            }
            int kind = token & 3;
            int index = (token >>> 2) & 31;
            boolean ok = true;
            if (kind == 0 && config.expectedCertSha256 != null && !config.expectedCertSha256.isEmpty()) {
                byte[] actual = nativeOrJavaCert(context);
                byte[] expected = hexToBytes(config.expectedCertSha256);
                ok = actual != null
                        && expected != null
                        && index < actual.length
                        && index < expected.length
                        && actual[index] == expected[index];
            } else if (kind == 1 && config.checkDex) {
                byte[] digest = cachedDexDigest(context);
                TakyaIntegrityManifest manifest = loadManifest(context, new ArrayList<String>());
                if (digest == null || manifest == null || manifest.dexHashes.isEmpty()) {
                    ok = false;
                } else {
                    byte[] expected = hexToBytes(manifest.dexHashes.get(0));
                    ok = expected != null
                            && digest[index % digest.length] == expected[index % expected.length];
                }
            } else if (kind == 2) {
                byte[] pin = TakyaIntegrityPin.CONFIG;
                ok = pin != null && pin.length >= 38 && pin[index % 4] == "TKI1".charAt(index % 4);
            }
            if (!ok) {
                TakyaIntegrityResult result = check(context);
                if (result != null && !result.valid) {
                    return;
                }
                // Fragment mismatch with an otherwise valid full check still
                // follows policy so a patched check() is not the only gate.
                TakyaIntegrityPolicy policy = TakyaIntegrityConfig.policyOf(config);
                TakyaIntegritySignals.applyPolicy(
                        policy,
                        new TakyaIntegrityResult(
                                false,
                                false,
                                kind != 1,
                                false,
                                false,
                                false,
                                false,
                                TakyaNativeBridge.isAvailable(),
                                java.util.Collections.singletonList("distributed integrity probe mismatch")),
                        null);
            }
        } catch (Throwable ignored) {
            // A probe must not crash a hot path because of a missing API.
        }
    }

    private static volatile byte[] cachedDex;

    private static byte[] cachedDexDigest(Context context) {
        byte[] hit = cachedDex;
        if (hit != null) {
            return hit;
        }
        try {
            String dir = context.getApplicationInfo().sourceDir;
            if (dir == null) {
                return null;
            }
            java.util.zip.ZipFile zip = new java.util.zip.ZipFile(dir);
            try {
                java.util.zip.ZipEntry entry = zip.getEntry("classes.dex");
                if (entry == null) {
                    return null;
                }
                InputStream in = zip.getInputStream(entry);
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    digest.update(buf, 0, n);
                }
                in.close();
                cachedDex = digest.digest();
                return cachedDex;
            } finally {
                zip.close();
            }
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] nativeOrJavaCert(Context context) {
        if (TakyaNativeBridge.isAvailable()) {
            byte[] nativeDigest = TakyaNativeBridge.certSha256();
            if (nativeDigest != null && nativeDigest.length == 32) {
                return nativeDigest;
            }
        }
        try {
            return signingCertSha256Bytes(context);
        } catch (Exception e) {
            return null;
        }
    }

    private static Context currentApplication() {
        try {
            Object app =
                    Class.forName("android.app.ActivityThread")
                            .getMethod("currentApplication")
                            .invoke(null);
            if (app instanceof Context) {
                return (Context) app;
            }
        } catch (Throwable ignored) {
            // Fall through.
        }
        return null;
    }

    private static byte[] hexToBytes(String hex) {
        if (hex == null) {
            return null;
        }
        String normalized = hex.replace(":", "").replace(" ", "");
        if (normalized.length() != 64) {
            return null;
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(normalized.charAt(i * 2), 16);
            int lo = Character.digit(normalized.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static TakyaIntegrityResult check(Context context, Callback callback) {
        TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(TakyaIntegrityPin.CONFIG);
        TakyaIntegrityResult result = evaluate(context, config);
        TakyaIntegrityPolicy policy = TakyaIntegrityConfig.policyOf(config);
        try {
            TakyaTelemetry.observe(context, config, result);
        } catch (Throwable ignored) {
            // Telemetry must never change the integrity outcome.
        }
        TakyaIntegritySignals.Sink sink = null;
        if (callback != null) {
            final Callback host = callback;
            sink =
                    new TakyaIntegritySignals.Sink() {
                        @Override
                        public void onResult(TakyaIntegrityResult delivered) {
                            host.onResult(delivered);
                        }
                    };
        }
        if (policy == TakyaIntegrityPolicy.FAIL_FAST && result != null && !result.valid) {
            try {
                TakyaTelemetry.flushBestEffort(context, 800);
            } catch (Throwable ignored) {
                // fail_fast still aborts.
            }
        }
        TakyaIntegritySignals.applyPolicy(policy, result, sink);
        return result;
    }

    private static TakyaIntegrityResult evaluate(Context context, TakyaIntegrityConfig config) {
        List<String> findings = new ArrayList<String>();

        boolean nativeAvailable = TakyaNativeBridge.isAvailable();
        boolean signatureMatches = true;
        boolean dexMatches = true;
        boolean debuggable = false;
        boolean debuggerAttached = false;
        boolean nativeTracerDetected = false;
        boolean suspiciousMapsDetected = false;
        boolean libraryTamperDetected = false;
        boolean rootDetected = false;
        boolean hookingDetected = false;
        boolean emulatorDetected = false;
        boolean overlayDetected = false;
        boolean accessibilityDetected = false;
        boolean screenCaptureDetected = false;
        boolean appCloneDetected = false;
        boolean developerOptionsDetected = false;
        boolean vpnDetected = false;
        int rootSignals = 0;
        int hookingSignals = 0;
        int emulatorSignals = 0;
        int overlaySignals = 0;
        int accessibilitySignals = 0;
        int screenCaptureSignals = 0;
        int appCloneSignals = 0;
        int developerOptionsSignals = 0;
        int vpnSignals = 0;

        if (config == null) {
            findings.add("integrity settings are not pinned in the DEX (takya protect --integrity)");
            return new TakyaIntegrityResult(
                    false,
                    false,
                    false,
                    isDebuggable(context),
                    Debug.isDebuggerConnected(),
                    false,
                    false,
                    nativeAvailable,
                    findings);
        }

        if (config.checkSignature) {
            signatureMatches = verifySignature(context, config.expectedCertSha256, findings);
        }
        if (config.checkDex) {
            TakyaIntegrityManifest manifest = loadManifest(context, findings);
            dexMatches = manifest != null && verifyDexHashes(context, manifest, findings);
        }
        if (config.checkDebug) {
            debuggable = isDebuggable(context);
            debuggerAttached = Debug.isDebuggerConnected() || Debug.waitingForDebugger();
            if (debuggable) {
                findings.add("application is FLAG_DEBUGGABLE");
            }
            if (debuggerAttached) {
                findings.add("debugger is attached");
            }
            if (config.enableJni && nativeAvailable) {
                nativeTracerDetected = TakyaNativeBridge.isBeingTraced();
                suspiciousMapsDetected = TakyaNativeBridge.detectSuspiciousMaps();
                libraryTamperDetected = TakyaNativeBridge.detectLibraryTamper();
                if (nativeTracerDetected) {
                    findings.add("native TracerPid indicates a tracer is attached");
                }
                if (suspiciousMapsDetected) {
                    findings.add("native /proc/self/maps contains a known instrumentation artifact");
                }
                if (libraryTamperDetected) {
                    findings.add("native libtakya_runtime_jni mapping or prologue looks tampered");
                }
            } else if (config.enableJni) {
                findings.add("libtakya_runtime_jni.so is not packaged for this ABI; native checks skipped");
            }
        }

        if (config.checkRoot) {
            Signal root = collectRoot(config.enableJni && nativeAvailable);
            rootSignals = root.bits;
            rootDetected = root.bits != 0;
            TakyaIntegritySignals.appendRootFindings(root.bits, root.detail, findings);
        }
        if (config.checkHooking) {
            Signal hook = collectHooking(config.enableJni && nativeAvailable);
            hookingSignals = hook.bits;
            hookingDetected = hook.bits != 0;
            TakyaIntegritySignals.appendHookingFindings(hook.bits, hook.detail, findings);
        }
        if (config.checkEmulator) {
            Signal emu = collectEmulator(config.enableJni && nativeAvailable);
            emulatorSignals = emu.bits;
            emulatorDetected = emu.bits != 0;
            TakyaIntegritySignals.appendEmulatorFindings(emu.bits, emu.detail, findings);
        }
        if (config.checkOverlay) {
            Signal overlay = collectOverlay();
            overlaySignals = overlay.bits;
            overlayDetected = overlay.bits != 0;
            TakyaScreenSignals.appendOverlayFindings(overlay.bits, overlay.detail, findings);
        }
        if (config.checkAccessibility) {
            Signal a11y = collectAccessibility(context, config.accessibilityAllowlist);
            accessibilitySignals = a11y.bits;
            accessibilityDetected = a11y.bits != 0;
            TakyaScreenSignals.appendAccessibilityFindings(a11y.bits, a11y.detail, findings);
        }
        if (config.checkScreenCapture) {
            Signal capture = collectScreenCapture(context);
            screenCaptureSignals = capture.bits;
            screenCaptureDetected = capture.bits != 0;
            TakyaScreenSignals.appendScreenCaptureFindings(capture.bits, capture.detail, findings);
        }
        if (config.checkAppClone) {
            Signal clone = collectAppClone(context);
            appCloneSignals = clone.bits;
            appCloneDetected = clone.bits != 0;
            TakyaScreenSignals.appendCloneFindings(clone.bits, clone.detail, findings);
        }
        if (config.checkDeveloperOptions) {
            Signal dev = collectDeveloperOptions(context);
            developerOptionsSignals = dev.bits;
            developerOptionsDetected = dev.bits != 0;
            TakyaScreenSignals.appendDeveloperFindings(dev.bits, dev.detail, findings);
        }
        if (config.checkVpn) {
            Signal vpn = collectVpn(context);
            vpnSignals = vpn.bits;
            vpnDetected = vpn.bits != 0;
            TakyaScreenSignals.appendVpnFindings(vpn.bits, vpn.detail, findings);
        }

        boolean debugClean = !config.checkDebug || (!debuggable && !debuggerAttached
                && !nativeTracerDetected && !suspiciousMapsDetected && !libraryTamperDetected);
        boolean environmentClean = (!config.checkRoot || !rootDetected)
                && (!config.checkHooking || !hookingDetected)
                && (!config.checkEmulator || !emulatorDetected);
        boolean screenClean = (!config.checkOverlay || !overlayDetected)
                && (!config.checkAccessibility || !accessibilityDetected)
                && (!config.checkScreenCapture || !screenCaptureDetected)
                && (!config.checkAppClone || !appCloneDetected)
                && (!config.checkDeveloperOptions || !developerOptionsDetected)
                && (!config.checkVpn || !vpnDetected);
        boolean valid = signatureMatches && dexMatches && debugClean && environmentClean && screenClean;
        return new TakyaIntegrityResult(
                valid,
                signatureMatches,
                dexMatches,
                debuggable,
                debuggerAttached,
                nativeTracerDetected,
                suspiciousMapsDetected,
                nativeAvailable,
                rootDetected,
                hookingDetected,
                emulatorDetected,
                overlayDetected,
                accessibilityDetected,
                screenCaptureDetected,
                appCloneDetected,
                developerOptionsDetected,
                vpnDetected,
                rootSignals,
                hookingSignals,
                emulatorSignals,
                overlaySignals,
                accessibilitySignals,
                screenCaptureSignals,
                appCloneSignals,
                developerOptionsSignals,
                vpnSignals,
                findings);
    }

    private static final class Signal {
        final int bits;
        final String detail;

        Signal(int bits, String detail) {
            this.bits = bits;
            this.detail = detail == null ? "" : detail;
        }
    }

    private static Signal collectRoot(boolean nativeReady) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= javaRootBits(detail);
            if (nativeReady) {
                int nativeBits = TakyaNativeBridge.detectRoot();
                bits |= nativeBits;
                appendDetail(detail, TakyaNativeBridge.detectRootDetail());
            }
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static Signal collectHooking(boolean nativeReady) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= javaHookingBits(detail);
            if (nativeReady) {
                bits |= TakyaNativeBridge.detectHooking();
                appendDetail(detail, TakyaNativeBridge.detectHookingDetail());
            }
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static Signal collectEmulator(boolean nativeReady) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= javaEmulatorBits(detail);
            if (nativeReady) {
                bits |= TakyaNativeBridge.detectEmulator();
                appendDetail(detail, TakyaNativeBridge.detectEmulatorDetail());
            }
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static int javaRootBits(StringBuilder detail) {
        int bits = 0;
        for (int i = 0; i < TakyaIntegritySignals.SU_PATHS.length; i++) {
            if (fileExists(TakyaIntegritySignals.SU_PATHS[i])) {
                bits |= TakyaIntegritySignals.ROOT_SU_PATH;
                appendDetail(detail, "su_path:" + TakyaIntegritySignals.SU_PATHS[i]);
            }
        }
        for (int i = 0; i < TakyaIntegritySignals.MAGISK_KSU_PATHS.length; i++) {
            if (fileExists(TakyaIntegritySignals.MAGISK_KSU_PATHS[i])) {
                bits |= TakyaIntegritySignals.ROOT_MAGISK_KSU;
                appendDetail(detail, "root_path:" + TakyaIntegritySignals.MAGISK_KSU_PATHS[i]);
            }
        }
        String mounts = readFile("/proc/self/mounts");
        if (mounts != null) {
            String lower = mounts.toLowerCase();
            if (lower.contains("magisk") || lower.contains("ksu")) {
                bits |= TakyaIntegritySignals.ROOT_MOUNTS;
                appendDetail(detail, "mounts:magisk_or_ksu");
            } else if (lower.contains("overlay") && lower.contains(" /system")) {
                bits |= TakyaIntegritySignals.ROOT_MOUNTS;
                appendDetail(detail, "mounts:overlay_system");
            }
        }
        if (TakyaIntegritySignals.tagsLookRooted(Build.TAGS)) {
            bits |= TakyaIntegritySignals.ROOT_PROPS;
            appendDetail(detail, "prop:Build.TAGS=test-keys");
        }
        if ("1".equals(systemProperty("ro.debuggable"))) {
            bits |= TakyaIntegritySignals.ROOT_PROPS;
            appendDetail(detail, "prop:ro.debuggable=1");
        }
        if ("0".equals(systemProperty("ro.secure"))) {
            bits |= TakyaIntegritySignals.ROOT_PROPS;
            appendDetail(detail, "prop:ro.secure=0");
        }
        String boot = systemProperty("ro.boot.verifiedbootstate");
        if (boot != null) {
            String lower = boot.toLowerCase();
            if ("orange".equals(lower) || "yellow".equals(lower)) {
                bits |= TakyaIntegritySignals.ROOT_PROPS;
                appendDetail(detail, "prop:ro.boot.verifiedbootstate=" + lower);
            }
        }
        return bits;
    }

    private static int javaHookingBits(StringBuilder detail) {
        int bits = 0;
        String maps = readFile("/proc/self/maps");
        String marker = TakyaIntegritySignals.firstMapMarker(maps);
        if (marker != null) {
            bits |= TakyaIntegritySignals.HOOK_MAPS;
            appendDetail(detail, "maps:" + marker);
        }
        int tracer = TakyaIntegritySignals.parseTracerPid(readFile("/proc/self/status"));
        if (tracer > 0) {
            bits |= TakyaIntegritySignals.HOOK_TRACER;
            appendDetail(detail, "tracer_pid:" + tracer);
        }
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
            bits |= TakyaIntegritySignals.HOOK_TRACER;
            appendDetail(detail, "debugger_connected");
        }
        for (int i = 0; i < TakyaIntegritySignals.HOOK_CLASS_NAMES.length; i++) {
            try {
                Class.forName(TakyaIntegritySignals.HOOK_CLASS_NAMES[i]);
                bits |= TakyaIntegritySignals.HOOK_MAPS;
                appendDetail(detail, "class:" + TakyaIntegritySignals.HOOK_CLASS_NAMES[i]);
            } catch (Throwable ignored) {
                // Class is absent on a clean runtime.
            }
        }
        try {
            throw new Exception("takya-hook-probe");
        } catch (Exception probe) {
            StackTraceElement[] stack = probe.getStackTrace();
            StringBuilder frames = new StringBuilder();
            if (stack != null) {
                for (int i = 0; i < stack.length; i++) {
                    frames.append(stack[i].getClassName()).append('\n');
                }
            }
            if (TakyaIntegritySignals.stackLooksHooked(frames.toString())) {
                bits |= TakyaIntegritySignals.HOOK_MAPS;
                appendDetail(detail, "stack:xposed_or_frida");
            }
        }
        try {
            ClassLoader loader = TakyaIntegrity.class.getClassLoader();
            if (loader != null) {
                String name = loader.getClass().getName();
                if (TakyaIntegritySignals.stackLooksHooked(name)) {
                    bits |= TakyaIntegritySignals.HOOK_MAPS;
                    appendDetail(detail, "classloader:" + name);
                }
            }
        } catch (Throwable ignored) {
            // Ignore class-loader inspection failures.
        }
        return bits;
    }

    private static Signal collectOverlay() {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= TakyaScreenSignals.overlayBitsFromFlags(TakyaScreenGuard.lastTouchFlags());
            if (bits != 0) {
                appendDetail(detail, "touch:obscured");
            }
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static Signal collectAccessibility(Context context, String[] extraAllowlist) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= accessibilityBits(context, extraAllowlist, detail);
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static Signal collectScreenCapture(Context context) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            if (TakyaScreenGuard.screenCaptured()) {
                bits |= TakyaScreenSignals.CAPTURE_CALLBACK;
                appendDetail(detail, "callback:screen_captured");
            }
            bits |= displayCaptureBits(context, detail);
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static Signal collectAppClone(Context context) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= cloneBits(context, detail);
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static Signal collectDeveloperOptions(Context context) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= developerBits(context, detail);
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static Signal collectVpn(Context context) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= vpnBits(context, detail);
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static int accessibilityBits(Context context, String[] extraAllowlist, StringBuilder detail) {
        int bits = 0;
        PackageManager pm = context.getPackageManager();
        try {
            AccessibilityManager manager =
                    (AccessibilityManager) context.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (manager != null) {
                List<AccessibilityServiceInfo> enabled =
                        manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
                if (enabled != null) {
                    for (int i = 0; i < enabled.size(); i++) {
                        bits |= flagAccessibilityService(pm, enabled.get(i), extraAllowlist, detail);
                    }
                }
            }
        } catch (Throwable ignored) {
            // Fall through to Settings.Secure.
        }
        try {
            String setting =
                    Settings.Secure.getString(
                            context.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            String[] packages = TakyaScreenSignals.packagesFromEnabledServices(setting);
            for (int i = 0; i < packages.length; i++) {
                bits |= flagAccessibilityPackage(pm, packages[i], extraAllowlist, false, detail);
            }
        } catch (Throwable ignored) {
            // Settings may be unavailable.
        }
        return bits;
    }

    private static int flagAccessibilityService(
            PackageManager pm,
            AccessibilityServiceInfo info,
            String[] extraAllowlist,
            StringBuilder detail) {
        if (info == null || info.getResolveInfo() == null || info.getResolveInfo().serviceInfo == null) {
            return 0;
        }
        String pkg = info.getResolveInfo().serviceInfo.packageName;
        boolean tool = false;
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                tool = info.isAccessibilityTool();
            } catch (Throwable ignored) {
                tool = false;
            }
        }
        return flagAccessibilityPackage(pm, pkg, extraAllowlist, tool, detail);
    }

    private static int flagAccessibilityPackage(
            PackageManager pm,
            String pkg,
            String[] extraAllowlist,
            boolean accessibilityTool,
            StringBuilder detail) {
        if (pkg == null || pkg.isEmpty()) {
            return 0;
        }
        if (TakyaScreenSignals.packageAllowlisted(pkg, extraAllowlist)) {
            return 0;
        }
        try {
            ApplicationInfo app = pm.getApplicationInfo(pkg, 0);
            if (app != null && (app.flags & ApplicationInfo.FLAG_SYSTEM) != 0) {
                return 0;
            }
        } catch (Throwable ignored) {
            // Package visibility can hide the app; still flag the enabled service id.
        }
        int bits = TakyaScreenSignals.A11Y_UNTRUSTED;
        appendDetail(detail, "a11y:" + pkg);
        if (Build.VERSION.SDK_INT >= 31 && !accessibilityTool) {
            bits |= TakyaScreenSignals.A11Y_NOT_TOOL;
            appendDetail(detail, "not_tool:" + pkg);
        }
        return bits;
    }

    private static int displayCaptureBits(Context context, StringBuilder detail) {
        int bits = 0;
        try {
            DisplayManager displays = (DisplayManager) context.getSystemService(Context.DISPLAY_SERVICE);
            if (displays == null) {
                return 0;
            }
            Display[] all = displays.getDisplays();
            if (all == null) {
                return 0;
            }
            for (int i = 0; i < all.length; i++) {
                Display display = all[i];
                if (display == null) {
                    continue;
                }
                if (TakyaScreenSignals.displayLooksCaptured(
                        display.getDisplayId(),
                        Display.DEFAULT_DISPLAY,
                        display.getFlags(),
                        display.getName())) {
                    bits |= TakyaScreenSignals.CAPTURE_DISPLAY;
                    appendDetail(detail, "display:" + display.getDisplayId());
                }
            }
        } catch (Throwable ignored) {
            return bits;
        }
        return bits;
    }

    private static int cloneBits(Context context, StringBuilder detail) {
        int bits = 0;
        ApplicationInfo info = context.getApplicationInfo();
        String dataDir = info != null ? info.dataDir : null;
        String pkg = context.getPackageName();
        int uid = Process.myUid();
        if (TakyaScreenSignals.dataDirLooksCloned(dataDir, pkg, uid)) {
            bits |= TakyaScreenSignals.CLONE_DATADIR;
            appendDetail(detail, "datadir:" + dataDir);
        }
        Integer pathUser = TakyaScreenSignals.userIdFromDataDir(dataDir);
        if (pathUser != null && pathUser.intValue() != TakyaScreenSignals.userIdFromUid(uid)) {
            bits |= TakyaScreenSignals.CLONE_UID;
            appendDetail(detail, "uid_user_mismatch");
        }
        String maps = readFile("/proc/self/maps");
        String marker = TakyaScreenSignals.firstCloneMapMarker(maps);
        if (marker != null) {
            bits |= TakyaScreenSignals.CLONE_MAPS;
            appendDetail(detail, "maps:" + marker);
        }
        PackageManager pm = context.getPackageManager();
        for (int i = 0; i < TakyaScreenSignals.KNOWN_CLONER_PACKAGES.length; i++) {
            String cloner = TakyaScreenSignals.KNOWN_CLONER_PACKAGES[i];
            try {
                pm.getPackageInfo(cloner, 0);
                bits |= TakyaScreenSignals.CLONE_PACKAGE;
                appendDetail(detail, "pkg:" + cloner);
            } catch (Throwable ignored) {
                // Not installed or not visible without <queries>; QUERY_ALL_PACKAGES is not used.
            }
        }
        return bits;
    }

    private static int developerBits(Context context, StringBuilder detail) {
        int bits = 0;
        try {
            if (Settings.Global.getInt(context.getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0)
                    != 0) {
                bits |= TakyaScreenSignals.DEV_OPTIONS;
                appendDetail(detail, "development_settings");
            }
        } catch (Throwable ignored) {
            // ignore
        }
        try {
            if (Settings.Global.getInt(context.getContentResolver(), Settings.Global.ADB_ENABLED, 0) != 0) {
                bits |= TakyaScreenSignals.DEV_ADB;
                appendDetail(detail, "adb_enabled");
            }
        } catch (Throwable ignored) {
            // ignore
        }
        return bits;
    }

    private static int vpnBits(Context context, StringBuilder detail) {
        int bits = 0;
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null && Build.VERSION.SDK_INT >= 23) {
                Network[] networks = cm.getAllNetworks();
                if (networks != null) {
                    for (int i = 0; i < networks.length; i++) {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(networks[i]);
                        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            bits |= TakyaScreenSignals.VPN_TRANSPORT;
                            appendDetail(detail, "transport_vpn");
                            break;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // ignore
        }
        try {
            java.util.Enumeration<java.net.NetworkInterface> ifaces =
                    java.net.NetworkInterface.getNetworkInterfaces();
            if (ifaces != null) {
                while (ifaces.hasMoreElements()) {
                    java.net.NetworkInterface iface = ifaces.nextElement();
                    if (iface != null
                            && iface.isUp()
                            && TakyaScreenSignals.vpnInterfaceName(iface.getName())) {
                        bits |= TakyaScreenSignals.VPN_IFACE;
                        appendDetail(detail, "iface:" + iface.getName());
                        break;
                    }
                }
            }
        } catch (Throwable ignored) {
            // ignore
        }
        return bits;
    }

    private static int javaEmulatorBits(StringBuilder detail) {
        int bits = 0;
        if (TakyaIntegritySignals.fingerprintLooksEmulator(
                Build.FINGERPRINT, Build.MODEL, Build.HARDWARE)) {
            bits |= TakyaIntegritySignals.EMU_PROPS;
            appendDetail(detail, "build:fingerprint_or_model");
        }
        if (TakyaIntegritySignals.tokenHit(Build.PRODUCT) || TakyaIntegritySignals.tokenHit(Build.DEVICE)) {
            bits |= TakyaIntegritySignals.EMU_PROPS;
            appendDetail(detail, "build:product_or_device");
        }
        if ("1".equals(systemProperty("ro.kernel.qemu"))) {
            bits |= TakyaIntegritySignals.EMU_PROPS;
            appendDetail(detail, "prop:ro.kernel.qemu=1");
        }
        if (fileExists("/dev/qemu_pipe") || fileExists("/dev/goldfish_pipe")) {
            bits |= TakyaIntegritySignals.EMU_DEVICES;
            appendDetail(detail, "dev:qemu_or_goldfish_pipe");
        }
        return bits;
    }

    private static void appendDetail(StringBuilder detail, String piece) {
        if (piece == null || piece.isEmpty()) {
            return;
        }
        if (detail.length() > 0) {
            detail.append(',');
        }
        detail.append(piece);
    }

    private static boolean fileExists(String path) {
        try {
            return new java.io.File(path).exists();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String readFile(String path) {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream(path);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Exception ignored) {
                    // ignore
                }
            }
        }
    }

    private static String systemProperty(String key) {
        try {
            Class<?> clazz = Class.forName("android.os.SystemProperties");
            java.lang.reflect.Method get = clazz.getMethod("get", String.class);
            Object value = get.invoke(null, key);
            return value == null ? null : String.valueOf(value);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean verifySignature(Context context, String expected, List<String> findings) {
        if (expected == null || expected.isEmpty()) {
            findings.add("no certificate is pinned in the DEX");
            return false;
        }
        try {
            String actual = signingCertSha256(context);
            if (actual == null) {
                findings.add("unable to read the APK signing certificate");
                return false;
            }
            boolean matches = TakyaNativeBridge.constantTimeEqualsHexJava(actual, expected);
            if (!matches) {
                findings.add("APK signing certificate does not match expectedCertSha256");
            }
            return matches;
        } catch (Exception e) {
            findings.add("signature verification failed: " + e.getMessage());
            return false;
        }
    }

    static String signingCertSha256(Context context) throws Exception {
        byte[] digest = signingCertSha256Bytes(context);
        return digest == null ? null : toHex(digest);
    }

    /**
     * SHA-256 of the installed app's signing certificate (DER), or {@code null}
     * when it cannot be read. This is the value pinned as
     * {@code expectedCertSha256} and the input to signature binding (ADR-011).
     */
    @SuppressWarnings("deprecation")
    static byte[] signingCertSha256Bytes(Context context) throws Exception {
        PackageManager pm = context.getPackageManager();
        String packageName = context.getPackageName();
        Signature[] signatures;
        if (Build.VERSION.SDK_INT >= 28) {
            PackageInfo info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES);
            if (info.signingInfo == null) {
                return null;
            }
            signatures = info.signingInfo.hasMultipleSigners()
                    ? info.signingInfo.getApkContentsSigners()
                    : info.signingInfo.getSigningCertificateHistory();
        } else {
            PackageInfo info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES);
            signatures = info.signatures;
        }
        if (signatures == null || signatures.length == 0) {
            return null;
        }
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(signatures[0].toByteArray());
    }

    private static boolean verifyDexHashes(
            Context context, TakyaIntegrityManifest manifest, List<String> findings) {
        String sourceDir = context.getApplicationInfo().sourceDir;
        if (sourceDir == null) {
            findings.add("application sourceDir is unavailable");
            return false;
        }
        List<String> apkPaths =
                TakyaIntegrityManifest.apkPathsForDexCheck(
                        sourceDir, context.getApplicationInfo().splitSourceDirs);
        try {
            boolean matches = true;
            List<String> installedHashes = new ArrayList<String>();
            List<String> installedNames = new ArrayList<String>();
            for (int p = 0; p < apkPaths.size(); p++) {
                ZipFile zip = null;
                try {
                    zip = new ZipFile(apkPaths.get(p));
                    Enumeration<? extends ZipEntry> entries = zip.entries();
                    while (entries.hasMoreElements()) {
                        ZipEntry entry = entries.nextElement();
                        String name = entry.getName();
                        if (!TakyaIntegrityManifest.isRootClassesDex(name)) {
                            continue;
                        }
                        installedNames.add(name);
                        installedHashes.add(sha256Of(zip.getInputStream(entry)));
                    }
                } finally {
                    if (zip != null) {
                        try {
                            zip.close();
                        } catch (Exception ignored) {
                            // ignore
                        }
                    }
                }
            }
            for (int i = 0; i < manifest.dexNames.size(); i++) {
                String listed = manifest.dexNames.get(i);
                String apkName = TakyaIntegrityManifest.apkDexName(listed);
                String expected = manifest.dexHashes.get(i);
                boolean found = false;
                for (int h = 0; h < installedHashes.size(); h++) {
                    if (TakyaNativeBridge.constantTimeEqualsHexJava(installedHashes.get(h), expected)) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    findings.add("installed APK/splits are missing or altered " + apkName);
                    matches = false;
                }
            }
            for (int h = 0; h < installedHashes.size(); h++) {
                boolean listed = false;
                for (int i = 0; i < manifest.dexHashes.size(); i++) {
                    if (TakyaNativeBridge.constantTimeEqualsHexJava(
                            installedHashes.get(h), manifest.dexHashes.get(i))) {
                        listed = true;
                        break;
                    }
                }
                if (!listed) {
                    findings.add("installed APK contains extra DEX " + installedNames.get(h));
                    matches = false;
                }
            }
            return matches;
        } catch (Exception e) {
            findings.add("DEX verification failed: " + e.getMessage());
            return false;
        }
    }

    private static boolean isDebuggable(Context context) {
        return (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    private static TakyaIntegrityManifest loadManifest(Context context, List<String> findings) {
        InputStream in = null;
        try {
            in = context.getAssets().open("takya-integrity.json");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return TakyaIntegrityManifest.parse(new String(out.toByteArray(), StandardCharsets.UTF_8));
        } catch (Exception e) {
            findings.add("unable to read takya-integrity.json: " + e.getMessage());
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Exception ignored) {
                    // ignore
                }
            }
        }
    }

    private static String sha256Of(InputStream in) throws Exception {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) >= 0) {
                digest.update(buf, 0, n);
            }
            return toHex(digest.digest());
        } finally {
            in.close();
        }
    }

    static String toHex(byte[] bytes) {
        char[] hex = new char[bytes.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            hex[i * 2] = digits[v >>> 4];
            hex[i * 2 + 1] = digits[v & 0x0f];
        }
        return new String(hex);
    }
}
