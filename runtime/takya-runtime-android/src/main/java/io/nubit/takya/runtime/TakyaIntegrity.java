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

    /**
     * Runs the pinned checks on the calling thread and applies the pinned policy. It opens no
     * connection on that thread. The first call of the process reads the installed APKs and
     * hashes every {@code classes*.dex}; later calls reuse those hashes.
     */
    public static TakyaIntegrityResult check(Context context) {
        return check(context, null);
    }

    /**
     * Distributed integrity probe injected by {@code takya protect}. {@code token}
     * selects a fragment kind and index so each call-site checks a different
     * slice of the signature, DEX hash or pin. Host / missing-pin environments
     * return without reacting.
     *
     * <p>A fragment that does not match follows the pinned policy. Under
     * {@code fail_fast} the {@link TakyaIntegrityException} reaches the method that
     * carries the probe. Under {@code report_only} and {@code callback} a probe has
     * nobody to call: the finding goes to telemetry, once per process.
     *
     * <p>The fragments are read from the same places as {@link #check}, so a probe
     * cannot fail on an app that {@code check} accepts.
     */
    public static void probe(int token) {
        ProbeInputs inputs;
        int kind = token & 3;
        boolean ok;
        try {
            inputs = probeInputs();
            if (inputs == null) {
                return;
            }
            ok = probeFragmentMatches(inputs, kind, (token >>> 2) & 31);
        } catch (Throwable ignored) {
            // A probe must not crash a hot path because a fragment could not be read.
            return;
        }
        if (!ok) {
            // Outside the catch above: under fail_fast the exception has to leave the probe.
            reactToProbeMismatch(inputs, kind);
        }
    }

    private static boolean probeFragmentMatches(ProbeInputs inputs, int kind, int index) {
        TakyaIntegrityConfig config = inputs.config;
        if (kind == 0
                && config.checkSignature
                && config.expectedCertSha256 != null
                && !config.expectedCertSha256.isEmpty()) {
            byte[] actual = inputs.cert();
            byte[] expected = inputs.expectedCert();
            return actual != null
                    && expected != null
                    && index < actual.length
                    && index < expected.length
                    && actual[index] == expected[index];
        }
        if (kind == 1 && config.checkDex) {
            byte[] digest = cachedDexDigest(inputs.context);
            byte[][] listed = inputs.dexHashes();
            if (digest == null || listed == null || listed.length == 0) {
                return false;
            }
            // check() accepts an installed DEX whose hash is any of the listed ones.
            for (int i = 0; i < listed.length; i++) {
                byte[] expected = listed[i];
                if (expected != null
                        && digest[index % digest.length] == expected[index % expected.length]) {
                    return true;
                }
            }
            return false;
        }
        if (kind == 2) {
            byte[] pin = TakyaIntegrityPin.CONFIG;
            return pin != null && pin.length >= 38 && pin[index % 4] == "TKI1".charAt(index % 4);
        }
        return true;
    }

    private static void reactToProbeMismatch(ProbeInputs inputs, int kind) {
        TakyaIntegrityPolicy policy = TakyaIntegrityConfig.policyOf(inputs.config);
        if (policy != TakyaIntegrityPolicy.FAIL_FAST) {
            // Nothing stops the app here, so the probes of a hot path would repeat the full check
            // on every call. Once is enough for the telemetry.
            if (probeReported) {
                return;
            }
            probeReported = true;
        }
        TakyaIntegrityResult full;
        try {
            full = check(inputs.context);
        } catch (TakyaIntegrityException abort) {
            throw abort;
        } catch (Throwable ignored) {
            return;
        }
        if (full == null || !full.valid) {
            // check() has reported it under the pinned policy.
            return;
        }
        // The fragment does not match and the full check says the app is fine: the policy is
        // applied all the same, so that a patched check() is not the only gate.
        TakyaIntegrityResult fragment =
                new TakyaIntegrityResult(
                        false,
                        false,
                        kind != 1,
                        false,
                        false,
                        false,
                        false,
                        TakyaNativeBridge.isAvailable(),
                        java.util.Collections.singletonList("distributed integrity probe mismatch"));
        try {
            TakyaTelemetry.observe(inputs.context, inputs.config, fragment);
            if (policy == TakyaIntegrityPolicy.FAIL_FAST) {
                TakyaTelemetry.flushBestEffort(inputs.context, 800);
            }
        } catch (Throwable ignored) {
            // Telemetry must never change the integrity outcome.
        }
        TakyaIntegritySignals.applyPolicy(policy, fragment, null);
    }

    /**
     * Distributed integrity probe whose token carries the byte the build expects. {@link #probe}
     * compares the app with what the pin says, so an app repackaged with another pin (another
     * certificate, the signature check off, a softer policy) passes it. Here the expected byte
     * is in the call, and each call has to be found and patched. {@code takya protect} writes
     * these calls when it installs the pin in the same run.
     *
     * <p>Token, low bit first: {@code expected:8 | index:6 | source:1 | policy:2}; the bits
     * above carry nothing. Source 1 compares byte {@code index} of the pin, source 0 byte
     * {@code index} of the SHA-256 of the signing certificate, read as in {@link #check}.
     *
     * <p>A byte that does not match follows the policy of the build, which the token carries:
     * the pinned one may be what was changed. Otherwise it reacts as {@link #probe} does. A
     * certificate that cannot be read is no finding here; {@link #check} reports it.
     */
    public static void probeExpected(int token) {
        boolean ok;
        try {
            ok =
                    TakyaIntegritySignals.expectedProbeHolds(
                            token,
                            TakyaIntegrityPin.CONFIG,
                            TakyaIntegritySignals.expectedProbeReadsPin(token)
                                    ? null
                                    : expectedProbeCert());
        } catch (Throwable ignored) {
            // As in probe(): a byte that could not be read must not crash the method.
            return;
        }
        if (!ok) {
            // Outside the catch above: under fail_fast the exception has to leave the probe.
            reactToExpectedMismatch(token);
        }
    }

    private static volatile byte[] expectedProbeCert;

    /** Not through ProbeInputs: that needs a pin that parses, and this must work without one. */
    private static byte[] expectedProbeCert() throws Exception {
        byte[] hit = expectedProbeCert;
        if (hit == null) {
            Context context = currentApplication();
            if (context == null) {
                return null;
            }
            hit = signingCertSha256Bytes(context);
            expectedProbeCert = hit;
        }
        return hit;
    }

    private static void reactToExpectedMismatch(int token) {
        TakyaIntegrityConfig config = null;
        Context context = null;
        try {
            config = TakyaIntegrityConfig.parse(TakyaIntegrityPin.CONFIG);
            context = currentApplication();
        } catch (Throwable ignored) {
            // A pin that does not parse leaves both unset: they are only for the telemetry.
        }
        TakyaIntegrityPolicy policy = TakyaIntegritySignals.expectedProbePolicy(token);
        if (policy != TakyaIntegrityPolicy.FAIL_FAST) {
            if (probeReported) {
                return;
            }
            probeReported = true;
        }
        boolean fromPin = TakyaIntegritySignals.expectedProbeReadsPin(token);
        // A pin that is not the one of the build means a DEX that is not the one of the build.
        TakyaIntegrityResult fragment =
                new TakyaIntegrityResult(
                        false,
                        fromPin,
                        !fromPin,
                        false,
                        false,
                        false,
                        false,
                        TakyaNativeBridge.isAvailable(),
                        java.util.Collections.singletonList(
                                fromPin
                                        ? "distributed integrity probe mismatch: pinned settings"
                                        : "distributed integrity probe mismatch: signing"
                                                + " certificate"));
        if (config != null && context != null) {
            try {
                TakyaTelemetry.observe(context, config, fragment);
                if (policy == TakyaIntegrityPolicy.FAIL_FAST) {
                    TakyaTelemetry.flushBestEffort(context, 800);
                }
            } catch (Throwable ignored) {
                // Telemetry must never change the integrity outcome.
            }
        }
        TakyaIntegritySignals.applyPolicy(policy, fragment, null);
    }

    /**
     * What the probes compare against. Read once: a probe sits at the entry of app methods, and
     * parsing the pin, asking PackageManager and opening an asset on each call would be paid by
     * the app. Nothing that could not be read is kept, so the next probe tries again.
     */
    private static final class ProbeInputs {
        final TakyaIntegrityConfig config;
        final Context context;
        private volatile byte[] cert;
        private volatile byte[] expectedCert;
        private volatile byte[][] dexHashes;

        ProbeInputs(TakyaIntegrityConfig config, Context context) {
            this.config = config;
            this.context = context;
        }

        /** The certificate digest that {@link #verifySignature} compares. */
        byte[] cert() {
            byte[] hit = cert;
            if (hit == null) {
                try {
                    hit = signingCertSha256Bytes(context);
                } catch (Exception e) {
                    return null;
                }
                cert = hit;
            }
            return hit;
        }

        byte[] expectedCert() {
            byte[] hit = expectedCert;
            if (hit == null) {
                hit = hexToBytes(config.expectedCertSha256);
                expectedCert = hit;
            }
            return hit;
        }

        byte[][] dexHashes() {
            byte[][] hit = dexHashes;
            if (hit == null) {
                TakyaIntegrityManifest manifest = loadManifest(context, new ArrayList<String>());
                if (manifest == null || manifest.dexHashes.isEmpty()) {
                    return null;
                }
                hit = new byte[manifest.dexHashes.size()][];
                for (int i = 0; i < hit.length; i++) {
                    hit[i] = hexToBytes(manifest.dexHashes.get(i));
                }
                dexHashes = hit;
            }
            return hit;
        }
    }

    private static volatile ProbeInputs probeInputs;
    private static volatile boolean probeReported;

    private static ProbeInputs probeInputs() {
        ProbeInputs hit = probeInputs;
        if (hit != null) {
            return hit;
        }
        TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(TakyaIntegrityPin.CONFIG);
        if (config == null) {
            return null;
        }
        Context context = currentApplication();
        if (context == null) {
            return null;
        }
        hit = new ProbeInputs(config, context);
        probeInputs = hit;
        return hit;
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
        boolean rootHidingDetected = false;
        boolean malwareDetected = false;
        int rootSignals = 0;
        int hookingSignals = 0;
        int emulatorSignals = 0;
        int overlaySignals = 0;
        int accessibilitySignals = 0;
        int screenCaptureSignals = 0;
        int appCloneSignals = 0;
        int developerOptionsSignals = 0;
        int vpnSignals = 0;
        int rootHidingSignals = 0;
        int rootHidingScore = 0;
        int malwareSignals = 0;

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
        if (config.checkRootHiding) {
            HideSignal hiding = collectRootHiding(context, config.enableJni && nativeAvailable, config.rootHidingThreshold);
            rootHidingSignals = hiding.bits;
            rootHidingScore = hiding.score;
            rootHidingDetected = hiding.detected;
            if (rootHidingDetected) {
                TakyaRootHidingSignals.appendFindings(hiding.bits, hiding.score, hiding.detail, findings);
            }
        }
        if (config.checkMalware) {
            Signal malware = collectMalware(context, config);
            malwareSignals = malware.bits;
            malwareDetected = malware.bits != 0;
            TakyaMalwareSignals.appendFindings(malware.bits, malware.detail, findings);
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
        boolean hidingClean = (!config.checkRootHiding || !rootHidingDetected)
                && (!config.checkMalware || !malwareDetected);
        boolean valid = signatureMatches && dexMatches && debugClean && environmentClean && screenClean && hidingClean;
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
                rootHidingDetected,
                malwareDetected,
                rootSignals,
                hookingSignals,
                emulatorSignals,
                overlaySignals,
                accessibilitySignals,
                screenCaptureSignals,
                appCloneSignals,
                developerOptionsSignals,
                vpnSignals,
                rootHidingSignals,
                rootHidingScore,
                malwareSignals,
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

    private static final class HideSignal {
        final int bits;
        final int score;
        final boolean detected;
        final String detail;

        HideSignal(int bits, int score, boolean detected, String detail) {
            this.bits = bits;
            this.score = score;
            this.detected = detected;
            this.detail = detail == null ? "" : detail;
        }
    }

    private static HideSignal collectRootHiding(Context context, boolean nativeReady, int threshold) {
        int bits = 0;
        int score = 0;
        StringBuilder detail = new StringBuilder();
        try {
            if (nativeReady) {
                bits |= TakyaNativeBridge.detectRootHiding();
                score += TakyaNativeBridge.detectRootHidingScore();
                appendDetail(detail, TakyaNativeBridge.detectRootHidingDetail());
            } else {
                bits |= javaRootHidingBits(detail);
                if ((bits & TakyaRootHidingSignals.HIDE_OVERLAY) != 0) {
                    score += 30;
                }
                if ((bits & TakyaRootHidingSignals.HIDE_MAPS) != 0) {
                    score += 45;
                }
            }
            PackageManager pm = context.getPackageManager();
            for (int i = 0; i < TakyaRootHidingSignals.ROOT_MANAGER_PACKAGES.length; i++) {
                String pkg = TakyaRootHidingSignals.ROOT_MANAGER_PACKAGES[i];
                try {
                    pm.getPackageInfo(pkg, 0);
                    bits |= TakyaRootHidingSignals.HIDE_PACKAGES;
                    score += 40;
                    appendDetail(detail, "pkg:" + pkg);
                    break;
                } catch (Throwable ignored) {
                    // Not installed or not visible without <queries>.
                }
            }
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        boolean detected = TakyaRootHidingSignals.detected(score, bits, threshold);
        return new HideSignal(bits, score, detected, detail.toString());
    }

    private static int javaRootHidingBits(StringBuilder detail) {
        int bits = 0;
        String mounts = readFile("/proc/self/mountinfo");
        if (mounts != null) {
            String lower = mounts.toLowerCase();
            if (lower.contains("magisk")
                    || (lower.contains(" - overlay ") && lower.contains(" /system"))) {
                bits |= TakyaRootHidingSignals.HIDE_OVERLAY;
                appendDetail(detail, "mountinfo:overlay_or_magisk");
            }
        }
        String maps = readFile("/proc/self/maps");
        if (maps != null) {
            String lower = maps.toLowerCase();
            if (lower.contains("zygisk") || lower.contains("/data/adb/") || lower.contains("shamiko")) {
                bits |= TakyaRootHidingSignals.HIDE_MAPS;
                appendDetail(detail, "maps:hiding_marker");
            }
        }
        return bits;
    }

    private static Signal collectMalware(Context context, TakyaIntegrityConfig config) {
        int bits = 0;
        StringBuilder detail = new StringBuilder();
        try {
            bits |= malwareBits(context, config, detail);
        } catch (Throwable ignored) {
            // Heuristics must never crash report_only hosts.
        }
        return new Signal(bits, detail.toString());
    }

    private static int malwareBits(Context context, TakyaIntegrityConfig config, StringBuilder detail) {
        int bits = 0;
        byte[] listBytes = readAsset(context, "takya-malware-list.json");
        if (listBytes != null && config.malwareListSha256 != null) {
            try {
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(listBytes);
                boolean pinned = false;
                for (int i = 0; i < config.malwareListSha256.length; i++) {
                    pinned |= config.malwareListSha256[i] != 0;
                }
                if (pinned && !TakyaMalwareSignals.sha256Equals(digest, config.malwareListSha256)) {
                    bits |= TakyaMalwareSignals.MALWARE_LIST_TAMPER;
                    appendDetail(detail, "list_sha256_mismatch");
                }
            } catch (Throwable ignored) {
                // Hash failures are not a malware hit.
            }
        }
        List<String> names =
                TakyaMalwareSignals.packageNamesFromListJson(
                        listBytes == null ? "" : new String(listBytes, StandardCharsets.UTF_8));
        if (config.malwareListUrl != null && config.malwareListUrl.startsWith("https://")) {
            // Never fetched here: see TakyaRemoteList.
            String remote =
                    TakyaRemoteList.lastKnown(
                            config.malwareListUrl,
                            new java.io.File(
                                    context.getCacheDir(),
                                    "takya-malware-"
                                            + TakyaMalwareSignals.hashPackage(config.malwareListUrl)
                                                    .substring(0, 16)
                                            + ".json"),
                            System.currentTimeMillis(),
                            new TakyaRemoteList.Fetcher() {
                                @Override
                                public String fetch(String url) {
                                    return fetchHttps(url);
                                }
                            });
            if (remote != null) {
                List<String> extra = TakyaMalwareSignals.packageNamesFromListJson(remote);
                for (int i = 0; i < extra.size(); i++) {
                    if (!TakyaMalwareSignals.listContains(names, extra.get(i))) {
                        names.add(extra.get(i));
                    }
                }
            }
        }
        PackageManager pm = context.getPackageManager();
        for (int i = 0; i < names.size(); i++) {
            String pkg = names.get(i);
            if (TakyaMalwareSignals.allowlisted(pkg, config.malwareAllowlist)) {
                continue;
            }
            try {
                pm.getPackageInfo(pkg, 0);
                bits |= TakyaMalwareSignals.MALWARE_BLOCKLIST;
                appendDetail(detail, "pkg_sha256:" + TakyaMalwareSignals.hashPackage(pkg));
            } catch (Throwable ignored) {
                // Not installed or not visible. QUERY_ALL_PACKAGES is not required.
            }
        }
        bits |= heuristicMalwareBits(context, pm, config.malwareAllowlist, detail);
        return bits;
    }

    private static int heuristicMalwareBits(
            Context context, PackageManager pm, String[] allowlist, StringBuilder detail) {
        int bits = 0;
        java.util.LinkedHashSet<String> candidates = new java.util.LinkedHashSet<String>();
        try {
            AccessibilityManager manager =
                    (AccessibilityManager) context.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (manager != null) {
                List<AccessibilityServiceInfo> enabled =
                        manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
                if (enabled != null) {
                    for (int i = 0; i < enabled.size(); i++) {
                        AccessibilityServiceInfo info = enabled.get(i);
                        if (info != null
                                && info.getResolveInfo() != null
                                && info.getResolveInfo().serviceInfo != null) {
                            candidates.add(info.getResolveInfo().serviceInfo.packageName);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // Fall through.
        }
        try {
            String listeners =
                    Settings.Secure.getString(
                            context.getContentResolver(), "enabled_notification_listeners");
            if (listeners != null) {
                String[] parts = listeners.split(":");
                for (int i = 0; i < parts.length; i++) {
                    String component = parts[i];
                    int slash = component.indexOf('/');
                    candidates.add(slash > 0 ? component.substring(0, slash) : component);
                }
            }
        } catch (Throwable ignored) {
            // Settings may be unavailable.
        }
        for (String pkg : candidates) {
            if (pkg == null || pkg.isEmpty() || TakyaMalwareSignals.allowlisted(pkg, allowlist)) {
                continue;
            }
            try {
                ApplicationInfo app = pm.getApplicationInfo(pkg, 0);
                if (app != null && (app.flags & ApplicationInfo.FLAG_SYSTEM) != 0) {
                    continue;
                }
                PackageInfo info = pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS);
                boolean overlay = hasPermission(info, "android.permission.SYSTEM_ALERT_WINDOW");
                boolean sms =
                        hasPermission(info, "android.permission.RECEIVE_SMS")
                                || hasPermission(info, "android.permission.READ_SMS");
                boolean nls = hasPermission(info, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE");
                boolean a11y = true;
                if (TakyaMalwareSignals.riskyPermissionCombo(a11y, overlay, sms, nls)) {
                    bits |= TakyaMalwareSignals.MALWARE_COMBO;
                    appendDetail(detail, "combo_sha256:" + TakyaMalwareSignals.hashPackage(pkg));
                }
                String installer = installerPackage(pm, pkg);
                if (!TakyaMalwareSignals.knownStore(installer)
                        && TakyaMalwareSignals.riskyPermissionCombo(a11y, overlay, sms, nls)) {
                    bits |= TakyaMalwareSignals.MALWARE_SIDELOAD;
                    appendDetail(detail, "sideload_sha256:" + TakyaMalwareSignals.hashPackage(pkg));
                }
            } catch (Throwable ignored) {
                // Package visibility can hide the app.
            }
        }
        return bits;
    }

    private static boolean hasPermission(PackageInfo info, String permission) {
        if (info == null || info.requestedPermissions == null) {
            return false;
        }
        for (int i = 0; i < info.requestedPermissions.length; i++) {
            if (permission.equals(info.requestedPermissions[i])) {
                return true;
            }
        }
        return false;
    }

    private static String installerPackage(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                return pm.getInstallSourceInfo(pkg).getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String fetchHttps(String url) {
        java.net.HttpURLConnection connection = null;
        try {
            java.net.URL parsed = new java.net.URL(url);
            if (!"https".equalsIgnoreCase(parsed.getProtocol())) {
                return null;
            }
            connection = (java.net.HttpURLConnection) parsed.openConnection();
            connection.setConnectTimeout(2500);
            connection.setReadTimeout(2500);
            connection.setInstanceFollowRedirects(false);
            if (connection.getResponseCode() != 200) {
                return null;
            }
            InputStream in = connection.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            int total = 0;
            while ((n = in.read(buf)) >= 0) {
                total += n;
                if (total > 256_000) {
                    return null;
                }
                out.write(buf, 0, n);
            }
            in.close();
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static byte[] readAsset(Context context, String name) {
        InputStream in = null;
        try {
            in = context.getAssets().open(name);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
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
            InstalledDex installed = installedDex(apkPaths);
            List<String> installedHashes = installed.hashes;
            List<String> installedNames = installed.names;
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

    /** The {@code classes*.dex} of the installed APKs and their SHA-256, in the order found. */
    private static final class InstalledDex {
        final String key;
        final List<String> names;
        final List<String> hashes;

        InstalledDex(String key, List<String> names, List<String> hashes) {
            this.key = key;
            this.names = names;
            this.hashes = hashes;
        }
    }

    private static volatile InstalledDex installedDex;

    /**
     * Hashes the DEX of the installed APKs once per process. An app can hold tens of megabytes
     * of DEX and {@link #check} is called more than once (and by every probe that fails); the
     * installed files do not change while the process lives, and the key notices if they do.
     */
    private static InstalledDex installedDex(List<String> apkPaths) throws Exception {
        StringBuilder key = new StringBuilder();
        for (int p = 0; p < apkPaths.size(); p++) {
            java.io.File apk = new java.io.File(apkPaths.get(p));
            key.append(apkPaths.get(p))
                    .append('|')
                    .append(apk.length())
                    .append('|')
                    .append(apk.lastModified())
                    .append('\n');
        }
        InstalledDex hit = installedDex;
        if (hit != null && hit.key.equals(key.toString())) {
            return hit;
        }
        List<String> names = new ArrayList<String>();
        List<String> hashes = new ArrayList<String>();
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
                    names.add(name);
                    hashes.add(sha256Of(zip.getInputStream(entry)));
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
        hit = new InstalledDex(key.toString(), names, hashes);
        installedDex = hit;
        return hit;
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
