package io.nubit.takya.runtime;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Debug;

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

    public static TakyaIntegrityResult check(Context context, Callback callback) {
        TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(TakyaIntegrityPin.CONFIG);
        TakyaIntegrityResult result = evaluate(context, config);
        TakyaIntegrityPolicy policy = TakyaIntegrityConfig.policyOf(config);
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
        int rootSignals = 0;
        int hookingSignals = 0;
        int emulatorSignals = 0;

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

        boolean debugClean = !config.checkDebug || (!debuggable && !debuggerAttached
                && !nativeTracerDetected && !suspiciousMapsDetected && !libraryTamperDetected);
        boolean environmentClean = (!config.checkRoot || !rootDetected)
                && (!config.checkHooking || !hookingDetected)
                && (!config.checkEmulator || !emulatorDetected);
        boolean valid = signatureMatches && dexMatches && debugClean && environmentClean;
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
                rootSignals,
                hookingSignals,
                emulatorSignals,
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
