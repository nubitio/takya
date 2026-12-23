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
        TakyaIntegrityPolicy policy = config == null ? TakyaIntegrityPolicy.REPORT_ONLY : config.policy;
        if (policy == TakyaIntegrityPolicy.CALLBACK && callback != null) {
            callback.onResult(result);
        }
        if (policy == TakyaIntegrityPolicy.FAIL_FAST && !result.valid) {
            throw new TakyaIntegrityException(result);
        }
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

        boolean debugClean = !config.checkDebug || (!debuggable && !debuggerAttached
                && !nativeTracerDetected && !suspiciousMapsDetected && !libraryTamperDetected);
        boolean valid = signatureMatches && dexMatches && debugClean;
        return new TakyaIntegrityResult(
                valid,
                signatureMatches,
                dexMatches,
                debuggable,
                debuggerAttached,
                nativeTracerDetected,
                suspiciousMapsDetected,
                nativeAvailable,
                findings);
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

    @SuppressWarnings("deprecation")
    static String signingCertSha256(Context context) throws Exception {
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
        return toHex(digest.digest(signatures[0].toByteArray()));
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
