package io.nubit.takya.runtime;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Signature-bound vault key recovery (ADR-011).
 *
 * <p>When the vault is bound, the build does not store the key. It stores, per
 * accepted signing-certificate SHA-256 fingerprint, a wrapped copy
 * {@code wrapped = key XOR bind(cert)} and an authenticator
 * {@code auth = SHA-256("takya-sig-auth-v1" || key || cert)[..16]}. At runtime
 * this reads the installed app's own signing certificate, recomputes
 * {@code bind}, and returns the candidate whose authenticator matches.
 *
 * <p>A re-signed APK yields a different certificate, so no authenticator
 * matches and no key is recovered — there is no boolean check to flip. The
 * fingerprint is public, so this raises the cost of re-signing rather than
 * hiding the key; see ADR-011.
 *
 * <p>The signing certificate is read reflectively from the framework
 * ({@code ActivityThread} / {@code PackageManager}) so this class, and the
 * {@code TakyaStrings} decoder that calls it, carry no {@code android.*} import
 * and stay testable on a host JVM.
 */
final class TakyaSignature {
    private static final byte[] BIND_DOMAIN =
            "takya-sig-bind-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] AUTH_DOMAIN =
            "takya-sig-auth-v1".getBytes(StandardCharsets.US_ASCII);
    static final int ENTRY_LEN = 48;
    private static final int AUTH_LEN = 16;
    // PackageManager flags.
    private static final int GET_SIGNATURES = 0x40;
    private static final int GET_SIGNING_CERTIFICATES = 0x08000000;

    private TakyaSignature() {}

    /**
     * Recover the stored key from {@code bindTable} using this app's signing
     * certificate, or {@code null} when the app is not signed with an accepted
     * key or the certificate cannot be read.
     */
    static byte[] recoverKey(byte[] bindTable) {
        if (bindTable == null || bindTable.length == 0 || bindTable.length % ENTRY_LEN != 0) {
            return null;
        }
        byte[] cert = ownCertSha256();
        if (cert == null || cert.length != 32) {
            return null;
        }
        byte[] mask = bindMask(cert);
        int entries = bindTable.length / ENTRY_LEN;
        for (int e = 0; e < entries; e++) {
            int base = e * ENTRY_LEN;
            byte[] candidate = new byte[32];
            for (int i = 0; i < 32; i++) {
                candidate[i] = (byte) (bindTable[base + i] ^ mask[i]);
            }
            byte[] auth = authTag(candidate, cert);
            if (constantTimeEquals(auth, bindTable, base + 32, AUTH_LEN)) {
                return candidate;
            }
        }
        return null;
    }

    /**
     * SHA-256 of this app's signing certificate (DER), read reflectively from
     * the framework, or {@code null} when it cannot be obtained (for instance
     * before the Application is initialized, or off Android).
     */
    private static byte[] ownCertSha256() {
        try {
            Object app = currentApplication();
            if (app == null) {
                return null;
            }
            Object pm = app.getClass().getMethod("getPackageManager").invoke(app);
            String pkg = (String) app.getClass().getMethod("getPackageName").invoke(app);
            int sdk = Class.forName("android.os.Build$VERSION").getField("SDK_INT").getInt(null);
            Method getPackageInfo =
                    pm.getClass().getMethod("getPackageInfo", String.class, int.class);
            Object[] signatures;
            if (sdk >= 28) {
                Object info = getPackageInfo.invoke(pm, pkg, GET_SIGNING_CERTIFICATES);
                Object signingInfo = info.getClass().getField("signingInfo").get(info);
                if (signingInfo == null) {
                    return null;
                }
                boolean multiple = (Boolean)
                        signingInfo.getClass().getMethod("hasMultipleSigners").invoke(signingInfo);
                String getter = multiple ? "getApkContentsSigners" : "getSigningCertificateHistory";
                signatures = (Object[]) signingInfo.getClass().getMethod(getter).invoke(signingInfo);
            } else {
                Object info = getPackageInfo.invoke(pm, pkg, GET_SIGNATURES);
                signatures = (Object[]) info.getClass().getField("signatures").get(info);
            }
            if (signatures == null || signatures.length == 0) {
                return null;
            }
            byte[] der =
                    (byte[]) signatures[0].getClass().getMethod("toByteArray").invoke(signatures[0]);
            return MessageDigest.getInstance("SHA-256").digest(der);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /**
     * The process Application without a passed-in Context. String decryption
     * runs from arbitrary call-sites, so the certificate is read from
     * {@code ActivityThread.currentApplication()}. Returns {@code null} before
     * the Application exists (binding requires it to be initialized first).
     */
    private static Object currentApplication() {
        try {
            Object app = Class.forName("android.app.ActivityThread")
                    .getMethod("currentApplication")
                    .invoke(null);
            if (app != null) {
                return app;
            }
        } catch (Throwable ignored) {
            // Fall through to AppGlobals.
        }
        try {
            return Class.forName("android.app.AppGlobals").getMethod("getInitialApplication").invoke(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static byte[] bindMask(byte[] cert) {
        return sha256(BIND_DOMAIN, cert, null);
    }

    private static byte[] authTag(byte[] key, byte[] cert) {
        byte[] full = sha256(AUTH_DOMAIN, key, cert);
        byte[] tag = new byte[AUTH_LEN];
        System.arraycopy(full, 0, tag, 0, AUTH_LEN);
        return tag;
    }

    private static byte[] sha256(byte[] a, byte[] b, byte[] c) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(a);
            digest.update(b);
            if (c != null) {
                digest.update(c);
            }
            return digest.digest();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static boolean constantTimeEquals(byte[] a, byte[] b, int bOffset, int len) {
        int diff = 0;
        for (int i = 0; i < len; i++) {
            diff |= (a[i] ^ b[bOffset + i]);
        }
        return diff == 0;
    }
}
