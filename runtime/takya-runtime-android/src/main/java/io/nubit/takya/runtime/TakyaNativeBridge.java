package io.nubit.takya.runtime;

/**
 * JNI bridge to {@code libtakya_runtime_jni.so}.
 *
 * <p>Loading is best-effort: if the native library is not packaged for the
 * current ABI, {@link #isAvailable()} stays {@code false} and callers fall back
 * to the Java implementations. R8 must keep this class and every {@code native}
 * method; see the generated Takya keep rules.
 */
public final class TakyaNativeBridge {
    private static final boolean AVAILABLE;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("takya_runtime_jni");
            loaded = true;
        } catch (UnsatisfiedLinkError ignored) {
            loaded = false;
        }
        AVAILABLE = loaded;
    }

    private TakyaNativeBridge() {}

    /** {@code true} when {@code libtakya_runtime_jni.so} loaded for this ABI. */
    public static boolean isAvailable() {
        return AVAILABLE;
    }

    public static int readTracerPid() {
        if (!AVAILABLE) {
            return -1;
        }
        try {
            return nativeReadTracerPid();
        } catch (UnsatisfiedLinkError e) {
            return -1;
        }
    }

    public static boolean isBeingTraced() {
        if (!AVAILABLE) {
            return false;
        }
        try {
            return nativeIsBeingTraced();
        } catch (UnsatisfiedLinkError e) {
            return false;
        }
    }

    public static boolean detectSuspiciousMaps() {
        if (!AVAILABLE) {
            return false;
        }
        try {
            return nativeDetectSuspiciousMaps();
        } catch (UnsatisfiedLinkError e) {
            return false;
        }
    }

    /**
     * Conservative check of {@code libtakya_runtime_jni} mappings and a
     * well-known inline-hook trampoline on a native probe. Missing maps or an
     * unloaded library are treated as clean to avoid false positives.
     */
    public static boolean detectLibraryTamper() {
        if (!AVAILABLE) {
            return false;
        }
        try {
            return nativeDetectLibraryTamper();
        } catch (UnsatisfiedLinkError e) {
            return false;
        }
    }

    /** Bitmask of native root signals, or {@code 0} when JNI is unavailable. */
    public static int detectRoot() {
        if (!AVAILABLE) {
            return 0;
        }
        try {
            return nativeDetectRoot();
        } catch (UnsatisfiedLinkError e) {
            return 0;
        }
    }

    public static String detectRootDetail() {
        if (!AVAILABLE) {
            return "";
        }
        try {
            String detail = nativeDetectRootDetail();
            return detail == null ? "" : detail;
        } catch (UnsatisfiedLinkError e) {
            return "";
        }
    }

    /** Bitmask of native hooking / Frida / tracer signals, or {@code 0}. */
    public static int detectHooking() {
        if (!AVAILABLE) {
            return 0;
        }
        try {
            return nativeDetectHooking();
        } catch (UnsatisfiedLinkError e) {
            return 0;
        }
    }

    public static String detectHookingDetail() {
        if (!AVAILABLE) {
            return "";
        }
        try {
            String detail = nativeDetectHookingDetail();
            return detail == null ? "" : detail;
        } catch (UnsatisfiedLinkError e) {
            return "";
        }
    }

    /** Bitmask of native emulator signals, or {@code 0} when JNI is unavailable. */
    public static int detectEmulator() {
        if (!AVAILABLE) {
            return 0;
        }
        try {
            return nativeDetectEmulator();
        } catch (UnsatisfiedLinkError e) {
            return 0;
        }
    }

    public static String detectEmulatorDetail() {
        if (!AVAILABLE) {
            return "";
        }
        try {
            String detail = nativeDetectEmulatorDetail();
            return detail == null ? "" : detail;
        } catch (UnsatisfiedLinkError e) {
            return "";
        }
    }

    /** Bitmask of native hidden-root signals, or {@code 0}. */
    public static int detectRootHiding() {
        if (!AVAILABLE) {
            return 0;
        }
        try {
            return nativeDetectRootHiding();
        } catch (UnsatisfiedLinkError e) {
            return 0;
        }
    }

    /** Aggregated hidden-root score, or {@code 0} when JNI is unavailable. */
    public static int detectRootHidingScore() {
        if (!AVAILABLE) {
            return 0;
        }
        try {
            return nativeDetectRootHidingScore();
        } catch (UnsatisfiedLinkError e) {
            return 0;
        }
    }

    public static String detectRootHidingDetail() {
        if (!AVAILABLE) {
            return "";
        }
        try {
            String detail = nativeDetectRootHidingDetail();
            return detail == null ? "" : detail;
        } catch (UnsatisfiedLinkError e) {
            return "";
        }
    }

    /**
     * Constant-time hex comparison. Uses JNI when available, otherwise the Java
     * fallback so a missing {@code .so} never skips the comparison.
     */
    public static boolean constantTimeEqualsHex(String left, String right) {
        if (AVAILABLE) {
            try {
                return nativeConstantTimeEqualsHex(left, right);
            } catch (UnsatisfiedLinkError ignored) {
                // Fall through to the Java implementation.
            }
        }
        return constantTimeEqualsHexJava(left, right);
    }

    static boolean constantTimeEqualsHexJava(String left, String right) {
        if (left == null || right == null) {
            return false;
        }
        String a = normalizeHex(left);
        String b = normalizeHex(right);
        int max = Math.max(a.length(), b.length());
        int diff = a.length() ^ b.length();
        for (int i = 0; i < max; i++) {
            char ca = i < a.length() ? a.charAt(i) : 0;
            char cb = i < b.length() ? b.charAt(i) : 0;
            diff |= ca ^ cb;
        }
        return diff == 0 && a.length() > 0;
    }

    private static String normalizeHex(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == ':' || ch == ' ') {
                continue;
            }
            if (ch >= 'A' && ch <= 'F') {
                ch = (char) (ch + 32);
            }
            sb.append(ch);
        }
        return sb.toString();
    }

    /**
     * Decrypt vault entry {@code id} with masked per-build key material. Used
     * when {@code TakyaStringVault.MODE == 1}. Fails closed if the native
     * library is missing.
     */
    public static String decryptString(
            byte[] maskedKey, byte[] nonce, byte[] payload, int id, int salt) {
        if (!AVAILABLE) {
            throw new IllegalStateException(
                    "strings.vaultMode=native requires libtakya_runtime_jni.so");
        }
        return nativeDecryptString(maskedKey, nonce, payload, id, salt);
    }

    static native int nativeReadTracerPid();

    static native boolean nativeIsBeingTraced();

    static native boolean nativeDetectSuspiciousMaps();

    static native boolean nativeDetectLibraryTamper();

    static native int nativeDetectRoot();

    static native String nativeDetectRootDetail();

    static native int nativeDetectHooking();

    static native String nativeDetectHookingDetail();

    static native int nativeDetectEmulator();

    static native String nativeDetectEmulatorDetail();

    static native int nativeDetectRootHiding();

    static native int nativeDetectRootHidingScore();

    static native String nativeDetectRootHidingDetail();

    static native boolean nativeConstantTimeEqualsHex(String left, String right);

    /**
     * Decrypt a signature-bound vault entry. The certificate digest is computed
     * inside the {@code .so} from the APK Signing Block.
     */
    public static String decryptBoundString(
            byte[] bind, byte[] nonce, byte[] payload, int id, int salt, boolean nativeMode) {
        if (!AVAILABLE) {
            throw new IllegalStateException(
                    "signature-bound native decryption requires libtakya_runtime_jni.so");
        }
        return nativeDecryptBoundString(bind, nonce, payload, id, salt, nativeMode);
    }

    /** Recover a bound vault key using the native APK certificate digest. */
    public static byte[] recoverBoundKey(byte[] bind) {
        if (!AVAILABLE) {
            return null;
        }
        try {
            return nativeRecoverBoundKey(bind);
        } catch (UnsatisfiedLinkError e) {
            return null;
        }
    }

    /** SHA-256 of the APK signing certificate, computed from the Signing Block. */
    public static byte[] certSha256() {
        if (!AVAILABLE) {
            return null;
        }
        try {
            return nativeCertSha256();
        } catch (UnsatisfiedLinkError e) {
            return null;
        }
    }

    /** Decrypt a {@code TKA1} asset. Fails closed when the native library is missing. */
    public static byte[] decryptAsset(
            byte[] blob,
            String path,
            byte[] bind,
            byte[] key,
            byte[] nonce,
            boolean nativeMode,
            boolean signatureBound) {
        if (!AVAILABLE) {
            throw new IllegalStateException(
                    "native asset decryption requires libtakya_runtime_jni.so");
        }
        return nativeDecryptAsset(blob, path, bind, key, nonce, nativeMode, signatureBound);
    }

    static native String nativeDecryptString(
            byte[] maskedKey, byte[] nonce, byte[] payload, int id, int salt);

    static native String nativeDecryptBoundString(
            byte[] bind, byte[] nonce, byte[] payload, int id, int salt, boolean nativeMode);

    static native byte[] nativeRecoverBoundKey(byte[] bind);

    static native byte[] nativeCertSha256();

    static native byte[] nativeDecryptAsset(
            byte[] blob,
            String path,
            byte[] bind,
            byte[] key,
            byte[] nonce,
            boolean nativeMode,
            boolean signatureBound);

    /** Load the per-build VM vault into the native interpreter. */
    public static void vmInit(byte[] blobs, byte[] key, byte[] isa, byte[] bind, int mode) {
        if (!AVAILABLE) {
            throw new IllegalStateException(
                    "code virtualization requires libtakya_runtime_jni.so");
        }
        nativeVmInit(blobs, key, isa, bind, mode);
    }

    public static int vmExecI(int id, long[] args) {
        return nativeVmExecI(id, args);
    }

    public static long vmExecJ(int id, long[] args) {
        return nativeVmExecJ(id, args);
    }

    public static float vmExecF(int id, long[] args) {
        return nativeVmExecF(id, args);
    }

    public static double vmExecD(int id, long[] args) {
        return nativeVmExecD(id, args);
    }

    public static void vmExecV2(int id, long[] prims, Object[] objs) {
        nativeVmExecV2(id, prims, objs);
    }

    public static int vmExecI2(int id, long[] prims, Object[] objs) {
        return nativeVmExecI2(id, prims, objs);
    }

    public static long vmExecJ2(int id, long[] prims, Object[] objs) {
        return nativeVmExecJ2(id, prims, objs);
    }

    public static float vmExecF2(int id, long[] prims, Object[] objs) {
        return nativeVmExecF2(id, prims, objs);
    }

    public static double vmExecD2(int id, long[] prims, Object[] objs) {
        return nativeVmExecD2(id, prims, objs);
    }

    public static Object vmExecO2(int id, long[] prims, Object[] objs) {
        return nativeVmExecO2(id, prims, objs);
    }

    static native void nativeVmInit(byte[] blobs, byte[] key, byte[] isa, byte[] bind, int mode);

    static native int nativeVmExecI(int id, long[] args);

    static native long nativeVmExecJ(int id, long[] args);

    static native float nativeVmExecF(int id, long[] args);

    static native double nativeVmExecD(int id, long[] args);

    static native void nativeVmExecV2(int id, long[] prims, Object[] objs);

    static native int nativeVmExecI2(int id, long[] prims, Object[] objs);

    static native long nativeVmExecJ2(int id, long[] prims, Object[] objs);

    static native float nativeVmExecF2(int id, long[] prims, Object[] objs);

    static native double nativeVmExecD2(int id, long[] prims, Object[] objs);

    static native Object nativeVmExecO2(int id, long[] prims, Object[] objs);

    /** Decrypt a {@code TKC1} class payload. Fails closed when the native library is missing. */
    public static byte[] decryptClassPayload(
            byte[] blob, byte[] key, byte[] bind, boolean signatureBound) {
        if (!AVAILABLE) {
            throw new IllegalStateException(
                    "native class decryption requires libtakya_runtime_jni.so");
        }
        return nativeDecryptClassPayload(blob, key, bind, signatureBound);
    }

    static native byte[] nativeDecryptClassPayload(
            byte[] blob, byte[] key, byte[] bind, boolean signatureBound);
}
