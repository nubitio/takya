package io.nubit.takya.runtime;

/**
 * Host JVM harness that loads {@code libtakya_runtime_jni.so} and invokes the
 * real JNI methods. Usage:
 *
 * <pre>
 * java -Djava.library.path=target/debug io.nubit.takya.runtime.TakyaNativeBridgeCheck
 * </pre>
 */
public final class TakyaNativeBridgeCheck {
    public static void main(String[] args) throws Exception {
        if (!TakyaNativeBridge.isAvailable()) {
            throw new AssertionError(
                    "libtakya_runtime_jni.so did not load; set -Djava.library.path");
        }
        int tracerPid = TakyaNativeBridge.readTracerPid();
        if (tracerPid < 0) {
            throw new AssertionError("nativeReadTracerPid returned " + tracerPid);
        }
        boolean traced = TakyaNativeBridge.isBeingTraced();
        if (traced != (tracerPid > 0)) {
            throw new AssertionError(
                    "nativeIsBeingTraced=" + traced + " disagrees with TracerPid=" + tracerPid);
        }
        boolean maps = TakyaNativeBridge.detectSuspiciousMaps();
        if (maps) {
            throw new AssertionError("unexpected instrumentation artifacts in /proc/self/maps");
        }
        boolean tamper = TakyaNativeBridge.detectLibraryTamper();
        if (tamper) {
            throw new AssertionError("unexpected libtakya_runtime_jni tamper signal on the host JVM");
        }
        int root = TakyaNativeBridge.detectRoot();
        int hooking = TakyaNativeBridge.detectHooking();
        int emulator = TakyaNativeBridge.detectEmulator();
        if (root < 0 || hooking < 0 || emulator < 0) {
            throw new AssertionError(
                    "native environment detectors returned a negative bitmask: root="
                            + root
                            + " hooking="
                            + hooking
                            + " emulator="
                            + emulator);
        }
        if (TakyaNativeBridge.detectRootDetail() == null
                || TakyaNativeBridge.detectHookingDetail() == null
                || TakyaNativeBridge.detectEmulatorDetail() == null) {
            throw new AssertionError("native environment detail strings must not be null");
        }
        String digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String mismatch = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
        if (!TakyaNativeBridge.constantTimeEqualsHex(digest, digest)) {
            throw new AssertionError("constantTimeEqualsHex failed on identical digests");
        }
        if (!TakyaNativeBridge.constantTimeEqualsHex(
                digest,
                "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF")) {
            throw new AssertionError("constantTimeEqualsHex failed on colon-separated digest");
        }
        if (TakyaNativeBridge.constantTimeEqualsHex(digest, mismatch)) {
            throw new AssertionError("constantTimeEqualsHex accepted a mismatched digest");
        }
        if (!TakyaNativeBridge.constantTimeEqualsHexJava(digest, digest)) {
            throw new AssertionError("Java fallback constant-time compare failed");
        }
        if (args.length == 5) {
            byte[] masked = java.nio.file.Files.readAllBytes(java.nio.file.Path.of(args[0]));
            byte[] nonce = java.nio.file.Files.readAllBytes(java.nio.file.Path.of(args[1]));
            byte[] payload = java.nio.file.Files.readAllBytes(java.nio.file.Path.of(args[2]));
            int salt = Integer.parseInt(args[3]);
            String expected = args[4];
            String decoded = TakyaNativeBridge.decryptString(masked, nonce, payload, 0, salt);
            if (!expected.equals(decoded)) {
                throw new AssertionError("native decrypt mismatch: " + decoded);
            }
        }
        System.out.println(
                "OK jni tracerPid="
                        + tracerPid
                        + " traced="
                        + traced
                        + " suspiciousMaps="
                        + maps
                        + " libraryTamper="
                        + tamper
                        + " root="
                        + root
                        + " hooking="
                        + hooking
                        + " emulator="
                        + emulator
                        + " constantTimeEqualsHex=match+mismatch");
    }
}
