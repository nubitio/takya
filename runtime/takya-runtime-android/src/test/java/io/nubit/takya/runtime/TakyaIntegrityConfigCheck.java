package io.nubit.takya.runtime;

import java.util.Arrays;

/** Host JVM check of the pinned settings decoder. */
public final class TakyaIntegrityConfigCheck {
    public static void main(String[] args) {
        // Same bytes as the Rust test in takya-passes/src/pin.rs.
        byte[] blob = new byte[38];
        Arrays.fill(blob, (byte) 0xab);
        System.arraycopy(new byte[] {'T', 'K', 'I', '1', 2, 0x0b}, 0, blob, 0, 6);

        TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(blob);
        require(config != null, "pinned blob parses");
        require(config.policy == TakyaIntegrityPolicy.FAIL_FAST, "policy");
        require(config.checkSignature && config.checkDex && config.enableJni, "enabled checks");
        require(!config.checkDebug, "disabled check");
        require(config.expectedCertSha256.equals(new String(new char[32]).replace("\0", "ab")), "cert");
        require(TakyaIntegrityConfig.parse(new byte[0]) == null, "stub is not pinned");
        require(TakyaIntegrityConfig.parse(new byte[38]) == null, "zeros are not pinned");
        System.out.println("TakyaIntegrityConfigCheck OK");
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
