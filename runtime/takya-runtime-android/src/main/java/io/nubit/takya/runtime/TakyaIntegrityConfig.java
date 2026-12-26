package io.nubit.takya.runtime;

/**
 * Settings pinned in the DEX: {@code TKI1 | policy:u8 | flags:u8 | cert_sha256[32]}. Free of
 * Android APIs so host JVM tests can load it.
 */
final class TakyaIntegrityConfig {
    final TakyaIntegrityPolicy policy;
    final boolean checkSignature;
    final boolean checkDex;
    final boolean checkDebug;
    final boolean enableJni;
    final boolean checkRoot;
    final boolean checkHooking;
    final boolean checkEmulator;
    /** Lowercase hex, empty when no certificate was pinned. */
    final String expectedCertSha256;

    private TakyaIntegrityConfig(TakyaIntegrityPolicy policy, int flags, String cert) {
        this.policy = policy;
        this.checkSignature = (flags & 1) != 0;
        this.checkDex = (flags & 2) != 0;
        this.checkDebug = (flags & 4) != 0;
        this.enableJni = (flags & 8) != 0;
        this.checkRoot = (flags & 16) != 0;
        this.checkHooking = (flags & 32) != 0;
        this.checkEmulator = (flags & 64) != 0;
        this.expectedCertSha256 = cert;
    }

    /** Returns {@code null} when the app was not pinned by {@code takya protect}. */
    static TakyaIntegrityConfig parse(byte[] blob) {
        if (blob == null || blob.length != 38
                || blob[0] != 'T' || blob[1] != 'K' || blob[2] != 'I' || blob[3] != '1'
                || blob[4] < 0 || blob[4] > 2) {
            return null;
        }
        StringBuilder cert = new StringBuilder(64);
        boolean pinned = false;
        for (int i = 6; i < blob.length; i++) {
            pinned |= blob[i] != 0;
            cert.append(Character.forDigit((blob[i] >> 4) & 0xf, 16));
            cert.append(Character.forDigit(blob[i] & 0xf, 16));
        }
        return new TakyaIntegrityConfig(
                TakyaIntegrityPolicy.values()[blob[4]], blob[5], pinned ? cert.toString() : "");
    }

    /**
     * Policy used by {@link TakyaIntegrity#check}. A missing pin falls back to {@code REPORT_ONLY};
     * a missing or rewritten JSON manifest never changes the pinned policy.
     */
    static TakyaIntegrityPolicy policyOf(TakyaIntegrityConfig config) {
        return config == null ? TakyaIntegrityPolicy.REPORT_ONLY : config.policy;
    }
}
