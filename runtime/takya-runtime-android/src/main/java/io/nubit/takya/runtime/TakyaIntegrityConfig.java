package io.nubit.takya.runtime;

/**
 * Settings pinned in the DEX. Legacy blob (38 bytes):
 * {@code TKI1 | policy:u8 | flags:u8 | cert_sha256[32]}. Overlay uses bit 7 of that
 * flags byte. Remaining on-screen checks append
 * {@code flags2 | reserved | allowlist_len:u16le | allowlist_utf8}. Free of Android
 * APIs so host JVM tests can load it.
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
    final boolean checkOverlay;
    final boolean checkAccessibility;
    final boolean checkScreenCapture;
    final boolean checkAppClone;
    final boolean checkDeveloperOptions;
    final boolean checkVpn;
    final String[] accessibilityAllowlist;
    /** Lowercase hex, empty when no certificate was pinned. */
    final String expectedCertSha256;

    private TakyaIntegrityConfig(
            TakyaIntegrityPolicy policy,
            int flags,
            int flags2,
            String[] allowlist,
            String cert) {
        this.policy = policy;
        this.checkSignature = (flags & 1) != 0;
        this.checkDex = (flags & 2) != 0;
        this.checkDebug = (flags & 4) != 0;
        this.enableJni = (flags & 8) != 0;
        this.checkRoot = (flags & 16) != 0;
        this.checkHooking = (flags & 32) != 0;
        this.checkEmulator = (flags & 64) != 0;
        this.checkOverlay = (flags & 128) != 0;
        this.checkAccessibility = (flags2 & 1) != 0;
        this.checkScreenCapture = (flags2 & 2) != 0;
        this.checkAppClone = (flags2 & 4) != 0;
        this.checkDeveloperOptions = (flags2 & 8) != 0;
        this.checkVpn = (flags2 & 16) != 0;
        this.accessibilityAllowlist = allowlist == null ? new String[0] : allowlist;
        this.expectedCertSha256 = cert;
    }

    /** Returns {@code null} when the app was not pinned by {@code takya protect}. */
    static TakyaIntegrityConfig parse(byte[] blob) {
        if (blob == null
                || blob.length < 38
                || blob[0] != 'T'
                || blob[1] != 'K'
                || blob[2] != 'I'
                || blob[3] != '1'
                || blob[4] < 0
                || blob[4] > 2) {
            return null;
        }
        if (blob.length != 38 && (blob.length < 42 || (blob.length & 1) != 0)) {
            return null;
        }
        StringBuilder cert = new StringBuilder(64);
        boolean pinned = false;
        for (int i = 6; i < 38; i++) {
            pinned |= blob[i] != 0;
            cert.append(Character.forDigit((blob[i] >> 4) & 0xf, 16));
            cert.append(Character.forDigit(blob[i] & 0xf, 16));
        }
        int flags2 = 0;
        String[] allowlist = new String[0];
        if (blob.length >= 42) {
            flags2 = blob[38] & 0xff;
            int allowLen = (blob[40] & 0xff) | ((blob[41] & 0xff) << 8);
            if (allowLen < 0 || 42 + allowLen > blob.length) {
                return null;
            }
            if (allowLen > 0) {
                String text = new String(blob, 42, allowLen, java.nio.charset.StandardCharsets.UTF_8);
                allowlist = splitAllowlist(text);
            }
        }
        return new TakyaIntegrityConfig(
                TakyaIntegrityPolicy.values()[blob[4]],
                blob[5] & 0xff,
                flags2,
                allowlist,
                pinned ? cert.toString() : "");
    }

    private static String[] splitAllowlist(String text) {
        if (text == null || text.isEmpty()) {
            return new String[0];
        }
        String[] parts = text.split(",");
        int count = 0;
        for (int i = 0; i < parts.length; i++) {
            if (parts[i] != null && !parts[i].trim().isEmpty()) {
                count++;
            }
        }
        String[] out = new String[count];
        int w = 0;
        for (int i = 0; i < parts.length; i++) {
            if (parts[i] != null && !parts[i].trim().isEmpty()) {
                out[w++] = parts[i].trim();
            }
        }
        return out;
    }

    /**
     * Policy used by {@link TakyaIntegrity#check}. A missing pin falls back to {@code REPORT_ONLY};
     * a missing or rewritten JSON manifest never changes the pinned policy.
     */
    static TakyaIntegrityPolicy policyOf(TakyaIntegrityConfig config) {
        return config == null ? TakyaIntegrityPolicy.REPORT_ONLY : config.policy;
    }
}
