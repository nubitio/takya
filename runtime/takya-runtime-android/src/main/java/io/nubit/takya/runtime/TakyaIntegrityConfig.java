package io.nubit.takya.runtime;

/**
 * Settings pinned in the DEX. Legacy blob (38 bytes):
 * {@code TKI1 | policy:u8 | flags:u8 | cert_sha256[32]}. Overlay uses bit 7 of that
 * flags byte. Remaining on-screen checks append
 * {@code flags2 | reserved | allowlist_len:u16le | allowlist_utf8}. Opt-in telemetry
 * appends {@code TKT1 | flags | sampling | batch | reserved | max_queue:u16le |
 * endpoint_len:u16le | endpoint}. Hidden-root / malware append
 * {@code TKH1 | flags | threshold | reserved:u16 | list_sha256[32] | url_len:u16le | url |
 * allow_len:u16le | allow}. Free of Android APIs so host JVM tests can load it.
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
    final boolean checkRootHiding;
    final boolean checkMalware;
    final String[] accessibilityAllowlist;
    final int rootHidingThreshold;
    final byte[] malwareListSha256;
    final String malwareListUrl;
    final String[] malwareAllowlist;
    /** Lowercase hex, empty when no certificate was pinned. */
    final String expectedCertSha256;
    final boolean telemetryEnabled;
    final boolean telemetryIncludeDeviceModel;
    final boolean telemetryAttestSigningKey;
    final int telemetrySampling;
    final int telemetryBatchSize;
    final int telemetryMaxQueue;
    final String telemetryEndpoint;

    private TakyaIntegrityConfig(
            TakyaIntegrityPolicy policy,
            int flags,
            int flags2,
            String[] allowlist,
            String cert,
            boolean telemetryEnabled,
            boolean telemetryIncludeDeviceModel,
            boolean telemetryAttestSigningKey,
            int telemetrySampling,
            int telemetryBatchSize,
            int telemetryMaxQueue,
            String telemetryEndpoint,
            int rootHidingThreshold,
            byte[] malwareListSha256,
            String malwareListUrl,
            String[] malwareAllowlist) {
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
        this.checkRootHiding = (flags2 & 32) != 0;
        this.checkMalware = (flags2 & 64) != 0;
        this.accessibilityAllowlist = allowlist == null ? new String[0] : allowlist;
        this.rootHidingThreshold = rootHidingThreshold <= 0 ? 40 : rootHidingThreshold;
        this.malwareListSha256 = malwareListSha256 == null ? new byte[32] : malwareListSha256;
        this.malwareListUrl = malwareListUrl == null ? "" : malwareListUrl;
        this.malwareAllowlist = malwareAllowlist == null ? new String[0] : malwareAllowlist;
        this.expectedCertSha256 = cert;
        this.telemetryEnabled = telemetryEnabled;
        this.telemetryIncludeDeviceModel = telemetryIncludeDeviceModel;
        this.telemetryAttestSigningKey = telemetryAttestSigningKey;
        this.telemetrySampling = telemetrySampling;
        this.telemetryBatchSize = telemetryBatchSize;
        this.telemetryMaxQueue = telemetryMaxQueue;
        this.telemetryEndpoint = telemetryEndpoint == null ? "" : telemetryEndpoint;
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
        int cursor = blob.length;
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
            cursor = 42 + allowLen;
        }
        boolean telemetryEnabled = false;
        boolean includeModel = false;
        boolean attestKey = false;
        int sampling = 100;
        int batch = 8;
        int maxQueue = 64;
        String endpoint = "";
        if (cursor + 12 <= blob.length
                && blob[cursor] == 'T'
                && blob[cursor + 1] == 'K'
                && blob[cursor + 2] == 'T'
                && blob[cursor + 3] == '1') {
            int tFlags = blob[cursor + 4] & 0xff;
            telemetryEnabled = (tFlags & 1) != 0;
            includeModel = (tFlags & 2) != 0;
            attestKey = (tFlags & 4) != 0;
            sampling = blob[cursor + 5] & 0xff;
            batch = blob[cursor + 6] & 0xff;
            maxQueue = (blob[cursor + 8] & 0xff) | ((blob[cursor + 9] & 0xff) << 8);
            int endpointLen = (blob[cursor + 10] & 0xff) | ((blob[cursor + 11] & 0xff) << 8);
            if (endpointLen < 0 || cursor + 12 + endpointLen > blob.length) {
                return null;
            }
            if (endpointLen > 0) {
                endpoint =
                        new String(
                                blob,
                                cursor + 12,
                                endpointLen,
                                java.nio.charset.StandardCharsets.UTF_8);
            }
            if (sampling < 1) {
                sampling = 1;
            }
            if (sampling > 100) {
                sampling = 100;
            }
            if (batch < 1) {
                batch = 1;
            }
            if (batch > 32) {
                batch = 32;
            }
            if (maxQueue < 8) {
                maxQueue = 8;
            }
            if (maxQueue > 256) {
                maxQueue = 256;
            }
            cursor = cursor + 12 + endpointLen;
        }
        int rootHidingThreshold = 40;
        byte[] malwareSha = new byte[32];
        String malwareUrl = "";
        String[] malwareAllowlist = new String[0];
        if (cursor + 42 <= blob.length
                && blob[cursor] == 'T'
                && blob[cursor + 1] == 'K'
                && blob[cursor + 2] == 'H'
                && blob[cursor + 3] == '1') {
            rootHidingThreshold = blob[cursor + 5] & 0xff;
            System.arraycopy(blob, cursor + 8, malwareSha, 0, 32);
            int urlLen = (blob[cursor + 40] & 0xff) | ((blob[cursor + 41] & 0xff) << 8);
            if (urlLen < 0 || cursor + 42 + urlLen > blob.length) {
                return null;
            }
            if (urlLen > 0) {
                malwareUrl =
                        new String(
                                blob, cursor + 42, urlLen, java.nio.charset.StandardCharsets.UTF_8);
            }
            int allowAt = cursor + 42 + urlLen;
            if (allowAt + 2 <= blob.length) {
                int malwareAllowLen =
                        (blob[allowAt] & 0xff) | ((blob[allowAt + 1] & 0xff) << 8);
                if (malwareAllowLen < 0 || allowAt + 2 + malwareAllowLen > blob.length) {
                    return null;
                }
                if (malwareAllowLen > 0) {
                    malwareAllowlist =
                            splitAllowlist(
                                    new String(
                                            blob,
                                            allowAt + 2,
                                            malwareAllowLen,
                                            java.nio.charset.StandardCharsets.UTF_8));
                }
            }
        }
        return new TakyaIntegrityConfig(
                TakyaIntegrityPolicy.values()[blob[4]],
                blob[5] & 0xff,
                flags2,
                allowlist,
                pinned ? cert.toString() : "",
                telemetryEnabled,
                includeModel,
                attestKey,
                sampling,
                batch,
                maxQueue,
                endpoint,
                rootHidingThreshold,
                malwareSha,
                malwareUrl,
                malwareAllowlist);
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
