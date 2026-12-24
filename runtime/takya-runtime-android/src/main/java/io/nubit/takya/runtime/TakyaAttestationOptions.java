package io.nubit.takya.runtime;

/**
 * Options for {@link TakyaKeyAttestation#attest(TakyaAttestationOptions)}.
 *
 * <p>{@code challenge} is required and must be a non-empty nonce issued by the backend.
 */
public final class TakyaAttestationOptions {
    public final String alias;
    public final byte[] challenge;
    public final boolean preferStrongBox;
    public final boolean fallbackToTee;
    public final byte[] payloadToSign;

    public TakyaAttestationOptions(
            String alias,
            byte[] challenge,
            boolean preferStrongBox,
            boolean fallbackToTee,
            byte[] payloadToSign) {
        this.alias = alias;
        this.challenge = challenge == null ? null : challenge.clone();
        this.preferStrongBox = preferStrongBox;
        this.fallbackToTee = fallbackToTee;
        this.payloadToSign = payloadToSign == null ? null : payloadToSign.clone();
    }

    /** Default alias, StrongBox preferred, TEE fallback enabled, no payload signature. */
    public static TakyaAttestationOptions withChallenge(byte[] challenge) {
        return new TakyaAttestationOptions(null, challenge, true, true, null);
    }

    /**
     * Validate required fields. Returns an error message, or {@code null} when the options
     * can be used to generate an attested key.
     */
    public String validationError() {
        if (challenge == null || challenge.length == 0) {
            return "challenge is required and must be non-empty";
        }
        if (alias != null && alias.trim().isEmpty()) {
            return "alias must be null or a non-empty keystore alias";
        }
        return null;
    }

    String resolvedAlias() {
        if (alias != null && !alias.trim().isEmpty()) {
            return alias;
        }
        return "takya-attest-" + System.currentTimeMillis();
    }
}
