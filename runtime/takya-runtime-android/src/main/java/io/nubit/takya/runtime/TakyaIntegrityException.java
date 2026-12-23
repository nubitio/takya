package io.nubit.takya.runtime;

/** Thrown by {@link TakyaIntegrity} when the manifest policy is {@code FAIL_FAST}. */
public final class TakyaIntegrityException extends RuntimeException {
    public final TakyaIntegrityResult result;

    public TakyaIntegrityException(TakyaIntegrityResult result) {
        super("Takya integrity check failed: " + result.findings);
        this.result = result;
    }
}
