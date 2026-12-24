package io.nubit.takya.runtime;

/**
 * Runtime reaction when {@link TakyaIntegrity} records a failed check.
 *
 * <p>The policy is copied from {@link TakyaIntegrityPin}, pinned in the DEX at
 * build time. A missing or rewritten JSON manifest does not change it.
 */
public enum TakyaIntegrityPolicy {
    /** Record findings and return. Default for production telemetry. */
    REPORT_ONLY,
    /** Deliver the structured result to a host callback. */
    CALLBACK,
    /** Throw {@link TakyaIntegrityException} after recording findings. */
    FAIL_FAST;

    static TakyaIntegrityPolicy fromManifest(String value) {
        if (value == null) {
            return REPORT_ONLY;
        }
        String normalized = value.trim().toLowerCase().replace('-', '_');
        if ("callback".equals(normalized)) {
            return CALLBACK;
        }
        if ("fail_fast".equals(normalized) || "failfast".equals(normalized)) {
            return FAIL_FAST;
        }
        return REPORT_ONLY;
    }
}
