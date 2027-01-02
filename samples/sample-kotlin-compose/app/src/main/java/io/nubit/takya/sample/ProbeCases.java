package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaIntegrity;
import io.nubit.takya.runtime.TakyaIntegrityException;
import io.nubit.takya.runtime.TakyaIntegrityPin;
import io.nubit.takya.runtime.TakyaIntegrityProbe;

/**
 * Distributed integrity probes. On the sample as built they pass. Built with
 * {@code -PtakyaSampleTampered} the pinned certificate is not the one that signs the APK and
 * the policy is {@code fail_fast}: the probe has to stop the method that carries it.
 */
public final class ProbeCases {
    private ProbeCases() {}

    public static String run() {
        try {
            // What `takya protect` injects, with one token per byte of the certificate digest.
            for (int index = 0; index < 32; index++) {
                TakyaIntegrity.probe(index << 2);
            }
            return "probe=" + guarded();
        } catch (TakyaIntegrityException e) {
            return "probe=aborted";
        }
    }

    /**
     * The probes whose token carries the byte the build expects, as {@code takya protect}
     * injects them: one per byte of the certificate it pinned, and one for its policy. The
     * sample as built is signed with that certificate; the tampered one is not.
     */
    public static String expected() {
        byte[] pin = TakyaIntegrityPin.CONFIG;
        // Every token carries the policy of the build, in bits 15 and 16.
        int policy = (pin[4] & 3) << 15;
        try {
            for (int index = 0; index < 32; index++) {
                // Source 0: byte `index` of the digest of the signing certificate.
                TakyaIntegrity.probeExpected(policy | (index << 8) | (pin[6 + index] & 0xff));
            }
            // Source 1: byte 4 of the pin, the policy.
            TakyaIntegrity.probeExpected(policy | 0x4000 | (4 << 8) | (pin[4] & 0xff));
            return "probe-expected=passed";
        } catch (TakyaIntegrityException e) {
            return "probe-expected=aborted";
        }
    }

    /** Carries an injected probe whatever the density picks. */
    @TakyaIntegrityProbe
    static String guarded() {
        return "passed";
    }
}
