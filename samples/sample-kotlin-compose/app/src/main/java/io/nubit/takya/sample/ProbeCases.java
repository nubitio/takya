package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaIntegrity;
import io.nubit.takya.runtime.TakyaIntegrityException;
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

    /** Carries an injected probe whatever the density picks. */
    @TakyaIntegrityProbe
    static String guarded() {
        return "passed";
    }
}
