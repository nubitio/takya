package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Structured, auditable outcome of a Takya runtime integrity check.
 *
 * <p>The host app decides whether to log telemetry, degrade features or abort.
 * Takya never hides these fields behind a boolean-only API.
 */
public final class TakyaIntegrityResult {
    public final boolean valid;
    public final boolean signatureMatches;
    public final boolean dexMatches;
    public final boolean debuggable;
    public final boolean debuggerAttached;
    public final boolean nativeTracerDetected;
    public final boolean suspiciousMapsDetected;
    public final boolean nativeAvailable;
    public final boolean rootDetected;
    public final boolean hookingDetected;
    public final boolean emulatorDetected;
    public final int rootSignals;
    public final int hookingSignals;
    public final int emulatorSignals;
    public final List<String> findings;

    public TakyaIntegrityResult(
            boolean valid,
            boolean signatureMatches,
            boolean dexMatches,
            boolean debuggable,
            boolean debuggerAttached,
            boolean nativeTracerDetected,
            boolean suspiciousMapsDetected,
            boolean nativeAvailable,
            List<String> findings) {
        this(
                valid,
                signatureMatches,
                dexMatches,
                debuggable,
                debuggerAttached,
                nativeTracerDetected,
                suspiciousMapsDetected,
                nativeAvailable,
                false,
                false,
                false,
                0,
                0,
                0,
                findings);
    }

    public TakyaIntegrityResult(
            boolean valid,
            boolean signatureMatches,
            boolean dexMatches,
            boolean debuggable,
            boolean debuggerAttached,
            boolean nativeTracerDetected,
            boolean suspiciousMapsDetected,
            boolean nativeAvailable,
            boolean rootDetected,
            boolean hookingDetected,
            boolean emulatorDetected,
            int rootSignals,
            int hookingSignals,
            int emulatorSignals,
            List<String> findings) {
        this.valid = valid;
        this.signatureMatches = signatureMatches;
        this.dexMatches = dexMatches;
        this.debuggable = debuggable;
        this.debuggerAttached = debuggerAttached;
        this.nativeTracerDetected = nativeTracerDetected;
        this.suspiciousMapsDetected = suspiciousMapsDetected;
        this.nativeAvailable = nativeAvailable;
        this.rootDetected = rootDetected;
        this.hookingDetected = hookingDetected;
        this.emulatorDetected = emulatorDetected;
        this.rootSignals = rootSignals;
        this.hookingSignals = hookingSignals;
        this.emulatorSignals = emulatorSignals;
        this.findings = Collections.unmodifiableList(new ArrayList<String>(findings));
    }

    @Override
    public String toString() {
        return "TakyaIntegrityResult{valid="
                + valid
                + ", signatureMatches="
                + signatureMatches
                + ", dexMatches="
                + dexMatches
                + ", debuggable="
                + debuggable
                + ", debuggerAttached="
                + debuggerAttached
                + ", nativeTracerDetected="
                + nativeTracerDetected
                + ", suspiciousMapsDetected="
                + suspiciousMapsDetected
                + ", nativeAvailable="
                + nativeAvailable
                + ", rootDetected="
                + rootDetected
                + ", hookingDetected="
                + hookingDetected
                + ", emulatorDetected="
                + emulatorDetected
                + ", rootSignals="
                + rootSignals
                + ", hookingSignals="
                + hookingSignals
                + ", emulatorSignals="
                + emulatorSignals
                + ", findings="
                + findings
                + "}";
    }
}
