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
    public final boolean overlayDetected;
    public final boolean accessibilityDetected;
    public final boolean screenCaptureDetected;
    public final boolean appCloneDetected;
    public final boolean developerOptionsDetected;
    public final boolean vpnDetected;
    public final boolean rootHidingDetected;
    public final boolean malwareDetected;
    public final int rootSignals;
    public final int hookingSignals;
    public final int emulatorSignals;
    public final int overlaySignals;
    public final int accessibilitySignals;
    public final int screenCaptureSignals;
    public final int appCloneSignals;
    public final int developerOptionsSignals;
    public final int vpnSignals;
    public final int rootHidingSignals;
    public final int rootHidingScore;
    public final int malwareSignals;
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
        this(
                valid,
                signatureMatches,
                dexMatches,
                debuggable,
                debuggerAttached,
                nativeTracerDetected,
                suspiciousMapsDetected,
                nativeAvailable,
                rootDetected,
                hookingDetected,
                emulatorDetected,
                false,
                false,
                false,
                false,
                false,
                false,
                rootSignals,
                hookingSignals,
                emulatorSignals,
                0,
                0,
                0,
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
            boolean overlayDetected,
            boolean accessibilityDetected,
            boolean screenCaptureDetected,
            boolean appCloneDetected,
            boolean developerOptionsDetected,
            boolean vpnDetected,
            int rootSignals,
            int hookingSignals,
            int emulatorSignals,
            int overlaySignals,
            int accessibilitySignals,
            int screenCaptureSignals,
            int appCloneSignals,
            int developerOptionsSignals,
            int vpnSignals,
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
                rootDetected,
                hookingDetected,
                emulatorDetected,
                overlayDetected,
                accessibilityDetected,
                screenCaptureDetected,
                appCloneDetected,
                developerOptionsDetected,
                vpnDetected,
                false,
                false,
                rootSignals,
                hookingSignals,
                emulatorSignals,
                overlaySignals,
                accessibilitySignals,
                screenCaptureSignals,
                appCloneSignals,
                developerOptionsSignals,
                vpnSignals,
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
            boolean overlayDetected,
            boolean accessibilityDetected,
            boolean screenCaptureDetected,
            boolean appCloneDetected,
            boolean developerOptionsDetected,
            boolean vpnDetected,
            boolean rootHidingDetected,
            boolean malwareDetected,
            int rootSignals,
            int hookingSignals,
            int emulatorSignals,
            int overlaySignals,
            int accessibilitySignals,
            int screenCaptureSignals,
            int appCloneSignals,
            int developerOptionsSignals,
            int vpnSignals,
            int rootHidingSignals,
            int rootHidingScore,
            int malwareSignals,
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
        this.overlayDetected = overlayDetected;
        this.accessibilityDetected = accessibilityDetected;
        this.screenCaptureDetected = screenCaptureDetected;
        this.appCloneDetected = appCloneDetected;
        this.developerOptionsDetected = developerOptionsDetected;
        this.vpnDetected = vpnDetected;
        this.rootHidingDetected = rootHidingDetected;
        this.malwareDetected = malwareDetected;
        this.rootSignals = rootSignals;
        this.hookingSignals = hookingSignals;
        this.emulatorSignals = emulatorSignals;
        this.overlaySignals = overlaySignals;
        this.accessibilitySignals = accessibilitySignals;
        this.screenCaptureSignals = screenCaptureSignals;
        this.appCloneSignals = appCloneSignals;
        this.developerOptionsSignals = developerOptionsSignals;
        this.vpnSignals = vpnSignals;
        this.rootHidingSignals = rootHidingSignals;
        this.rootHidingScore = rootHidingScore;
        this.malwareSignals = malwareSignals;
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
                + ", overlayDetected="
                + overlayDetected
                + ", accessibilityDetected="
                + accessibilityDetected
                + ", screenCaptureDetected="
                + screenCaptureDetected
                + ", appCloneDetected="
                + appCloneDetected
                + ", developerOptionsDetected="
                + developerOptionsDetected
                + ", vpnDetected="
                + vpnDetected
                + ", rootHidingDetected="
                + rootHidingDetected
                + ", malwareDetected="
                + malwareDetected
                + ", rootSignals="
                + rootSignals
                + ", hookingSignals="
                + hookingSignals
                + ", emulatorSignals="
                + emulatorSignals
                + ", overlaySignals="
                + overlaySignals
                + ", accessibilitySignals="
                + accessibilitySignals
                + ", screenCaptureSignals="
                + screenCaptureSignals
                + ", appCloneSignals="
                + appCloneSignals
                + ", developerOptionsSignals="
                + developerOptionsSignals
                + ", vpnSignals="
                + vpnSignals
                + ", rootHidingSignals="
                + rootHidingSignals
                + ", rootHidingScore="
                + rootHidingScore
                + ", malwareSignals="
                + malwareSignals
                + ", findings="
                + findings
                + "}";
    }
}
