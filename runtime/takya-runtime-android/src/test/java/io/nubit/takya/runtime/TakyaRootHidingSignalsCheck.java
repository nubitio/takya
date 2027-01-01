package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.List;

/** Host JVM check of hidden-root scoring helpers. */
public final class TakyaRootHidingSignalsCheck {
    public static void main(String[] args) {
        require(TakyaRootHidingSignals.thresholdOrDefault(0) == 40, "default threshold");
        require(TakyaRootHidingSignals.thresholdOrDefault(55) == 55, "pinned threshold");
        require(
                !TakyaRootHidingSignals.detected(10, TakyaRootHidingSignals.HIDE_PROPS, 40),
                "low score stays quiet");
        require(
                TakyaRootHidingSignals.detected(
                        45, TakyaRootHidingSignals.HIDE_ZYGISK, 40),
                "zygisk score trips");
        require(
                TakyaRootHidingSignals.packageLooksLikeRootManager("com.topjohnwu.magisk"),
                "magisk package");
        require(
                !TakyaRootHidingSignals.packageLooksLikeRootManager("com.android.vending"),
                "play store is not a root manager");
        List<String> findings = new ArrayList<String>();
        TakyaRootHidingSignals.appendFindings(
                TakyaRootHidingSignals.HIDE_ZYGISK, 45, "maps:zygisk", findings);
        require(findings.size() == 1, "one finding");
        require(findings.get(0).contains("ROOT_HIDING_DETECTED"), "finding code");
        System.out.println("TakyaRootHidingSignalsCheck OK");
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
