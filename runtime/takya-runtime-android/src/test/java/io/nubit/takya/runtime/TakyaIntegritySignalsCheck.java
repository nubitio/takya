package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/** Host JVM check of environment signal decoding and integrity policies. */
public final class TakyaIntegritySignalsCheck {
    public static void main(String[] args) {
        require(TakyaIntegritySignals.tagsLookRooted("release-keys,test-keys"), "test-keys");
        require(!TakyaIntegritySignals.tagsLookRooted("release-keys"), "release-keys stay clean");
        require(
                TakyaIntegritySignals.fingerprintLooksEmulator(
                        "generic/sdk_gphone64_x86_64/emu:14/userdebug/dev-keys",
                        "sdk_gphone64_x86_64",
                        "ranchu"),
                "emulator fingerprint");
        require(
                !TakyaIntegritySignals.fingerprintLooksEmulator(
                        "google/shiba/shiba:14/AP1A/user/release-keys", "Pixel 8", "qcom"),
                "physical device fingerprint");
        require(
                "frida-agent".equals(
                        TakyaIntegritySignals.firstMapMarker(
                                "7f00 r-xp 0 00:00 0 /data/local/tmp/frida-agent-64.so\n")),
                "frida maps marker");
        require(TakyaIntegritySignals.firstMapMarker("/system/lib64/libc.so") == null, "clean maps");
        require(
                TakyaIntegritySignals.stackLooksHooked("de.robv.android.xposed.XposedBridge\n"),
                "xposed stack");
        require(TakyaIntegritySignals.parseTracerPid("Name:\tapp\nTracerPid:\t42\n") == 42, "tracer");
        require(TakyaIntegritySignals.parseTracerPid("TracerPid:\t0\n") == 0, "untraced");

        List<String> findings = new ArrayList<String>();
        TakyaIntegritySignals.appendRootFindings(
                TakyaIntegritySignals.ROOT_SU_PATH | TakyaIntegritySignals.ROOT_PROPS,
                "su_path:/system/xbin/su",
                findings);
        TakyaIntegritySignals.appendHookingFindings(
                TakyaIntegritySignals.HOOK_MAPS | TakyaIntegritySignals.HOOK_TRACER,
                "maps:frida-agent",
                findings);
        TakyaIntegritySignals.appendEmulatorFindings(
                TakyaIntegritySignals.EMU_PROPS, "prop:ro.kernel.qemu=1", findings);
        require(findings.size() == 3, "three structured findings");
        require(findings.get(0).startsWith("ROOT_DETECTED"), findings.get(0));
        require(findings.get(0).contains("su_path"), findings.get(0));
        require(findings.get(1).startsWith("HOOKING_DETECTED"), findings.get(1));
        require(findings.get(2).startsWith("EMULATOR_DETECTED"), findings.get(2));

        TakyaIntegrityResult invalid =
                new TakyaIntegrityResult(
                        false,
                        true,
                        true,
                        false,
                        false,
                        false,
                        false,
                        false,
                        true,
                        true,
                        true,
                        TakyaIntegritySignals.ROOT_SU_PATH,
                        TakyaIntegritySignals.HOOK_MAPS,
                        TakyaIntegritySignals.EMU_PROPS,
                        findings);
        require(!invalid.valid && invalid.rootDetected && invalid.hookingDetected, "result flags");

        TakyaIntegritySignals.applyPolicy(TakyaIntegrityPolicy.REPORT_ONLY, invalid, null);

        final AtomicBoolean called = new AtomicBoolean(false);
        TakyaIntegritySignals.applyPolicy(
                TakyaIntegrityPolicy.CALLBACK,
                invalid,
                new TakyaIntegritySignals.Sink() {
                    @Override
                    public void onResult(TakyaIntegrityResult result) {
                        called.set(result == invalid);
                    }
                });
        require(called.get(), "callback policy delivers the result");

        boolean threw = false;
        try {
            TakyaIntegritySignals.applyPolicy(TakyaIntegrityPolicy.FAIL_FAST, invalid, null);
        } catch (TakyaIntegrityException expected) {
            threw = expected.result == invalid;
        }
        require(threw, "fail_fast throws on an invalid result");

        TakyaIntegrityResult valid =
                new TakyaIntegrityResult(
                        true, true, true, false, false, false, false, false, findings);
        TakyaIntegritySignals.applyPolicy(TakyaIntegrityPolicy.FAIL_FAST, valid, null);

        System.out.println("TakyaIntegritySignalsCheck OK");
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
