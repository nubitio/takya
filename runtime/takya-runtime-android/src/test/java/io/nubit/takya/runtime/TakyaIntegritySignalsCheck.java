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

        probesThatCarryWhatTheyExpect(invalid);

        System.out.println("TakyaIntegritySignalsCheck OK");
    }

    /** The same tokens as the tests of {@code crates/takya-passes/src/distributed.rs}. */
    private static void probesThatCarryWhatTheyExpect(TakyaIntegrityResult invalid) {
        final int policyToken = 0x14402; // pin[4] == 2, in a build under fail_fast
        final int flagsToken = 0x14503; // pin[5] == 3, signature and DEX checked
        final int certToken = 0xffff1fab; // cert[31] == 0xab, with every filler bit set
        byte[] pin = new byte[38];
        pin[0] = 'T';
        pin[1] = 'K';
        pin[2] = 'I';
        pin[3] = '1';
        pin[4] = 2;
        pin[5] = 3;
        byte[] cert = new byte[32];
        for (int i = 0; i < 32; i++) {
            cert[i] = (byte) (0x8c + i);
            pin[6 + i] = cert[i];
        }
        require(TakyaIntegritySignals.expectedProbeReadsPin(policyToken), "policy token reads pin");
        require(TakyaIntegritySignals.expectedProbeReadsPin(flagsToken), "flags token reads pin");
        require(!TakyaIntegritySignals.expectedProbeReadsPin(certToken), "cert token reads cert");
        require(TakyaIntegritySignals.expectedProbeHolds(policyToken, pin, null), "policy holds");
        require(TakyaIntegritySignals.expectedProbeHolds(flagsToken, pin, null), "flags hold");
        require(TakyaIntegritySignals.expectedProbeHolds(certToken, pin, cert), "cert holds");
        require(
                TakyaIntegritySignals.expectedProbeHolds(certToken, pin, null),
                "a certificate that could not be read is no finding");
        for (int token : new int[] {policyToken, flagsToken, certToken}) {
            require(
                    TakyaIntegritySignals.expectedProbePolicy(token)
                            == TakyaIntegrityPolicy.FAIL_FAST,
                    "every token carries the policy of the build");
        }
        require(
                TakyaIntegritySignals.expectedProbePolicy(0x4400)
                        == TakyaIntegrityPolicy.REPORT_ONLY,
                "a build under report_only");
        require(
                TakyaIntegritySignals.expectedProbePolicy(0xc401) == TakyaIntegrityPolicy.CALLBACK,
                "a build under callback");

        // Repackaged: signed with another key, that certificate written to the pin and the
        // policy softened, so that check() and probe() see nothing and would do nothing.
        byte[] resigned = cert.clone();
        resigned[31] ^= 1;
        byte[] repinned = pin.clone();
        repinned[4] = 0;
        repinned[6 + 31] = resigned[31];
        require(
                TakyaIntegrityConfig.parse(repinned).policy == TakyaIntegrityPolicy.REPORT_ONLY,
                "the softened pin parses");
        require(
                !TakyaIntegritySignals.expectedProbeHolds(certToken, repinned, resigned),
                "another certificate is told apart whatever the pin says");
        require(
                !TakyaIntegritySignals.expectedProbeHolds(policyToken, repinned, resigned),
                "a softer policy is told apart");
        boolean threw = false;
        try {
            TakyaIntegritySignals.applyPolicy(
                    TakyaIntegritySignals.expectedProbePolicy(certToken), invalid, null);
        } catch (TakyaIntegrityException expected) {
            threw = true;
        }
        require(threw, "and it throws under the policy of the build, not under the pin's");

        // The signature check turned off in the flags.
        byte[] unchecked = pin.clone();
        unchecked[5] = 2;
        require(
                !TakyaIntegritySignals.expectedProbeHolds(flagsToken, unchecked, null),
                "a check turned off is told apart");

        // No pin at all, and a byte past the end of the pin.
        require(!TakyaIntegritySignals.expectedProbeHolds(policyToken, new byte[0], null), "no pin");
        require(!TakyaIntegritySignals.expectedProbeHolds(policyToken, null, null), "null pin");
        require(
                !TakyaIntegritySignals.expectedProbeHolds(0x4000 | (40 << 8), pin, null),
                "past the end");
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
