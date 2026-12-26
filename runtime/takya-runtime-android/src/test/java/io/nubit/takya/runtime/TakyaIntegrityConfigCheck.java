package io.nubit.takya.runtime;

import java.util.Arrays;

/** Host JVM check of the pinned settings decoder and of policy selection. */
public final class TakyaIntegrityConfigCheck {
    public static void main(String[] args) {
        // Same bytes as the Rust test in takya-passes/src/pin.rs.
        byte[] blob = new byte[38];
        Arrays.fill(blob, (byte) 0xab);
        System.arraycopy(new byte[] {'T', 'K', 'I', '1', 2, 0x0b}, 0, blob, 0, 6);

        TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(blob);
        require(config != null, "pinned blob parses");
        require(config.policy == TakyaIntegrityPolicy.FAIL_FAST, "policy");
        require(config.checkSignature && config.checkDex && config.enableJni, "enabled checks");
        require(!config.checkDebug, "disabled check");
        require(
                !config.checkRoot && !config.checkHooking && !config.checkEmulator,
                "legacy pin leaves environment checks off");
        require(config.expectedCertSha256.equals(new String(new char[32]).replace("\0", "ab")), "cert");

        byte[] envBlob = new byte[38];
        envBlob[0] = 'T';
        envBlob[1] = 'K';
        envBlob[2] = 'I';
        envBlob[3] = '1';
        envBlob[4] = 0;
        envBlob[5] = 0x7f;
        TakyaIntegrityConfig env = TakyaIntegrityConfig.parse(envBlob);
        require(env != null, "environment pin parses");
        require(env.checkRoot && env.checkHooking && env.checkEmulator, "environment flags");
        require(env.checkSignature && env.checkDex && env.checkDebug && env.enableJni, "legacy flags stay on");
        require(TakyaIntegrityConfig.parse(new byte[0]) == null, "stub is not pinned");
        require(TakyaIntegrityConfig.parse(new byte[38]) == null, "zeros are not pinned");

        require(
                TakyaIntegrityConfig.policyOf(config) == TakyaIntegrityPolicy.FAIL_FAST,
                "fail_fast stays fail_fast when the JSON manifest is missing or rewritten");
        require(
                TakyaIntegrityConfig.policyOf(null) == TakyaIntegrityPolicy.REPORT_ONLY,
                "missing pin falls back to report_only");

        require(policyBlob(0).policy == TakyaIntegrityPolicy.REPORT_ONLY, "report_only");
        require(policyBlob(1).policy == TakyaIntegrityPolicy.CALLBACK, "callback");
        require(policyBlob(2).policy == TakyaIntegrityPolicy.FAIL_FAST, "fail_fast");
        require(
                TakyaIntegrityConfig.policyOf(policyBlob(1)) == TakyaIntegrityPolicy.CALLBACK,
                "callback policy is taken from the pin");
        require(
                TakyaIntegrityConfig.policyOf(policyBlob(0)) == TakyaIntegrityPolicy.REPORT_ONLY,
                "report_only policy is taken from the pin");

        System.out.println("TakyaIntegrityConfigCheck OK");
    }

    private static TakyaIntegrityConfig policyBlob(int policy) {
        byte[] blob = new byte[38];
        blob[0] = 'T';
        blob[1] = 'K';
        blob[2] = 'I';
        blob[3] = '1';
        blob[4] = (byte) policy;
        blob[5] = 0x0f;
        TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(blob);
        require(config != null, "policy blob " + policy);
        return config;
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
