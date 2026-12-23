package io.nubit.takya.runtime;

/** Host-side parser check for the compact integrity manifest. */
public final class TakyaIntegrityManifestCheck {
    public static void main(String[] args) {
        String json =
                "{\"schema\":\"takya-integrity/v1\",\"policy\":\"fail_fast\","
                        + "\"expectedCertSha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
                        + "\"checks\":{\"checkSignature\":true,\"checkDex\":true,\"checkDebug\":true,\"enableJni\":true},"
                        + "\"dex\":[{\"name\":\"classes.dex\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":12},"
                        + "{\"name\":\"base/dex/classes2.dex\",\"sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":8}]}\n";
        TakyaIntegrityManifest manifest = TakyaIntegrityManifest.parse(json);
        if (manifest.policy != TakyaIntegrityPolicy.FAIL_FAST) {
            throw new AssertionError("policy " + manifest.policy);
        }
        if (!manifest.checkSignature || !manifest.checkDex || !manifest.checkDebug || !manifest.enableJni) {
            throw new AssertionError("checks not parsed");
        }
        if (manifest.dexNames.size() != 2) {
            throw new AssertionError("dex count " + manifest.dexNames.size());
        }
        if (!"classes2.dex".equals(TakyaIntegrityManifest.apkDexName(manifest.dexNames.get(1)))) {
            throw new AssertionError("AAB dex path was not reduced to the APK entry name");
        }
        if (!TakyaIntegrityManifest.isRootClassesDex("classes2.dex")
                || TakyaIntegrityManifest.isRootClassesDex("assets/classes.dex")) {
            throw new AssertionError("classes*.dex matcher is wrong");
        }
        System.out.println("OK parsed integrity manifest with " + manifest.dexNames.size() + " dex entries");
    }
}
