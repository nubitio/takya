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
        if (manifest.checkRoot || manifest.checkHooking || manifest.checkEmulator) {
            throw new AssertionError("legacy manifests must leave environment checks off");
        }
        if (manifest.checkOverlay
                || manifest.checkAccessibility
                || manifest.checkScreenCapture
                || manifest.checkAppClone
                || manifest.checkDeveloperOptions
                || manifest.checkVpn) {
            throw new AssertionError("legacy manifests must leave on-screen checks off");
        }
        TakyaIntegrityManifest enabled =
                TakyaIntegrityManifest.parse(
                        json.replace(
                                "\"enableJni\":true",
                                "\"enableJni\":true,\"checkRoot\":true,\"checkHooking\":true,\"checkEmulator\":true"));
        if (!enabled.checkRoot || !enabled.checkHooking || !enabled.checkEmulator) {
            throw new AssertionError("environment checks not parsed");
        }
        TakyaIntegrityManifest screen =
                TakyaIntegrityManifest.parse(
                        json.replace(
                                "\"enableJni\":true",
                                "\"enableJni\":true,\"checkOverlay\":true,\"checkAccessibility\":true,"
                                        + "\"checkScreenCapture\":true,\"checkAppClone\":true,"
                                        + "\"checkDeveloperOptions\":true,\"checkVpn\":true,"
                                        + "\"accessibilityAllowlist\":[\"com.example.reader\"]"));
        if (!screen.checkOverlay
                || !screen.checkAccessibility
                || !screen.checkScreenCapture
                || !screen.checkAppClone
                || !screen.checkDeveloperOptions
                || !screen.checkVpn) {
            throw new AssertionError("on-screen checks not parsed");
        }
        if (screen.accessibilityAllowlist.size() != 1
                || !"com.example.reader".equals(screen.accessibilityAllowlist.get(0))) {
            throw new AssertionError("accessibility allowlist not parsed");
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
        java.util.List<String> paths =
                TakyaIntegrityManifest.apkPathsForDexCheck(
                        "/data/app/base.apk",
                        new String[] {"/data/app/split_config.apk", "", null});
        if (paths.size() != 2
                || !"/data/app/base.apk".equals(paths.get(0))
                || !"/data/app/split_config.apk".equals(paths.get(1))) {
            throw new AssertionError("splitSourceDirs were not included in the DEX hash set: " + paths);
        }
        System.out.println("OK parsed integrity manifest with " + manifest.dexNames.size() + " dex entries");
    }
}
