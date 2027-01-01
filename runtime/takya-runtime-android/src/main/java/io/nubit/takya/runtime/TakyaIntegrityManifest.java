package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.List;

/**
 * Compact {@code takya-integrity/v1} manifest parser. Kept free of Android APIs
 * so host JVM tests can load it without the Android SDK.
 */
public final class TakyaIntegrityManifest {
    public final TakyaIntegrityPolicy policy;
    public final String expectedCertSha256;
    public final boolean checkSignature;
    public final boolean checkDex;
    public final boolean checkDebug;
    public final boolean enableJni;
    public final boolean checkRoot;
    public final boolean checkHooking;
    public final boolean checkEmulator;
    public final boolean checkOverlay;
    public final boolean checkAccessibility;
    public final boolean checkScreenCapture;
    public final boolean checkAppClone;
    public final boolean checkDeveloperOptions;
    public final boolean checkVpn;
    public final boolean checkRootHiding;
    public final boolean checkMalware;
    public final List<String> accessibilityAllowlist;
    public final List<String> dexNames;
    public final List<String> dexHashes;

    TakyaIntegrityManifest(
            TakyaIntegrityPolicy policy,
            String expectedCertSha256,
            boolean checkSignature,
            boolean checkDex,
            boolean checkDebug,
            boolean enableJni,
            boolean checkRoot,
            boolean checkHooking,
            boolean checkEmulator,
            boolean checkOverlay,
            boolean checkAccessibility,
            boolean checkScreenCapture,
            boolean checkAppClone,
            boolean checkDeveloperOptions,
            boolean checkVpn,
            boolean checkRootHiding,
            boolean checkMalware,
            List<String> accessibilityAllowlist,
            List<String> dexNames,
            List<String> dexHashes) {
        this.policy = policy;
        this.expectedCertSha256 = expectedCertSha256;
        this.checkSignature = checkSignature;
        this.checkDex = checkDex;
        this.checkDebug = checkDebug;
        this.enableJni = enableJni;
        this.checkRoot = checkRoot;
        this.checkHooking = checkHooking;
        this.checkEmulator = checkEmulator;
        this.checkOverlay = checkOverlay;
        this.checkAccessibility = checkAccessibility;
        this.checkScreenCapture = checkScreenCapture;
        this.checkAppClone = checkAppClone;
        this.checkDeveloperOptions = checkDeveloperOptions;
        this.checkVpn = checkVpn;
        this.checkRootHiding = checkRootHiding;
        this.checkMalware = checkMalware;
        this.accessibilityAllowlist = accessibilityAllowlist;
        this.dexNames = dexNames;
        this.dexHashes = dexHashes;
    }

    public static TakyaIntegrityManifest parse(String json) {
        String schema = stringField(json, "schema");
        if (schema != null && !"takya-integrity/v1".equals(schema)) {
            throw new IllegalStateException("unsupported integrity schema " + schema);
        }
        TakyaIntegrityPolicy policy = TakyaIntegrityPolicy.fromManifest(stringField(json, "policy"));
        String cert = stringField(json, "expectedCertSha256");
        boolean checkSignature = boolField(json, "checkSignature", true);
        boolean checkDex = boolField(json, "checkDex", true);
        boolean checkDebug = boolField(json, "checkDebug", true);
        boolean enableJni = boolField(json, "enableJni", true);
        boolean checkRoot = boolField(json, "checkRoot", false);
        boolean checkHooking = boolField(json, "checkHooking", false);
        boolean checkEmulator = boolField(json, "checkEmulator", false);
        boolean checkOverlay = boolField(json, "checkOverlay", false);
        boolean checkAccessibility = boolField(json, "checkAccessibility", false);
        boolean checkScreenCapture = boolField(json, "checkScreenCapture", false);
        boolean checkAppClone = boolField(json, "checkAppClone", false);
        boolean checkDeveloperOptions = boolField(json, "checkDeveloperOptions", false);
        boolean checkVpn = boolField(json, "checkVpn", false);
        boolean checkRootHiding = boolField(json, "checkRootHiding", false);
        boolean checkMalware = boolField(json, "checkMalware", false);
        List<String> allowlist = stringArrayField(json, "accessibilityAllowlist");
        List<String> names = new ArrayList<String>();
        List<String> hashes = new ArrayList<String>();
        parseDexArray(json, names, hashes);
        return new TakyaIntegrityManifest(
                policy,
                cert,
                checkSignature,
                checkDex,
                checkDebug,
                enableJni,
                checkRoot,
                checkHooking,
                checkEmulator,
                checkOverlay,
                checkAccessibility,
                checkScreenCapture,
                checkAppClone,
                checkDeveloperOptions,
                checkVpn,
                checkRootHiding,
                checkMalware,
                allowlist,
                names,
                hashes);
    }

    /** AAB manifests list {@code base/dex/classes.dex}; installed APKs use {@code classes.dex}. */
    /**
     * Installed APK paths whose {@code classes*.dex} entries are hashed: the base
     * {@code sourceDir} plus every non-empty {@code splitSourceDirs} entry.
     */
    public static List<String> apkPathsForDexCheck(String sourceDir, String[] splitSourceDirs) {
        List<String> apkPaths = new ArrayList<String>();
        if (sourceDir != null && !sourceDir.isEmpty()) {
            apkPaths.add(sourceDir);
        }
        if (splitSourceDirs != null) {
            for (int i = 0; i < splitSourceDirs.length; i++) {
                if (splitSourceDirs[i] != null && !splitSourceDirs[i].isEmpty()) {
                    apkPaths.add(splitSourceDirs[i]);
                }
            }
        }
        return apkPaths;
    }

    public static String apkDexName(String listed) {
        int slash = listed.lastIndexOf('/');
        return slash >= 0 ? listed.substring(slash + 1) : listed;
    }

    public static boolean isRootClassesDex(String name) {
        if (name.indexOf('/') >= 0) {
            return false;
        }
        if ("classes.dex".equals(name)) {
            return true;
        }
        if (name.startsWith("classes") && name.endsWith(".dex") && name.length() > "classes.dex".length()) {
            for (int i = "classes".length(); i < name.length() - 4; i++) {
                char ch = name.charAt(i);
                if (ch < '0' || ch > '9') {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    private static void parseDexArray(String json, List<String> names, List<String> hashes) {
        int dex = json.indexOf("\"dex\"");
        if (dex < 0) {
            return;
        }
        int bracket = json.indexOf('[', dex);
        int end = json.lastIndexOf(']');
        if (bracket < 0 || end < 0) {
            return;
        }
        String array = json.substring(bracket, end);
        int cursor = 0;
        while (true) {
            int nameKey = array.indexOf("\"name\"", cursor);
            int hashKey = array.indexOf("\"sha256\"", cursor);
            if (nameKey < 0 || hashKey < 0) {
                break;
            }
            String name = quotedAfter(array, nameKey);
            String hash = quotedAfter(array, hashKey);
            if (name != null && hash != null) {
                names.add(name);
                hashes.add(hash);
            }
            cursor = Math.max(nameKey, hashKey) + 8;
        }
    }

    private static String stringField(String json, String key) {
        int idx = json.indexOf("\"" + key + "\"");
        if (idx < 0) {
            return null;
        }
        return quotedAfter(json, idx);
    }

    private static boolean boolField(String json, String key, boolean fallback) {
        int idx = json.indexOf("\"" + key + "\"");
        if (idx < 0) {
            return fallback;
        }
        int colon = json.indexOf(':', idx);
        if (colon < 0) {
            return fallback;
        }
        String rest = json.substring(colon + 1).trim();
        if (rest.startsWith("true")) {
            return true;
        }
        if (rest.startsWith("false")) {
            return false;
        }
        return fallback;
    }

    private static List<String> stringArrayField(String json, String key) {
        List<String> values = new ArrayList<String>();
        int idx = json.indexOf("\"" + key + "\"");
        if (idx < 0) {
            return values;
        }
        int bracket = json.indexOf('[', idx);
        int end = json.indexOf(']', bracket + 1);
        if (bracket < 0 || end < 0) {
            return values;
        }
        String array = json.substring(bracket + 1, end);
        int cursor = 0;
        while (true) {
            int first = array.indexOf('"', cursor);
            if (first < 0) {
                break;
            }
            int second = array.indexOf('"', first + 1);
            if (second < 0) {
                break;
            }
            values.add(array.substring(first + 1, second));
            cursor = second + 1;
        }
        return values;
    }

    private static String quotedAfter(String json, int keyIndex) {
        int colon = json.indexOf(':', keyIndex);
        if (colon < 0) {
            return null;
        }
        int first = json.indexOf('"', colon + 1);
        if (first < 0) {
            return null;
        }
        int second = json.indexOf('"', first + 1);
        if (second < 0) {
            return null;
        }
        return json.substring(first + 1, second);
    }
}
