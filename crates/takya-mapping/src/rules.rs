/// Generate the ProGuard/R8 `-keep` rules required by the Takya runtime.
pub fn generate_keep_rules() -> String {
    "\
# Takya runtime keep rules (generated)
# Preserve the string decoder, payload vault and control annotation so R8
# cannot rename or strip the post-R8 injection points.

-keep class io.nubit.takya.runtime.TakyaStrings {
    public static java.lang.String d(int, int);
    *;
}
-keepclassmembers class io.nubit.takya.runtime.TakyaStrings {
    public static java.lang.String d(int, int);
}
-keep class io.nubit.takya.runtime.TakyaStringVault { *; }
-keepclassmembers class io.nubit.takya.runtime.TakyaStringVault {
    public static byte[] KEY;
    public static byte[] PAYLOAD;
    public static byte[] NONCE;
    public static byte[] BIND;
    public static int MODE;
}
# Signature-bound key recovery (ADR-011).
-keep class io.nubit.takya.runtime.TakyaSignature { *; }
-keep @interface io.nubit.takya.runtime.TakyaKeep
-keep @interface io.nubit.takya.runtime.TakyaFlatten
-keep @interface io.nubit.takya.runtime.TakyaEncrypt
-keep @interface io.nubit.takya.runtime.TakyaIntegrityProbe
-keep @interface io.nubit.takya.runtime.TakyaVirtualize
-keep @interface io.nubit.takya.runtime.TakyaObfuscateArithmetic
-keep @interface io.nubit.takya.runtime.TakyaHideCalls
-keep @interface io.nubit.takya.runtime.TakyaEncryptClass
-keepattributes RuntimeVisibleAnnotations,RuntimeInvisibleAnnotations,AnnotationDefault
-keepclassmembers class * {
    @io.nubit.takya.runtime.TakyaKeep *;
}
-keep @io.nubit.takya.runtime.TakyaKeep class * { *; }

# Runtime integrity + JNI. Native method names are the JNI ABI; R8 must not
# strip or rename TakyaNativeBridge or its native methods.
-keep class io.nubit.takya.runtime.TakyaIntegrity { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrity$Callback { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrityResult { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrityPolicy { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrityException { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrityManifest { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrityPin { *; }
-keep class io.nubit.takya.runtime.TakyaIntegritySignals { *; }
-keep class io.nubit.takya.runtime.TakyaScreenGuard { *; }
-keep class io.nubit.takya.runtime.TakyaScreenGuard$ScreenCaptureListener { *; }
-keep class io.nubit.takya.runtime.TakyaScreenSignals { *; }
-keep class io.nubit.takya.runtime.TakyaRootHidingSignals { *; }
-keep class io.nubit.takya.runtime.TakyaMalwareSignals { *; }
-keep class io.nubit.takya.runtime.TakyaNativeBridge { *; }
-keepclasseswithmembernames class io.nubit.takya.runtime.TakyaNativeBridge {
    native <methods>;
}

# Key Attestation client helper. Verification stays on the backend.
-keep class io.nubit.takya.runtime.TakyaKeyAttestation { *; }
-keep class io.nubit.takya.runtime.TakyaAttestationOptions { *; }
-keep class io.nubit.takya.runtime.TakyaAttestationResult { *; }
-keep class io.nubit.takya.runtime.TakyaAttestationResult$Status { *; }

# Opt-in self-hosted threat telemetry. Off unless the developer pins an endpoint.
-keep class io.nubit.takya.runtime.TakyaTelemetry { *; }

# Distributed integrity probes and encrypted assets (ADR-015).
-keep class io.nubit.takya.runtime.TakyaAssets { *; }
-keep class io.nubit.takya.runtime.TakyaAssetInputStream { *; }
-keepclassmembers class io.nubit.takya.runtime.TakyaIntegrity {
    public static void probe(int);
}

# Code virtualization (ADR-017).
-keep class io.nubit.takya.runtime.TakyaVm { *; }
-keep class io.nubit.takya.runtime.TakyaVmVault { *; }
# MBA arithmetic obfuscation and call hiding (ADR-016).
-keep class io.nubit.takya.runtime.TakyaCalls { *; }
-keep class io.nubit.takya.runtime.TakyaCallTrampoline { *; }
# Class encryption (ADR-022).
-keep class io.nubit.takya.runtime.TakyaClasses { *; }
-keep class io.nubit.takya.runtime.TakyaClasses$EncryptedLoader { *; }
-keep class io.nubit.takya.runtime.TakyaClassVault { *; }
-keepclassmembers class io.nubit.takya.runtime.TakyaClassVault {
    public static byte[] PAYLOAD;
    public static byte[] KEY;
    public static byte[] BIND;
    public static byte[] HASH;
    public static byte[] NAMES;
    public static int MODE;
}
"
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_rules_preserve_runtime_entry_points() {
        let rules = generate_keep_rules();
        assert!(rules.contains("io.nubit.takya.runtime.TakyaStrings"));
        assert!(rules.contains("d(int, int)"));
        assert!(rules.contains("TakyaStringVault"));
        assert!(rules.contains("io.nubit.takya.runtime.TakyaKeep"));
        assert!(rules.contains("PAYLOAD"));
        assert!(rules.contains("io.nubit.takya.runtime.TakyaIntegrity"));
        assert!(rules.contains("TakyaIntegrityResult"));
        assert!(rules.contains("TakyaIntegrityPolicy"));
        assert!(rules.contains("TakyaIntegrityPin"));
        assert!(rules.contains("TakyaIntegritySignals"));
        assert!(rules.contains("TakyaScreenGuard"));
        assert!(rules.contains("TakyaScreenSignals"));
        assert!(rules.contains("TakyaNativeBridge"));
        assert!(rules.contains("native <methods>"));
        assert!(rules.contains("TakyaKeyAttestation"));
        assert!(rules.contains("TakyaAttestationOptions"));
        assert!(rules.contains("TakyaAttestationResult"));
        assert!(rules.contains("TakyaTelemetry"));
        assert!(rules.contains("TakyaObfuscateArithmetic"));
        assert!(rules.contains("TakyaHideCalls"));
        assert!(rules.contains("TakyaCalls"));
        assert!(rules.contains("TakyaEncryptClass"));
        assert!(rules.contains("TakyaClasses"));
        assert!(rules.contains("TakyaClassVault"));
    }
}
