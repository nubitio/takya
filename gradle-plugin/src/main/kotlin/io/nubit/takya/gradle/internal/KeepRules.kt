package io.nubit.takya.gradle.internal

/**
 * Canonical R8 keep rules. Keep in sync with `takya_mapping::generate_keep_rules`
 * and `takya keep-rules`.
 */
object KeepRules {
    val TEXT: String =
        """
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
        # Annotated code has to reach `takya protect` as its own method and with its
        # annotation. Without a rule R8 inlines small methods into their callers and,
        # in full mode, drops the annotations of anything that is not kept; the pass
        # then skips the method without a word. These rules only forbid optimising
        # the annotated item: renaming and removing unused code stay allowed.
        -keepclassmembers,allowobfuscation,allowshrinking class * {
            @io.nubit.takya.runtime.TakyaFlatten <methods>;
            @io.nubit.takya.runtime.TakyaVirtualize <methods>;
            @io.nubit.takya.runtime.TakyaObfuscateArithmetic <methods>;
            @io.nubit.takya.runtime.TakyaHideCalls <methods>;
            @io.nubit.takya.runtime.TakyaIntegrityProbe <methods>;
        }
        -keep,allowobfuscation,allowshrinking @io.nubit.takya.runtime.TakyaFlatten class * { <methods>; }
        -keep,allowobfuscation,allowshrinking @io.nubit.takya.runtime.TakyaVirtualize class * { <methods>; }
        -keep,allowobfuscation,allowshrinking @io.nubit.takya.runtime.TakyaObfuscateArithmetic class * { <methods>; }
        -keep,allowobfuscation,allowshrinking @io.nubit.takya.runtime.TakyaHideCalls class * { <methods>; }
        -keep,allowobfuscation,allowshrinking @io.nubit.takya.runtime.TakyaIntegrityProbe class * { <methods>; }
        # An encrypted class is only reached by name through TakyaClasses, so R8 sees
        # no use of it: keep it whole and under its own name.
        -keep @io.nubit.takya.runtime.TakyaEncryptClass class * { *; }

        # Runtime integrity + JNI. Native method names are the JNI ABI; R8 must not
        # strip or rename TakyaNativeBridge or its native methods.
        -keep class io.nubit.takya.runtime.TakyaIntegrity { *; }
        -keep class io.nubit.takya.runtime.TakyaIntegrity${'$'}Callback { *; }
        -keep class io.nubit.takya.runtime.TakyaIntegrityResult { *; }
        -keep class io.nubit.takya.runtime.TakyaIntegrityPolicy { *; }
        -keep class io.nubit.takya.runtime.TakyaIntegrityException { *; }
        -keep class io.nubit.takya.runtime.TakyaIntegrityManifest { *; }
        -keep class io.nubit.takya.runtime.TakyaIntegrityPin { *; }
        -keep class io.nubit.takya.runtime.TakyaIntegritySignals { *; }
        -keep class io.nubit.takya.runtime.TakyaScreenGuard { *; }
        -keep class io.nubit.takya.runtime.TakyaScreenGuard${'$'}ScreenCaptureListener { *; }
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
        -keep class io.nubit.takya.runtime.TakyaAttestationResult${'$'}Status { *; }

        # Opt-in self-hosted threat telemetry. Off unless the developer pins an endpoint.
        -keep class io.nubit.takya.runtime.TakyaTelemetry { *; }

        # Distributed integrity probes and encrypted assets (ADR-015).
        -keep class io.nubit.takya.runtime.TakyaAssets { *; }
        -keep class io.nubit.takya.runtime.TakyaAssetInputStream { *; }
        -keepclassmembers class io.nubit.takya.runtime.TakyaIntegrity {
            public static void probe(int);
            public static void probeExpected(int);
        }

        # Code virtualization (ADR-017).
        -keep class io.nubit.takya.runtime.TakyaVm { *; }
        -keep class io.nubit.takya.runtime.TakyaVmVault { *; }
        # MBA arithmetic obfuscation and call hiding (ADR-016).
        -keep class io.nubit.takya.runtime.TakyaCalls { *; }
        -keep class io.nubit.takya.runtime.TakyaCallTrampoline { *; }
        # Class encryption (ADR-022).
        -keep class io.nubit.takya.runtime.TakyaClasses { *; }
        -keep class io.nubit.takya.runtime.TakyaClasses${'$'}StubHidingParent { *; }
        -keep class io.nubit.takya.runtime.TakyaClassVault { *; }
        -keepclassmembers class io.nubit.takya.runtime.TakyaClassVault {
            public static byte[] PAYLOAD;
            public static byte[] KEY;
            public static byte[] BIND;
            public static byte[] HASH;
            public static byte[] NAMES;
            public static int MODE;
        }

        """.trimIndent() + "\n"
}
