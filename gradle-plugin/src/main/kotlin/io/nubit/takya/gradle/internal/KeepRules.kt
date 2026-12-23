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
            public static java.lang.String d(int);
            *;
        }
        -keepclassmembers class io.nubit.takya.runtime.TakyaStrings {
            public static java.lang.String d(int);
        }
        -keep class io.nubit.takya.runtime.TakyaStringVault { *; }
        -keepclassmembers class io.nubit.takya.runtime.TakyaStringVault {
            public static byte[] KEY;
            public static byte[] PAYLOAD;
        }
        -keep @interface io.nubit.takya.runtime.TakyaKeep
        -keepattributes RuntimeVisibleAnnotations,RuntimeInvisibleAnnotations,AnnotationDefault
        -keepclassmembers class * {
            @io.nubit.takya.runtime.TakyaKeep *;
        }
        -keep @io.nubit.takya.runtime.TakyaKeep class * { *; }

        """.trimIndent() + "\n"
}
