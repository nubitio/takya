/// Generate the ProGuard/R8 `-keep` rules required by the Takya runtime.
pub fn generate_keep_rules() -> String {
    "\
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
        assert!(rules.contains("d(int)"));
        assert!(rules.contains("TakyaStringVault"));
        assert!(rules.contains("io.nubit.takya.runtime.TakyaKeep"));
        assert!(rules.contains("PAYLOAD"));
    }
}
