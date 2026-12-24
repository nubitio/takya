-keep class io.nubit.takya.samplejni.MainActivity { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrity { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrityPin { *; }
-keep class io.nubit.takya.runtime.TakyaNativeBridge { *; }
-keep class io.nubit.takya.runtime.TakyaStrings { *; }
-keep class io.nubit.takya.runtime.TakyaStringVault { *; }
-keepclasseswithmembernames class io.nubit.takya.runtime.TakyaNativeBridge {
    native <methods>;
}
