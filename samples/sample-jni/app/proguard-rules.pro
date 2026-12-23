-keep class io.nubit.takya.samplejni.MainActivity { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrity { *; }
-keep class io.nubit.takya.runtime.TakyaNativeBridge { *; }
-keepclasseswithmembernames class io.nubit.takya.runtime.TakyaNativeBridge {
    native <methods>;
}
