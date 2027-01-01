# Keep the sample activity and the secret holder so R8 cannot inline literals into AndroidX.
-keep class io.nubit.takya.sample.MainActivity { *; }
-keep class io.nubit.takya.sample.ApiClient { *; }
-keep class io.nubit.takya.sample.StringCases { *; }
-keep class io.nubit.takya.sample.Tier { *; }
-keep class io.nubit.takya.sample.FlattenCases { *; }
-keep class io.nubit.takya.sample.ArithmeticCases { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrity { *; }
-keep class io.nubit.takya.runtime.TakyaIntegrityPin { *; }
-keep class io.nubit.takya.runtime.TakyaNativeBridge { *; }
