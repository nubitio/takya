# Keep the sample activity and the secret holder so R8 cannot inline literals into AndroidX.
-keep class io.nubit.takya.sample.MainActivity { *; }
-keep class io.nubit.takya.sample.ApiClient { *; }
