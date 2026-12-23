package io.nubit.takya.gradle.internal

/**
 * Maven / GitHub Release coordinates for `takya-runtime-android`.
 *
 * Keep in sync with `runtime/takya-runtime-android/build.gradle.kts`,
 * `.github/workflows/release.yml` and `RELEASING.md`.
 */
object RuntimeArtifacts {
    const val GROUP: String = "io.nubit.takya"
    const val ARTIFACT: String = "takya-runtime-android"

    fun mavenCoordinate(version: String): String = "$GROUP:$ARTIFACT:${mavenVersion(version)}"

    fun mavenVersion(version: String): String = version.removePrefix("v")

    fun releaseAarName(version: String): String = "takya-runtime-android-${releaseTag(version)}.aar"

    fun releaseTag(version: String): String = if (version.startsWith("v")) version else "v$version"

    fun jniLibName(version: String, abi: String): String =
        "libtakya_runtime_jni-${releaseTag(version)}-$abi.so"
}
