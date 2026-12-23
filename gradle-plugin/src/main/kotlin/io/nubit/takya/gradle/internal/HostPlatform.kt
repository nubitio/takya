package io.nubit.takya.gradle.internal

object HostPlatform {
    fun classifier(
        osName: String = System.getProperty("os.name").orEmpty(),
        osArch: String = System.getProperty("os.arch").orEmpty(),
    ): String {
        val os = osName.lowercase()
        val arch = osArch.lowercase()
        val osPart =
            when {
                os.contains("linux") -> "linux"
                os.contains("mac") || os.contains("darwin") -> "macos"
                os.contains("windows") -> "windows"
                else -> throw IllegalStateException("Unsupported operating system for Takya CLI: $osName")
            }
        val archPart =
            when (arch) {
                "amd64", "x86_64", "x64" -> "x86_64"
                "aarch64", "arm64" -> "aarch64"
                else -> throw IllegalStateException("Unsupported CPU architecture for Takya CLI: $osArch")
            }
        val classifier = "$osPart-$archPart"
        val supported =
            setOf(
                "linux-x86_64",
                "linux-aarch64",
                "macos-aarch64",
                "macos-x86_64",
                "windows-x86_64",
                "windows-aarch64",
            )
        if (classifier !in supported) {
            throw IllegalStateException("No Takya CLI classifier for $classifier")
        }
        return classifier
    }

    fun binaryFileName(classifier: String = classifier()): String =
        if (classifier.startsWith("windows")) "takya.exe" else "takya"
}
