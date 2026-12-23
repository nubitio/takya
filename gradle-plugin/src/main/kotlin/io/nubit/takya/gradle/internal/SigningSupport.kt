package io.nubit.takya.gradle.internal

import org.gradle.api.logging.Logger
import org.gradle.process.ExecOperations
import java.io.File

data class SigningRequest(
    val enabled: Boolean,
    val keystoreFile: File?,
    val keystorePassword: String?,
    val keyAlias: String?,
    val keyPassword: String?,
    val zipalign: File?,
    val apksigner: File?,
    val jarsigner: File?,
)

object SigningSupport {
    fun resignApk(
        execOperations: ExecOperations,
        apk: File,
        request: SigningRequest,
        logger: Logger,
    ) {
        if (!request.enabled) {
            logger.lifecycle(
                "Takya: APK {} left unsigned after rewrite. Enable takya.variants.signing or re-sign with zipalign + apksigner.",
                apk.name,
            )
            return
        }
        val zipalign = request.zipalign
        val apksigner = request.apksigner
        val keystore = request.keystoreFile
        if (zipalign == null || !zipalign.isFile || apksigner == null || !apksigner.isFile) {
            logger.warn(
                "Takya: signing enabled but zipalign/apksigner were not found. APK {} remains unsigned.",
                apk.name,
            )
            return
        }
        if (keystore == null || !keystore.isFile || request.keyAlias.isNullOrBlank()) {
            logger.warn(
                "Takya: signing enabled but keystore/alias are missing. APK {} remains unsigned.",
                apk.name,
            )
            return
        }
        val aligned = File(apk.parentFile, apk.nameWithoutExtension + "-aligned.apk")
        execOperations.exec { spec ->
            spec.commandLine(
                zipalign.absolutePath,
                "-p",
                "-f",
                "4",
                apk.absolutePath,
                aligned.absolutePath,
            )
        }
        aligned.copyTo(apk, overwrite = true)
        aligned.delete()
        val args =
            mutableListOf(
                apksigner.absolutePath,
                "sign",
                "--ks",
                keystore.absolutePath,
                "--ks-key-alias",
                request.keyAlias,
            )
        request.keystorePassword?.let {
            args += listOf("--ks-pass", "pass:$it")
        }
        request.keyPassword?.let {
            args += listOf("--key-pass", "pass:$it")
        }
        args += apk.absolutePath
        execOperations.exec { spec ->
            spec.commandLine(args)
        }
        logger.lifecycle("Takya: re-signed APK {} with apksigner", apk.name)
    }

    fun resignAab(
        execOperations: ExecOperations,
        bundle: File,
        request: SigningRequest,
        logger: Logger,
    ) {
        if (!request.enabled) {
            logger.lifecycle(
                "Takya: AAB {} left unsigned after rewrite. Enable takya.variants.signing or re-sign with jarsigner.",
                bundle.name,
            )
            return
        }
        val jarsigner = request.jarsigner
        val keystore = request.keystoreFile
        if (jarsigner == null || !jarsigner.isFile) {
            logger.warn(
                "Takya: signing enabled but jarsigner was not found. AAB {} remains unsigned.",
                bundle.name,
            )
            return
        }
        if (keystore == null || !keystore.isFile || request.keyAlias.isNullOrBlank()) {
            logger.warn(
                "Takya: signing enabled but keystore/alias are missing. AAB {} remains unsigned.",
                bundle.name,
            )
            return
        }
        val args =
            mutableListOf(
                jarsigner.absolutePath,
                "-keystore",
                keystore.absolutePath,
                "-sigalg",
                "SHA256withRSA",
                "-digestalg",
                "SHA-256",
            )
        request.keystorePassword?.let {
            args += listOf("-storepass", it)
        }
        request.keyPassword?.let {
            args += listOf("-keypass", it)
        }
        args += bundle.absolutePath
        args += request.keyAlias
        execOperations.exec { spec ->
            spec.commandLine(args)
        }
        logger.lifecycle("Takya: re-signed AAB {} with jarsigner", bundle.name)
    }

    fun findBuildTool(sdkDir: File?, explicit: File?, tool: String): File? {
        if (explicit != null && explicit.isFile) {
            return explicit
        }
        if (sdkDir == null || !sdkDir.isDirectory) {
            return findOnPath(tool)
        }
        val buildTools = File(sdkDir, "build-tools")
        val versions =
            buildTools.listFiles()?.filter { it.isDirectory }?.sortedByDescending { it.name }.orEmpty()
        for (version in versions) {
            val candidate = File(version, tool)
            if (candidate.isFile) {
                return candidate
            }
            val bat = File(version, "$tool.bat")
            if (bat.isFile) {
                return bat
            }
        }
        return findOnPath(tool)
    }

    fun findJarsigner(explicit: File?): File? {
        if (explicit != null && explicit.isFile) {
            return explicit
        }
        val javaHome = System.getProperty("java.home")
        if (javaHome != null) {
            val candidate = File(javaHome, "bin/jarsigner")
            if (candidate.isFile) {
                return candidate
            }
            val exe = File(javaHome, "bin/jarsigner.exe")
            if (exe.isFile) {
                return exe
            }
        }
        return findOnPath("jarsigner")
    }

    fun resolveSdkDir(configured: File?): File? {
        if (configured != null && configured.isDirectory) {
            return configured
        }
        val env =
            System.getenv("ANDROID_HOME")
                ?: System.getenv("ANDROID_SDK_ROOT")
        if (!env.isNullOrBlank()) {
            val dir = File(env)
            if (dir.isDirectory) {
                return dir
            }
        }
        return null
    }

    private fun findOnPath(tool: String): File? {
        val path = System.getenv("PATH") ?: return null
        val names = listOf(tool, "$tool.bat", "$tool.exe")
        for (dir in path.split(File.pathSeparator)) {
            for (name in names) {
                val candidate = File(dir, name)
                if (candidate.isFile) {
                    return candidate
                }
            }
        }
        return null
    }
}
