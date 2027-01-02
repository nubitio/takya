package io.nubit.takya.gradle.internal

import org.gradle.api.GradleException
import org.gradle.api.logging.Logger
import org.gradle.process.ExecOperations
import org.gradle.process.ExecSpec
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
    private const val STORE_PASS_ENV = "TAKYA_SIGNING_STORE_PASS"
    private const val KEY_PASS_ENV = "TAKYA_SIGNING_KEY_PASS"

    /** Passwords travel in the environment: command-line arguments are visible to every local user. */
    private fun ExecSpec.passwords(request: SigningRequest) {
        request.keystorePassword?.let { environment(STORE_PASS_ENV, it) }
        request.keyPassword?.let { environment(KEY_PASS_ENV, it) }
    }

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
            throw GradleException(
                "Takya: signing enabled but zipalign/apksigner were not found. Refusing to leave APK ${apk.name} unsigned.",
            )
        }
        if (keystore == null || !keystore.isFile || request.keyAlias.isNullOrBlank()) {
            throw GradleException(
                "Takya: signing enabled but keystore/alias are missing. Refusing to leave APK ${apk.name} unsigned.",
            )
        }
        val aligned = File(apk.parentFile, apk.nameWithoutExtension + "-aligned.apk")
        val sixteenKb =
            execOperations.exec { spec ->
                spec.commandLine(zipalignCommand(zipalign, apk, aligned, sixteenKbPages = true))
                spec.isIgnoreExitValue = true
            }
        if (sixteenKb.exitValue != 0) {
            // A zipalign older than build-tools 35 has no -P and exits with its usage text.
            logger.warn(
                "Takya: {} could not align APK {} for 16 KB pages; aligning for 4 KB pages instead. " +
                    "Google Play asks for 16 KB: use build-tools 35 or newer.",
                zipalign.name,
                apk.name,
            )
            execOperations.exec { spec ->
                spec.commandLine(zipalignCommand(zipalign, apk, aligned, sixteenKbPages = false))
            }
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
        if (request.keystorePassword != null) {
            args += listOf("--ks-pass", "env:$STORE_PASS_ENV")
        }
        if (request.keyPassword != null) {
            args += listOf("--key-pass", "env:$KEY_PASS_ENV")
        }
        args += apk.absolutePath
        execOperations.exec { spec ->
            spec.commandLine(args)
            spec.passwords(request)
        }
        logger.lifecycle("Takya: re-signed APK {} with apksigner", apk.name)
    }

    /**
     * `takya protect` writes the APK again, so its stored `.so` files are no longer page-aligned,
     * and Android refuses to install an APK with `extractNativeLibs="false"` in that state.
     * `-P 16` aligns them for 16 KB pages, which Google Play asks for and 4 KB devices accept;
     * `-p` is the 4 KB alignment that a zipalign without `-P` still has. An apksigner of
     * build-tools 35 or newer aligns them to 16 KB again when it signs; an older one does not.
     */
    internal fun zipalignCommand(
        zipalign: File,
        apk: File,
        aligned: File,
        sixteenKbPages: Boolean,
    ): List<String> =
        listOf(zipalign.absolutePath) +
            (if (sixteenKbPages) listOf("-P", "16") else listOf("-p")) +
            listOf("-f", "4", apk.absolutePath, aligned.absolutePath)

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
            throw GradleException(
                "Takya: signing enabled but jarsigner was not found. Refusing to leave AAB ${bundle.name} unsigned.",
            )
        }
        if (keystore == null || !keystore.isFile || request.keyAlias.isNullOrBlank()) {
            throw GradleException(
                "Takya: signing enabled but keystore/alias are missing. Refusing to leave AAB ${bundle.name} unsigned.",
            )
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
        if (request.keystorePassword != null) {
            args += listOf("-storepass:env", STORE_PASS_ENV)
        }
        if (request.keyPassword != null) {
            args += listOf("-keypass:env", KEY_PASS_ENV)
        }
        args += bundle.absolutePath
        args += request.keyAlias
        execOperations.exec { spec ->
            spec.commandLine(args)
            spec.passwords(request)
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
