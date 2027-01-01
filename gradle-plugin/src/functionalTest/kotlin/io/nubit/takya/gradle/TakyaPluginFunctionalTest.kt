package io.nubit.takya.gradle

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class TakyaPluginFunctionalTest {
    @TempDir
    lateinit var projectDir: Path

    @Test
    fun dslKeepRulesConfigAndProtectApkAabWithConfigurationCache() {
        val cli = requiredFile("takya.cli.binary")
        val fixtureDex = requiredFile("takya.fixture.dex")
        val root = projectDir.toFile()
        val artifacts = File(root, "artifacts").apply { mkdirs() }
        val apk = File(artifacts, "app.apk")
        val aab = File(artifacts, "app.aab")
        writeApk(apk, fixtureDex.readBytes())
        writeAab(aab, fixtureDex.readBytes())

        File(root, "settings.gradle.kts").writeText("rootProject.name = \"takya-plugin-test\"\n")
        File(root, "build.gradle.kts").writeText(
            """
            plugins {
                id("io.nubit.takya")
            }

            takya {
                enabled.set(true)
                localBinaryPath.set(file("${cli.invariantSeparatorsPath}"))
                cliVersion.set("0.1.0")
                variants {
                    register("release") {
                        stringEncryption {
                            enabled.set(true)
                            includePackages.add("takya.fixtures")
                            minLength.set(1)
                            seed.set("74616b79612d737461676533")
                        }
                        resourceObfuscation {
                            enabled.set(false)
                            whitelist.add("drawable/ic_launcher*")
                        }
                        integrity {
                            enabled.set(false)
                            policy.set("report_only")
                            checkSignature.set(true)
                            checkDex.set(true)
                            checkDebug.set(true)
                            enableJni.set(true)
                        }
                        telemetry {
                            enabled.set(false)
                            sampling.set(100)
                            batchSize.set(8)
                        }
                        signing {
                            enabled.set(false)
                        }
                    }
                }
            }

            tasks.named<io.nubit.takya.gradle.tasks.TakyaProtectTask>("takyaProtect") {
                inputFile.set(layout.projectDirectory.file("artifacts/app.apk"))
                outputFile.set(layout.buildDirectory.file("takya/protected.apk"))
                artifactKind.set("apk")
            }

            tasks.register<io.nubit.takya.gradle.tasks.TakyaProtectTask>("takyaProtectAab") {
                inputFile.set(layout.projectDirectory.file("artifacts/app.aab"))
                outputFile.set(layout.buildDirectory.file("takya/protected.aab"))
                configFile.set(tasks.named<io.nubit.takya.gradle.tasks.GenerateTakyaConfigTask>("generateTakyaConfig").flatMap { it.configFile })
                reportFile.set(layout.buildDirectory.file("takya/aab-takya-report.json"))
                takyaBinary.set(file("${cli.invariantSeparatorsPath}"))
                artifactKind.set("aab")
                signingEnabled.set(false)
            }

            tasks.register<io.nubit.takya.gradle.tasks.TakyaProtectTask>("takyaProtectDex") {
                inputFile.set(layout.projectDirectory.file("artifacts/classes.dex"))
                outputFile.set(layout.buildDirectory.file("takya/protected.dex"))
                configFile.set(tasks.named<io.nubit.takya.gradle.tasks.GenerateTakyaConfigTask>("generateTakyaConfig").flatMap { it.configFile })
                reportFile.set(layout.buildDirectory.file("takya/dex-takya-report.json"))
                takyaBinary.set(file("${cli.invariantSeparatorsPath}"))
                artifactKind.set("dex")
                signingEnabled.set(false)
            }
            """.trimIndent() + "\n",
        )
        File(artifacts, "classes.dex").writeBytes(fixtureDex.readBytes())

        val first =
            runner(root, "generateTakyaKeepRules", "generateTakyaConfig", "takyaProtect", "takyaProtectAab", "takyaProtectDex", "--configuration-cache")
                .build()
        assertEquals(TaskOutcome.SUCCESS, first.task(":takyaProtect")?.outcome)
        assertTrue(first.output.contains("Configuration cache entry stored") || first.output.contains("Calculating task graph"))

        val keep = File(root, "build/takya/takya-rules.pro").readText()
        assertTrue(keep.contains("io.nubit.takya.runtime.TakyaStrings"))
        assertTrue(keep.contains("io.nubit.takya.runtime.TakyaNativeBridge"))
        assertTrue(keep.contains("io.nubit.takya.runtime.TakyaIntegrityPin"))
        assertTrue(keep.contains("native <methods>"))
        assertTrue(keep.contains("-keep"))

        val config = File(root, "build/takya/takya-config.json").readText()
        assertTrue(config.contains("\"schema\": \"takya-config/v1\""))
        assertTrue(config.contains("takya.fixtures"))
        assertTrue(config.contains("74616b79612d737461676533"))
        assertTrue(config.contains("\"telemetry\""))
        assertTrue(config.contains("\"enabled\": false"))

        val apkReport = File(root, "build/takya/takya-report.json").readText()
        assertTrue(apkReport.contains("takya-report/v1"))
        assertTrue(apkReport.contains("\"strings_encrypted\""))
        val protectedApk = File(root, "build/takya/protected.apk")
        assertTrue(protectedApk.isFile)
        val protectedDex = zipEntry(protectedApk, "classes.dex")
        assertTrue(!protectedDex.contentEquals(fixtureDex.readBytes()))
        assertEquals("manifest-bytes", zipEntry(protectedApk, "AndroidManifest.xml").decodeToString())

        val protectedAab = File(root, "build/takya/protected.aab")
        assertEquals("bundle-config", zipEntry(protectedAab, "BundleConfig.pb").decodeToString())
        val aabDex = zipEntry(protectedAab, "base/dex/classes.dex")
        assertTrue(!aabDex.contentEquals(fixtureDex.readBytes()))

        val extracted = File(root, "build/takya/protected-classes.dex")
        extracted.writeBytes(protectedDex)
        val verify =
            ProcessBuilder(cli.absolutePath, "verify", extracted.absolutePath)
                .redirectErrorStream(true)
                .start()
        val verifyOut = verify.inputStream.bufferedReader().readText()
        assertEquals(0, verify.waitFor(), verifyOut)
        assertTrue(verifyOut.contains("OK"))

        val second =
            runner(root, "generateTakyaKeepRules", "generateTakyaConfig", "takyaProtect", "takyaProtectAab", "takyaProtectDex", "--configuration-cache")
                .build()
        assertTrue(
            second.output.contains("Configuration cache entry reused") ||
                second.output.contains("Reusing configuration cache"),
            second.output,
        )
        assertEquals(TaskOutcome.UP_TO_DATE, second.task(":takyaProtect")?.outcome)
    }

    private fun runner(projectDir: File, vararg args: String): GradleRunner =
        GradleRunner.create()
            .withProjectDir(projectDir)
            .withPluginClasspath()
            .withArguments(*args, "--stacktrace")
            .forwardOutput()

    private fun requiredFile(property: String): File {
        val path = System.getProperty(property) ?: error("missing system property $property")
        val file = File(path)
        require(file.isFile) { "$property does not point to a file: $path" }
        return file
    }

    private fun writeApk(target: File, dex: ByteArray) {
        ZipOutputStream(target.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zip.write("manifest-bytes".toByteArray())
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("classes.dex"))
            zip.write(dex)
            zip.closeEntry()
        }
    }

    private fun writeAab(target: File, dex: ByteArray) {
        ZipOutputStream(target.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("BundleConfig.pb"))
            zip.write("bundle-config".toByteArray())
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("base/dex/classes.dex"))
            zip.write(dex)
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("base/res/layout/activity_main.xml"))
            zip.write("layout".toByteArray())
            zip.closeEntry()
        }
    }

    private fun zipEntry(archive: File, name: String): ByteArray =
        ZipFile(archive).use { zip ->
            zip.getInputStream(zip.getEntry(name)).readBytes()
        }
}
