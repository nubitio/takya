package io.nubit.takya.gradle

import io.nubit.takya.gradle.internal.BinaryResolver
import io.nubit.takya.gradle.internal.HostPlatform
import io.nubit.takya.gradle.internal.KeepRules
import io.nubit.takya.gradle.internal.Sha256
import java.io.File
import java.util.Properties
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class BinaryResolverTest {
    @Test
    fun hostClassifierIsOneOfTheSupportedTargets() {
        val classifier = HostPlatform.classifier()
        assertTrue(
            classifier in
                setOf(
                    "linux-x86_64",
                    "linux-aarch64",
                    "macos-aarch64",
                    "macos-x86_64",
                    "windows-x86_64",
                    "windows-aarch64",
                ),
        )
        assertEquals("linux-x86_64", HostPlatform.classifier("Linux", "amd64"))
        assertEquals("macos-aarch64", HostPlatform.classifier("Mac OS X", "aarch64"))
        assertEquals("windows-x86_64", HostPlatform.classifier("Windows 11", "x86_64"))
        assertEquals("windows-aarch64", HostPlatform.classifier("Windows 11", "aarch64"))
    }

    @Test
    fun localBinaryPathSkipsPublishedChecksumLookup() {
        val dir = createTempDirectory("takya-bin").toFile()
        val binary = File(dir, "takya")
        binary.writeText("local-cli")
        val resolved =
            BinaryResolver.resolve(
                localBinaryPath = binary,
                cliVersion = "0.1.0",
                searchDirectories = emptyList(),
            )
        assertEquals(binary, resolved.file)
        assertEquals("localBinaryPath", resolved.source)
        assertEquals(Sha256.hex(binary), resolved.sha256)
    }

    @Test
    fun classifierResolutionVerifiesSha256() {
        val dir = createTempDirectory("takya-cli-cache").toFile()
        val classifier = HostPlatform.classifier()
        val binary = File(dir, "0.1.0/$classifier/${HostPlatform.binaryFileName(classifier)}")
        binary.parentFile.mkdirs()
        binary.writeText("published-cli")
        val checksums = Properties()
        checksums.setProperty("0.1.0.$classifier", Sha256.hex(binary))
        val resolved =
            BinaryResolver.resolve(
                localBinaryPath = null,
                cliVersion = "0.1.0",
                searchDirectories = listOf(dir),
                checksums = checksums,
            )
        assertEquals(binary.canonicalFile, resolved.file.canonicalFile)

        checksums.setProperty("0.1.0.$classifier", "00".repeat(32))
        val mismatch =
            assertFailsWith<IllegalStateException> {
                BinaryResolver.resolve(
                    localBinaryPath = null,
                    cliVersion = "0.1.0",
                    searchDirectories = listOf(dir),
                    checksums = checksums,
                )
            }
        assertTrue(mismatch.message!!.contains("SHA-256 mismatch"))
    }

    @Test
    fun keepRulesPreserveRuntimeEntryPoints() {
        val rules = KeepRules.TEXT
        assertTrue(rules.contains("io.nubit.takya.runtime.TakyaStrings"))
        assertTrue(rules.contains("d(int, int)"))
        assertTrue(rules.contains("TakyaStringVault"))
        assertTrue(rules.contains("io.nubit.takya.runtime.TakyaKeep"))
        assertTrue(rules.contains("PAYLOAD"))
        assertTrue(rules.contains("TakyaFlatten"))
        assertTrue(rules.contains("TakyaEncrypt"))
        assertTrue(rules.contains("TakyaIntegrityPin"))
        assertTrue(rules.contains("TakyaKeyAttestation"))
    }
}
