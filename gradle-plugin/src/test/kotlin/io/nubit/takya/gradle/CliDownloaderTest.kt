package io.nubit.takya.gradle

import com.sun.net.httpserver.HttpServer
import io.nubit.takya.gradle.internal.BinaryResolver
import io.nubit.takya.gradle.internal.CliDownloader
import io.nubit.takya.gradle.internal.DownloadRequest
import io.nubit.takya.gradle.internal.HostPlatform
import io.nubit.takya.gradle.internal.RuntimeArtifacts
import io.nubit.takya.gradle.internal.Sha256
import java.io.File
import java.net.InetSocketAddress
import java.util.Properties
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CliDownloaderTest {
    @Test
    fun downloadsVerifiesAndCachesCliArchive() {
        val classifier = HostPlatform.classifier()
        val binaryName = HostPlatform.binaryFileName(classifier)
        val payload = "downloaded-cli-bytes".toByteArray()
        val archiveBytes = packArchive(classifier, binaryName, payload)
        val archiveSha = sha256(archiveBytes)
        val hits = intArrayOf(0)
        withServer(archiveBytes, hits) { baseUrl ->
            val cache = createTempDirectory("takya-cli-dl-cache").toFile()
            val checksums = Properties()
            checksums.setProperty("0.1.0.$classifier.archive", archiveSha)
            checksums.setProperty("0.1.0.$classifier", sha256(payload))
            val first =
                BinaryResolver.resolve(
                    localBinaryPath = null,
                    cliVersion = "0.1.0",
                    searchDirectories = emptyList(),
                    checksums = checksums,
                    download =
                        DownloadRequest(
                            enabled = true,
                            baseUrl = baseUrl,
                            cacheDirectory = cache,
                        ),
                )
            assertEquals("download:$classifier", first.source)
            assertTrue(first.file.isFile)
            assertEquals(payload.decodeToString(), first.file.readText())
            assertEquals(1, hits[0])

            val second =
                BinaryResolver.resolve(
                    localBinaryPath = null,
                    cliVersion = "0.1.0",
                    searchDirectories = listOf(cache),
                    checksums = checksums,
                    download =
                        DownloadRequest(
                            enabled = true,
                            baseUrl = baseUrl,
                            cacheDirectory = cache,
                        ),
                )
            assertTrue(second.source.startsWith("classifier:") || second.source.startsWith("cache:"))
            assertEquals(first.file.canonicalFile, second.file.canonicalFile)
            assertEquals(1, hits[0], "cache reuse must not download again")
        }
    }

    @Test
    fun rejectsArchiveWhenSha256DoesNotMatch() {
        val classifier = HostPlatform.classifier()
        val binaryName = HostPlatform.binaryFileName(classifier)
        val archiveBytes = packArchive(classifier, binaryName, "tampered".toByteArray())
        withServer(archiveBytes, intArrayOf(0)) { baseUrl ->
            val cache = createTempDirectory("takya-cli-dl-bad").toFile()
            val checksums = Properties()
            checksums.setProperty("0.1.0.$classifier.archive", "00".repeat(32))
            val error =
                assertFailsWith<IllegalStateException> {
                    BinaryResolver.resolve(
                        localBinaryPath = null,
                        cliVersion = "0.1.0",
                        searchDirectories = emptyList(),
                        checksums = checksums,
                        download =
                            DownloadRequest(
                                enabled = true,
                                baseUrl = baseUrl,
                                cacheDirectory = cache,
                            ),
                    )
                }
            assertTrue(error.message!!.contains("SHA-256 mismatch"))
            assertTrue(
                CliDownloader.cachedBinary(cache, "0.1.0", classifier).exists().not(),
            )
        }
    }

    @Test
    fun publishedCliChecksumsCover110ForEveryClassifier() {
        val checksums = Properties()
        BinaryResolver::class.java.classLoader
            .getResourceAsStream("takya-cli-checksums.properties")
            .use { stream -> checksums.load(requireNotNull(stream)) }
        val classifiers =
            listOf(
                "linux-x86_64",
                "linux-aarch64",
                "macos-aarch64",
                "macos-x86_64",
                "windows-x86_64",
                "windows-aarch64",
            )
        for (classifier in classifiers) {
            val binary = checksums.getProperty("1.1.0.$classifier")
            val archive = checksums.getProperty("1.1.0.$classifier.archive")
            assertTrue(binary != null && binary.matches(Regex("[0-9a-f]{64}")), classifier)
            assertTrue(archive != null && archive.matches(Regex("[0-9a-f]{64}")), classifier)
        }
        assertEquals(
            "b2af9503b9ead669bcf1af088a7606b650ee674bb0300d59f389f6c7acc52d7e",
            checksums.getProperty("1.1.0.linux-x86_64.archive"),
        )
    }

    @Test
    fun runtimeArtifactNamesMatchReleaseWorkflow() {
        assertEquals("io.nubit.takya:takya-runtime-android:0.1.0", RuntimeArtifacts.mavenCoordinate("v0.1.0"))
        assertEquals("takya-runtime-android-v0.1.0-alpha.1.aar", RuntimeArtifacts.releaseAarName("0.1.0-alpha.1"))
        assertEquals(
            "libtakya_runtime_jni-v0.1.0-alpha.1-arm64-v8a.so",
            RuntimeArtifacts.jniLibName("v0.1.0-alpha.1", "arm64-v8a"),
        )
        assertEquals(
            "takya-v0.1.0-linux-x86_64.tar.gz",
            CliDownloader.archiveName("0.1.0", "linux-x86_64"),
        )
        assertEquals(
            "takya-v0.1.0-windows-x86_64.zip",
            CliDownloader.archiveName("v0.1.0", "windows-x86_64"),
        )
    }

    private fun withServer(archiveBytes: ByteArray, hits: IntArray, block: (String) -> Unit) {
        val classifier = HostPlatform.classifier()
        val archiveName = CliDownloader.archiveName("0.1.0", classifier)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/v0.1.0/$archiveName") { exchange ->
            hits[0] += 1
            exchange.sendResponseHeaders(200, archiveBytes.size.toLong())
            exchange.responseBody.use { it.write(archiveBytes) }
        }
        server.start()
        try {
            block("http://127.0.0.1:${server.address.port}")
        } finally {
            server.stop(0)
        }
    }

    private fun packArchive(classifier: String, binaryName: String, payload: ByteArray): ByteArray {
        val dirName = "takya-v0.1.0-$classifier"
        return if (classifier.startsWith("windows")) {
            val out = java.io.ByteArrayOutputStream()
            ZipOutputStream(out).use { zip ->
                zip.putNextEntry(ZipEntry("$dirName/$binaryName"))
                zip.write(payload)
                zip.closeEntry()
            }
            out.toByteArray()
        } else {
            tarGz("$dirName/$binaryName", payload)
        }
    }

    private fun tarGz(entryName: String, payload: ByteArray): ByteArray {
        val tar = java.io.ByteArrayOutputStream()
        val header = ByteArray(512)
        val nameBytes = entryName.toByteArray(Charsets.US_ASCII)
        System.arraycopy(nameBytes, 0, header, 0, nameBytes.size)
        writeOctal(header, 100, 8, 0b111_101_101) // 0755
        writeOctal(header, 108, 8, 0)
        writeOctal(header, 116, 8, 0)
        writeOctal(header, 124, 12, payload.size.toLong())
        writeOctal(header, 136, 12, 0)
        header[156] = '0'.code.toByte()
        "ustar".toByteArray(Charsets.US_ASCII).copyInto(header, 257)
        header[263] = '0'.code.toByte()
        header[264] = '0'.code.toByte()
        for (i in 148 until 156) header[i] = ' '.code.toByte()
        val checksum = header.sumOf { it.toInt() and 0xff }
        writeOctal(header, 148, 8, checksum.toLong())
        tar.write(header)
        tar.write(payload)
        val pad = (512 - (payload.size % 512)) % 512
        tar.write(ByteArray(pad))
        tar.write(ByteArray(1024))
        val gzipped = java.io.ByteArrayOutputStream()
        GZIPOutputStream(gzipped).use { it.write(tar.toByteArray()) }
        return gzipped.toByteArray()
    }

    private fun writeOctal(header: ByteArray, offset: Int, length: Int, value: Long) {
        val text = value.toString(8).padStart(length - 1, '0')
        val bytes = text.toByteArray(Charsets.US_ASCII)
        System.arraycopy(bytes, 0, header, offset, bytes.size)
        header[offset + length - 1] = 0
    }

    private fun sha256(bytes: ByteArray): String {
        val file = File.createTempFile("takya-sha", ".bin")
        try {
            file.writeBytes(bytes)
            return Sha256.hex(file)
        } finally {
            file.delete()
        }
    }
}
