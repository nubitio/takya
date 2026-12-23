package io.nubit.takya.gradle.internal

import org.gradle.api.logging.Logger
import java.io.File
import java.util.Properties

data class ResolvedBinary(
    val file: File,
    val classifier: String,
    val sha256: String,
    val source: String,
)

data class DownloadRequest(
    val enabled: Boolean,
    val baseUrl: String,
    val cacheDirectory: File,
    val fetcher: CliDownloader.Fetcher? = null,
)

object BinaryResolver {
    fun resolve(
        localBinaryPath: File?,
        cliVersion: String,
        searchDirectories: List<File>,
        checksums: Properties = loadChecksums(),
        logger: Logger? = null,
        download: DownloadRequest? = null,
    ): ResolvedBinary {
        val classifier = HostPlatform.classifier()
        if (localBinaryPath != null) {
            if (!localBinaryPath.isFile) {
                throw IllegalStateException(
                    "takya.localBinaryPath does not point to a file: ${localBinaryPath.absolutePath}",
                )
            }
            val hash = Sha256.hex(localBinaryPath)
            logger?.info("Takya CLI local binary {} sha256={}", localBinaryPath, hash)
            return ResolvedBinary(localBinaryPath, classifier, hash, "localBinaryPath")
        }

        val fileName = HostPlatform.binaryFileName(classifier)
        val candidates =
            searchDirectories.flatMap { dir ->
                listOf(
                    File(dir, "$cliVersion/$classifier/$fileName"),
                    File(dir, "$classifier/$fileName"),
                    File(dir, fileName),
                )
            }
        val found = candidates.firstOrNull { it.isFile }
        if (found != null) {
            val expected = binaryChecksum(checksums, cliVersion, classifier)
            if (expected != null) {
                Sha256.verify(found, expected)
                logger?.info("Takya CLI resolved {} classifier={} sha256={}", found, classifier, expected)
                return ResolvedBinary(found, classifier, expected.lowercase(), "classifier:$classifier")
            }
            val archiveExpected = archiveChecksum(checksums, cliVersion, classifier)
            val archiveSidecar = File(found.parentFile, found.name + ".archive-sha256")
            val binarySidecar = File(found.parentFile, found.name + ".sha256")
            if (archiveExpected != null && archiveSidecar.isFile && binarySidecar.isFile) {
                val recordedArchive = archiveSidecar.readText().trim().lowercase()
                if (recordedArchive != archiveExpected.trim().lowercase()) {
                    throw IllegalStateException(
                        "SHA-256 mismatch for cached Takya CLI archive: expected $archiveExpected but was $recordedArchive",
                    )
                }
                Sha256.verify(found, binarySidecar.readText().trim())
                val hash = Sha256.hex(found)
                logger?.info("Takya CLI cache resolved {} classifier={} sha256={}", found, classifier, hash)
                return ResolvedBinary(found, classifier, hash, "cache:$classifier")
            }
            throw IllegalStateException(
                "No SHA-256 checksum registered for Takya CLI $cliVersion / $classifier. " +
                    "Refusing to execute an unverified binary.",
            )
        }

        if (download != null && download.enabled) {
            return resolveByDownload(cliVersion, classifier, checksums, download, logger)
        }

        throw IllegalStateException(
            "Takya CLI binary for $classifier was not found. Set takya.localBinaryPath " +
                "to a cargo-built binary or install a published $cliVersion artifact. " +
                "Searched: ${candidates.joinToString { it.absolutePath }}",
        )
    }

    private fun resolveByDownload(
        cliVersion: String,
        classifier: String,
        checksums: Properties,
        download: DownloadRequest,
        logger: Logger?,
    ): ResolvedBinary {
        val archiveSha = archiveChecksum(checksums, cliVersion, classifier)
            ?: throw IllegalStateException(
                "No SHA-256 checksum registered for Takya CLI archive $cliVersion / $classifier. " +
                    "Refusing to download an unverified binary. Record the archive hash in " +
                    "takya-cli-checksums.properties or set takya.localBinaryPath.",
            )
        val cached = CliDownloader.cachedBinary(download.cacheDirectory, cliVersion, classifier)
        val expectedBinary = binaryChecksum(checksums, cliVersion, classifier)
        if (cached.isFile && expectedBinary != null) {
            Sha256.verify(cached, expectedBinary)
            logger?.info("Takya CLI cache hit {} sha256={}", cached, expectedBinary)
            return ResolvedBinary(cached, classifier, expectedBinary.lowercase(), "cache:$classifier")
        }
        val binary =
            CliDownloader.downloadAndCache(
                cliVersion = cliVersion,
                classifier = classifier,
                cacheRoot = download.cacheDirectory,
                expectedArchiveSha256 = archiveSha,
                baseUrl = download.baseUrl,
                fetcher = download.fetcher ?: CliDownloader.Fetcher { url, dest ->
                    CliDownloader.httpGet(url, dest)
                },
            )
        if (expectedBinary != null) {
            Sha256.verify(binary, expectedBinary)
        }
        val hash = Sha256.hex(binary)
        logger?.lifecycle("Takya CLI downloaded {} classifier={} sha256={}", binary, classifier, hash)
        return ResolvedBinary(binary, classifier, hash, "download:$classifier")
    }

    fun loadChecksums(): Properties {
        val properties = Properties()
        val stream =
            BinaryResolver::class.java.classLoader.getResourceAsStream("takya-cli-checksums.properties")
        if (stream != null) {
            stream.use { properties.load(it) }
        }
        return properties
    }

    fun binaryChecksum(checksums: Properties, cliVersion: String, classifier: String): String? =
        checksums.getProperty("$cliVersion.$classifier")
            ?: checksums.getProperty("${CliDownloader.releaseTag(cliVersion)}.$classifier")

    fun archiveChecksum(checksums: Properties, cliVersion: String, classifier: String): String? =
        checksums.getProperty("$cliVersion.$classifier.archive")
            ?: checksums.getProperty("${CliDownloader.releaseTag(cliVersion)}.$classifier.archive")
}
