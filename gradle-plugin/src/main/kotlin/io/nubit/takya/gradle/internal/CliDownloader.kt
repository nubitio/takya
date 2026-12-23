package io.nubit.takya.gradle.internal

import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream

/**
 * Downloads a published Takya CLI archive, verifies its SHA-256, extracts the
 * binary and caches it under `cacheRoot/<cliVersion>/<classifier>/`.
 *
 * Archive names match `.github/workflows/release.yml`:
 * `takya-<tag>-<classifier>.tar.gz` (Unix) or `.zip` (Windows).
 */
object CliDownloader {
    const val DEFAULT_BASE_URL: String = "https://github.com/nubitio/takya/releases/download"

    fun interface Fetcher {
        fun fetch(url: String, destination: File)
    }

    fun archiveName(cliVersion: String, classifier: String): String {
        val tag = releaseTag(cliVersion)
        return if (classifier.startsWith("windows")) {
            "takya-$tag-$classifier.zip"
        } else {
            "takya-$tag-$classifier.tar.gz"
        }
    }

    fun releaseTag(cliVersion: String): String =
        if (cliVersion.startsWith("v")) cliVersion else "v$cliVersion"

    fun cachedBinary(cacheRoot: File, cliVersion: String, classifier: String): File =
        File(cacheRoot, "$cliVersion/$classifier/${HostPlatform.binaryFileName(classifier)}")

    fun downloadAndCache(
        cliVersion: String,
        classifier: String,
        cacheRoot: File,
        expectedArchiveSha256: String,
        baseUrl: String = DEFAULT_BASE_URL,
        fetcher: Fetcher = Fetcher { url, dest -> httpGet(url, dest) },
    ): File {
        val archiveFileName = archiveName(cliVersion, classifier)
        val url = "${baseUrl.trimEnd('/')}/${releaseTag(cliVersion)}/$archiveFileName"
        val work = Files.createTempDirectory("takya-cli-download").toFile()
        try {
            val archive = File(work, archiveFileName)
            fetcher.fetch(url, archive)
            Sha256.verify(archive, expectedArchiveSha256)
            val extractedDir = File(work, "extracted").apply { mkdirs() }
            extractArchive(archive, extractedDir)
            val binaryName = HostPlatform.binaryFileName(classifier)
            val extracted =
                extractedDir.walkTopDown().firstOrNull { it.isFile && it.name == binaryName }
                    ?: throw IllegalStateException(
                        "Takya CLI archive $archiveFileName did not contain $binaryName",
                    )
            val cached = cachedBinary(cacheRoot, cliVersion, classifier)
            cached.parentFile.mkdirs()
            Files.copy(extracted.toPath(), cached.toPath(), StandardCopyOption.REPLACE_EXISTING)
            if (!classifier.startsWith("windows")) {
                cached.setExecutable(true, false)
            }
            File(cached.parentFile, cached.name + ".archive-sha256")
                .writeText(expectedArchiveSha256.trim().lowercase() + "\n")
            File(cached.parentFile, cached.name + ".sha256")
                .writeText(Sha256.hex(cached) + "\n")
            return cached
        } finally {
            work.deleteRecursively()
        }
    }

    fun extractArchive(archive: File, destination: File) {
        when {
            archive.name.endsWith(".zip") -> extractZip(archive, destination)
            archive.name.endsWith(".tar.gz") || archive.name.endsWith(".tgz") ->
                extractTarGz(archive, destination)
            else -> throw IllegalStateException("Unsupported Takya CLI archive: ${archive.name}")
        }
    }

    private fun extractZip(archive: File, destination: File) {
        ZipInputStream(archive.inputStream().buffered()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val out = safeChild(destination, entry.name)
                if (entry.isDirectory) {
                    out.mkdirs()
                } else {
                    out.parentFile.mkdirs()
                    out.outputStream().use { zip.copyTo(it) }
                }
                zip.closeEntry()
            }
        }
    }

    private fun extractTarGz(archive: File, destination: File) {
        GZIPInputStream(archive.inputStream().buffered()).use { gzip ->
            val header = ByteArray(512)
            while (true) {
                val read = gzip.readFully(header)
                if (read < 512 || header.all { it == 0.toByte() }) {
                    break
                }
                val name = header.decodeTarString(0, 100)
                val size = header.decodeTarOctal(124, 12)
                val type = header[156].toInt().toChar()
                val out = safeChild(destination, name)
                when (type) {
                    '5', 'D' -> out.mkdirs()
                    '0', '\u0000' -> {
                        out.parentFile.mkdirs()
                        out.outputStream().use { output ->
                            var remaining = size
                            val buf = ByteArray(8192)
                            while (remaining > 0) {
                                val n = gzip.read(buf, 0, minOf(buf.size.toLong(), remaining).toInt())
                                if (n <= 0) {
                                    throw IllegalStateException("truncated tar entry $name")
                                }
                                output.write(buf, 0, n)
                                remaining -= n.toLong()
                            }
                        }
                    }
                    else -> gzip.skipFully(size)
                }
                val padding = ((512 - (size % 512)) % 512).toInt()
                if (padding > 0 && type != '5' && type != 'D') {
                    gzip.skipFully(padding.toLong())
                }
            }
        }
    }

    private fun safeChild(root: File, name: String): File {
        val cleaned = name.trimStart('/', '\\')
        val target = File(root, cleaned).canonicalFile
        val rootCanonical = root.canonicalFile
        if (!target.path.startsWith(rootCanonical.path)) {
            throw IllegalStateException("archive entry escapes destination: $name")
        }
        return target
    }

    fun httpGet(url: String, destination: File) {
        val connection = URI(url).toURL().openConnection() as HttpURLConnection
        connection.instanceFollowRedirects = true
        connection.connectTimeout = 30_000
        connection.readTimeout = 60_000
        connection.setRequestProperty("User-Agent", "takya-gradle-plugin")
        try {
            val code = connection.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("Takya CLI download failed ($code) from $url")
            }
            destination.parentFile?.mkdirs()
            connection.inputStream.use { input ->
                destination.outputStream().use { input.copyTo(it) }
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun ByteArray.decodeTarString(offset: Int, length: Int): String {
        val end = (offset until offset + length).firstOrNull { this[it] == 0.toByte() } ?: (offset + length)
        return String(this, offset, end - offset, Charsets.US_ASCII).trim()
    }

    private fun ByteArray.decodeTarOctal(offset: Int, length: Int): Long {
        val text = decodeTarString(offset, length).trim()
        if (text.isEmpty()) return 0
        return text.toLong(8)
    }

    private fun java.io.InputStream.readFully(buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val n = read(buffer, offset, buffer.size - offset)
            if (n < 0) return offset
            offset += n
        }
        return offset
    }

    private fun java.io.InputStream.skipFully(count: Long) {
        var remaining = count
        while (remaining > 0) {
            val skipped = skip(remaining)
            if (skipped <= 0) {
                if (read() < 0) return
                remaining--
            } else {
                remaining -= skipped
            }
        }
    }
}
