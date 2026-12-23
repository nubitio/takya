package io.nubit.takya.gradle.internal

import java.io.File
import java.security.MessageDigest

object Sha256 {
    fun hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { byte -> "%02x".format(byte) }
    }

    fun verify(file: File, expectedHex: String) {
        val actual = hex(file)
        val expected = expectedHex.trim().lowercase()
        if (actual != expected) {
            throw IllegalStateException(
                "SHA-256 mismatch for ${file.absolutePath}: expected $expected but was $actual",
            )
        }
    }
}
