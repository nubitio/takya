package io.nubit.takya.gradle

import io.nubit.takya.gradle.internal.SigningSupport
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals

class SigningSupportTest {
    private val zipalign = File("/sdk/build-tools/36.0.0/zipalign")
    private val apk = File("/out/app-release.apk")
    private val aligned = File("/out/app-release-aligned.apk")

    @Test
    fun alignsNativeLibrariesForSixteenKbPages() {
        assertEquals(
            listOf(zipalign.absolutePath, "-P", "16", "-f", "4", apk.absolutePath, aligned.absolutePath),
            SigningSupport.zipalignCommand(zipalign, apk, aligned, sixteenKbPages = true),
        )
    }

    @Test
    fun anOlderZipalignStillPageAlignsNativeLibraries() {
        assertEquals(
            listOf(zipalign.absolutePath, "-p", "-f", "4", apk.absolutePath, aligned.absolutePath),
            SigningSupport.zipalignCommand(zipalign, apk, aligned, sixteenKbPages = false),
        )
    }
}
