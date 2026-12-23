package io.nubit.takya.gradle.internal

import org.gradle.api.logging.Logger
import org.gradle.process.ExecOperations
import java.io.ByteArrayOutputStream
import java.io.File

object TakyaCli {
    fun protect(
        execOperations: ExecOperations,
        binary: File,
        input: File,
        output: File,
        config: File,
        mapping: File?,
        report: File,
        logger: Logger,
    ) {
        output.parentFile?.mkdirs()
        report.parentFile?.mkdirs()
        val args =
            mutableListOf(
                binary.absolutePath,
                "protect",
                "--input",
                input.absolutePath,
                "--output",
                output.absolutePath,
                "--config",
                config.absolutePath,
                "--report",
                report.absolutePath,
            )
        if (mapping != null && mapping.isFile) {
            args += listOf("--mapping", mapping.absolutePath)
        }
        val stdout = ByteArrayOutputStream()
        val stderr = ByteArrayOutputStream()
        val result =
            execOperations.exec { spec ->
                spec.commandLine(args)
                spec.standardOutput = stdout
                spec.errorOutput = stderr
                spec.isIgnoreExitValue = true
            }
        val outText = stdout.toString(Charsets.UTF_8)
        val errText = stderr.toString(Charsets.UTF_8)
        if (outText.isNotBlank()) {
            logger.lifecycle(outText.trimEnd())
        }
        if (errText.isNotBlank()) {
            logger.warn(errText.trimEnd())
        }
        if (result.exitValue != 0) {
            throw IllegalStateException(
                "takya protect failed with exit code ${result.exitValue} for ${input.name}. $errText",
            )
        }
    }
}
