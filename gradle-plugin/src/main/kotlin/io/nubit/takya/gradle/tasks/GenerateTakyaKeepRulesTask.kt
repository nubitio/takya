package io.nubit.takya.gradle.tasks

import io.nubit.takya.gradle.internal.KeepRules
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.TaskAction

@CacheableTask
abstract class GenerateTakyaKeepRulesTask : DefaultTask() {
    @get:OutputFile
    abstract val outputFile: RegularFileProperty

    @TaskAction
    fun generate() {
        val file = outputFile.get().asFile
        file.parentFile?.mkdirs()
        file.writeText(KeepRules.TEXT)
        logger.lifecycle("Takya: wrote R8 keep rules to {}", file)
    }
}
