package io.nubit.takya.gradle.tasks

import io.nubit.takya.gradle.internal.SigningRequest
import io.nubit.takya.gradle.internal.SigningSupport
import io.nubit.takya.gradle.internal.TakyaCli
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import javax.inject.Inject

@CacheableTask
abstract class TakyaProtectBundleTask : DefaultTask() {
    @get:Inject
    abstract val execOperations: ExecOperations

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputBundleFile: RegularFileProperty

    @get:OutputFile
    abstract val outputBundleFile: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val configFile: RegularFileProperty

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val mappingFile: RegularFileProperty

    @get:OutputFile
    abstract val reportFile: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val takyaBinary: RegularFileProperty

    @get:Input
    abstract val protectionEnabled: Property<Boolean>

    /** When true the protector draws a fresh OsRng seed, so outputs must not be reused. */
    @get:Input
    abstract val polymorphicBuild: Property<Boolean>

    @get:Input
    abstract val signingEnabled: Property<Boolean>

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val keystoreFile: RegularFileProperty

    @get:Internal
    abstract val keystorePassword: Property<String>

    @get:Input
    @get:Optional
    abstract val keyAlias: Property<String>

    @get:Internal
    abstract val keyPassword: Property<String>

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val jarsignerPath: RegularFileProperty

    init {
        protectionEnabled.convention(true)
        signingEnabled.convention(false)
        polymorphicBuild.convention(true)
        outputs.upToDateWhen { !polymorphicBuild.get() }
        outputs.cacheIf { !polymorphicBuild.get() }
    }

    @TaskAction
    fun protect() {
        val input = inputBundleFile.get().asFile
        val output = outputBundleFile.get().asFile
        output.parentFile?.mkdirs()
        if (!protectionEnabled.get()) {
            input.copyTo(output, overwrite = true)
            reportFile.get().asFile.writeText(
                """{"schema":"takya-report/v1","notes":["Takya disabled for this variant"]}""" + "\n",
            )
            logger.lifecycle("Takya: skipped bundle protection for {}", input.name)
            return
        }
        TakyaCli.protect(
            execOperations = execOperations,
            binary = takyaBinary.get().asFile,
            input = input,
            output = output,
            config = configFile.get().asFile,
            mapping = mappingFile.orNull?.asFile,
            report = reportFile.get().asFile,
            logger = logger,
        )
        SigningSupport.resignAab(
            execOperations,
            output,
            SigningRequest(
                enabled = signingEnabled.get(),
                keystoreFile = keystoreFile.orNull?.asFile,
                keystorePassword = keystorePassword.orNull,
                keyAlias = keyAlias.orNull,
                keyPassword = keyPassword.orNull,
                zipalign = null,
                apksigner = null,
                jarsigner = jarsignerPath.orNull?.asFile,
            ),
            logger,
        )
    }
}
