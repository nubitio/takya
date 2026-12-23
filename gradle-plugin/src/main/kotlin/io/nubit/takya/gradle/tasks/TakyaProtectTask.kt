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
import java.io.File
import javax.inject.Inject

@CacheableTask
abstract class TakyaProtectTask : DefaultTask() {
    @get:Inject
    abstract val execOperations: ExecOperations

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputFile: RegularFileProperty

    @get:OutputFile
    abstract val outputFile: RegularFileProperty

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
    abstract val artifactKind: Property<String>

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
    abstract val zipalignPath: RegularFileProperty

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val apksignerPath: RegularFileProperty

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val jarsignerPath: RegularFileProperty

    init {
        signingEnabled.convention(false)
        artifactKind.convention("dex")
    }

    @TaskAction
    fun protect() {
        val input = inputFile.get().asFile
        val output = outputFile.get().asFile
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
        resign(output)
    }

    private fun resign(output: File) {
        val request = signingRequest()
        when (artifactKind.get().lowercase()) {
            "apk" -> SigningSupport.resignApk(execOperations, output, request, logger)
            "aab" -> SigningSupport.resignAab(execOperations, output, request, logger)
            else ->
                logger.info(
                    "Takya: artifact {} does not require APK/AAB re-signing",
                    output.name,
                )
        }
    }

    private fun signingRequest(): SigningRequest =
        SigningRequest(
            enabled = signingEnabled.get(),
            keystoreFile = keystoreFile.orNull?.asFile,
            keystorePassword = keystorePassword.orNull,
            keyAlias = keyAlias.orNull,
            keyPassword = keyPassword.orNull,
            zipalign = zipalignPath.orNull?.asFile,
            apksigner = apksignerPath.orNull?.asFile,
            jarsigner = jarsignerPath.orNull?.asFile,
        )
}
