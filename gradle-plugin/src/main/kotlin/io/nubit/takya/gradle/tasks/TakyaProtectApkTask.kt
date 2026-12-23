package io.nubit.takya.gradle.tasks

import com.android.build.api.artifact.ArtifactTransformationRequest
import io.nubit.takya.gradle.internal.SigningRequest
import io.nubit.takya.gradle.internal.SigningSupport
import io.nubit.takya.gradle.internal.TakyaCli
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import java.io.File
import javax.inject.Inject

@CacheableTask
abstract class TakyaProtectApkTask : DefaultTask() {
    @get:Inject
    abstract val execOperations: ExecOperations

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val inputApkDirectory: DirectoryProperty

    @get:OutputDirectory
    abstract val outputApkDirectory: DirectoryProperty

    @get:Internal
    abstract val transformationRequest: Property<ArtifactTransformationRequest<TakyaProtectApkTask>>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val configFile: RegularFileProperty

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val mappingFile: RegularFileProperty

    @get:OutputDirectory
    abstract val reportDirectory: DirectoryProperty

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
    abstract val zipalignPath: RegularFileProperty

    @get:InputFile
    @get:Optional
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val apksignerPath: RegularFileProperty

    init {
        protectionEnabled.convention(true)
        signingEnabled.convention(false)
        polymorphicBuild.convention(true)
        outputs.upToDateWhen { !polymorphicBuild.get() }
        outputs.cacheIf { !polymorphicBuild.get() }
    }

    @TaskAction
    fun protect() {
        val outputDir = outputApkDirectory.get().asFile
        val reportDir = reportDirectory.get().asFile
        outputDir.mkdirs()
        reportDir.mkdirs()
        transformationRequest.get().submit(this) { builtArtifact ->
            val input = File(builtArtifact.outputFile)
            val output = File(outputDir, input.name)
            if (!protectionEnabled.get()) {
                input.copyTo(output, overwrite = true)
                logger.lifecycle("Takya: skipped protection for {} (disabled)", input.name)
                return@submit output
            }
            val report = File(reportDir, "${input.nameWithoutExtension}-takya-report.json")
            TakyaCli.protect(
                execOperations = execOperations,
                binary = takyaBinary.get().asFile,
                input = input,
                output = output,
                config = configFile.get().asFile,
                mapping = mappingFile.orNull?.asFile,
                report = report,
                logger = logger,
            )
            SigningSupport.resignApk(execOperations, output, signingRequest(), logger)
            output
        }
        val canonical = File(reportDir, "takya-report.json")
        val firstReport =
            reportDir.listFiles()?.firstOrNull { it.name.endsWith("-takya-report.json") }
        if (firstReport != null) {
            firstReport.copyTo(canonical, overwrite = true)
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
            jarsigner = null,
        )
}
