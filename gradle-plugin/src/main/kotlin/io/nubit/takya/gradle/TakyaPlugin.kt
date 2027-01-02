package io.nubit.takya.gradle

import io.nubit.takya.gradle.internal.BinaryResolver
import io.nubit.takya.gradle.internal.DownloadRequest
import io.nubit.takya.gradle.internal.SigningSupport
import io.nubit.takya.gradle.tasks.GenerateTakyaConfigTask
import io.nubit.takya.gradle.tasks.GenerateTakyaKeepRulesTask
import io.nubit.takya.gradle.tasks.TakyaProtectTask
import org.gradle.api.Plugin
import org.gradle.api.Project
import java.io.File

class TakyaPlugin : Plugin<Project> {
    override fun apply(project: Project) {
        val extension = project.extensions.create("takya", TakyaExtension::class.java)
        registerStandaloneTasks(project, extension)
        hookAndroidIfPresent(project, extension)
    }

    private fun registerStandaloneTasks(project: Project, extension: TakyaExtension) {
        val keep =
            project.tasks.register("generateTakyaKeepRules", GenerateTakyaKeepRulesTask::class.java) { task ->
                task.group = "takya"
                task.description = "Write Takya R8 -keep rules"
                task.outputFile.set(project.layout.buildDirectory.file("takya/takya-rules.pro"))
            }
        val config =
            project.tasks.register("generateTakyaConfig", GenerateTakyaConfigTask::class.java) { task ->
                task.group = "takya"
                task.description = "Write deterministic takya-config.json"
                task.variantName.convention("standalone")
                task.stringEncryptionEnabled.convention(true)
                task.includePackages.convention(emptyList())
                task.excludePackages.convention(emptyList())
                task.minLength.convention(1)
                task.resourceObfuscationEnabled.convention(false)
                task.resourceWhitelist.convention(emptyList())
                task.resourceDryRun.convention(false)
                task.integrityEnabled.convention(false)
                task.integrityPolicy.convention("report_only")
                task.checkSignature.convention(true)
                task.checkDex.convention(true)
                task.checkDebug.convention(true)
                task.enableJni.convention(true)
                task.checkRoot.convention(false)
                task.checkHooking.convention(false)
                task.checkEmulator.convention(false)
                task.checkOverlay.convention(false)
                task.checkAccessibility.convention(false)
                task.checkScreenCapture.convention(false)
                task.checkAppClone.convention(false)
                task.checkDeveloperOptions.convention(false)
                task.checkVpn.convention(false)
                task.checkRootHiding.convention(false)
                task.checkMalware.convention(false)
                task.accessibilityAllowlist.convention(emptyList())
                task.rootHidingThreshold.convention(0)
                task.malwareAllowlist.convention(emptyList())
                task.telemetryEnabled.convention(false)
                task.telemetrySampling.convention(100)
                task.telemetryBatchSize.convention(8)
                task.telemetryMaxQueue.convention(64)
                task.telemetryIncludeDeviceModel.convention(false)
                task.telemetryAttestSigningKey.convention(false)
                task.vaultMode.convention("dex")
                task.enumInitializers.convention(false)
                task.signatureBinding.convention(false)
                task.flattenEnabled.convention(false)
                task.flattenMethods.convention(emptyList())
                task.staticStringEncryptionEnabled.convention(false)
                task.staticStringFields.convention(emptyList())
                task.stripSourceFile.convention(false)
                task.stripDebugInfo.convention(false)
                task.distributedIntegrityEnabled.convention(false)
                task.distributedIntegrityDensity.convention(8)
                task.distributedIntegrityIncludePackages.convention(emptyList())
                task.distributedIntegrityExcludePackages.convention(emptyList())
                task.distributedIntegrityExcludeMethods.convention(emptyList())
                task.distributedIntegrityHotPathAvoidance.convention(true)
                task.distributedIntegrityHotPaths.convention(emptyList())
                task.assetEncryptionEnabled.convention(false)
                task.assetEncryptionGlobs.convention(emptyList())
                task.arithmeticObfuscationEnabled.convention(false)
                task.arithmeticObfuscationMethods.convention(emptyList())
                task.arithmeticObfuscationIntensity.convention("medium")
                task.callHidingEnabled.convention(false)
                task.callHidingMethods.convention(emptyList())
                task.callHidingTargets.convention(emptyList())
                task.classEncryptionEnabled.convention(false)
                task.classEncryptionClasses.convention(emptyList())
                task.classEncryptionPackages.convention(emptyList())
                task.classEncryptionEntryPoints.convention(emptyList())
                task.classEncryptionOnDirectReference.convention("error")
                task.classEncryptionPayloadLocation.convention("asset")
                task.classEncryptionMinSdkPolicy.convention("refuse")
                task.configFile.set(project.layout.buildDirectory.file("takya/takya-config.json"))
            }
        project.tasks.register("takyaProtect", TakyaProtectTask::class.java) { task ->
            task.group = "takya"
            task.description = "Protect a .dex, .apk or .aab with the Takya CLI"
            task.configFile.set(config.flatMap { it.configFile })
            task.reportFile.set(project.layout.buildDirectory.file("takya/takya-report.json"))
            task.outputFile.convention(project.layout.buildDirectory.file("takya/protected-output"))
            task.takyaBinary.fileProvider(
                project.provider {
                    val search =
                        listOf(
                            project.layout.buildDirectory.dir("takya/cli").get().asFile,
                            File(project.gradle.gradleUserHomeDir, "takya/cli"),
                        )
                    BinaryResolver.resolve(
                        localBinaryPath = extension.localBinaryPath.orNull?.asFile,
                        cliVersion = extension.cliVersion.get(),
                        searchDirectories = search,
                        logger = project.logger,
                        download =
                            DownloadRequest(
                                enabled = extension.downloadCli.get(),
                                baseUrl = extension.cliDownloadBaseUrl.get(),
                                cacheDirectory = File(project.gradle.gradleUserHomeDir, "takya/cli"),
                            ),
                    ).file
                },
            )
            task.signingEnabled.convention(false)
            task.zipalignPath.fileProvider(
                project.provider {
                    SigningSupport.findBuildTool(
                        SigningSupport.resolveSdkDir(extension.sdkDirectory.orNull?.asFile),
                        null,
                        "zipalign",
                    )
                },
            )
            task.apksignerPath.fileProvider(
                project.provider {
                    SigningSupport.findBuildTool(
                        SigningSupport.resolveSdkDir(extension.sdkDirectory.orNull?.asFile),
                        null,
                        "apksigner",
                    )
                },
            )
            task.jarsignerPath.fileProvider(
                project.provider { SigningSupport.findJarsigner(null) },
            )
        }
        project.afterEvaluate {
            val variant =
                extension.variants.findByName("release")
                    ?: extension.variants.firstOrNull()
            if (variant != null) {
                config.configure { task ->
                    task.variantName.set(variant.name)
                    task.stringEncryptionEnabled.set(variant.stringEncryption.enabled)
                    task.includePackages.set(variant.stringEncryption.includePackages)
                    task.excludePackages.set(variant.stringEncryption.excludePackages)
                    task.minLength.set(variant.stringEncryption.minLength)
                    task.seed.set(variant.stringEncryption.seed)
                    task.resourceObfuscationEnabled.set(variant.resourceObfuscation.enabled)
                    task.resourceWhitelist.set(variant.resourceObfuscation.whitelist)
                    task.resourceDryRun.set(variant.resourceObfuscation.dryRun)
                    task.integrityEnabled.set(variant.integrity.enabled)
                    task.expectedCertSha256.set(variant.integrity.expectedCertSha256)
                    task.integrityPolicy.set(variant.integrity.policy)
                    task.checkSignature.set(variant.integrity.checkSignature)
                    task.checkDex.set(variant.integrity.checkDex)
                    task.checkDebug.set(variant.integrity.checkDebug)
                    task.enableJni.set(variant.integrity.enableJni)
                    task.checkRoot.set(variant.integrity.checkRoot)
                    task.checkHooking.set(variant.integrity.checkHooking)
                    task.checkEmulator.set(variant.integrity.checkEmulator)
                    task.checkOverlay.set(variant.integrity.checkOverlay)
                    task.checkAccessibility.set(variant.integrity.checkAccessibility)
                    task.checkScreenCapture.set(variant.integrity.checkScreenCapture)
                    task.checkAppClone.set(variant.integrity.checkAppClone)
                    task.checkDeveloperOptions.set(variant.integrity.checkDeveloperOptions)
                    task.checkVpn.set(variant.integrity.checkVpn)
                    task.checkRootHiding.set(variant.integrity.checkRootHiding)
                    task.checkMalware.set(variant.integrity.checkMalware)
                    task.accessibilityAllowlist.set(variant.integrity.accessibilityAllowlist)
                    task.rootHidingThreshold.set(variant.integrity.rootHidingThreshold)
                    task.malwareListUrl.set(variant.integrity.malwareListUrl)
                    task.malwareAllowlist.set(variant.integrity.malwareAllowlist)
                    task.telemetryEnabled.set(variant.telemetry.enabled)
                    task.telemetryEndpoint.set(variant.telemetry.endpoint)
                    task.telemetrySampling.set(variant.telemetry.sampling)
                    task.telemetryBatchSize.set(variant.telemetry.batchSize)
                    task.telemetryMaxQueue.set(variant.telemetry.maxQueue)
                    task.telemetryIncludeDeviceModel.set(variant.telemetry.includeDeviceModel)
                    task.telemetryAttestSigningKey.set(variant.telemetry.attestSigningKey)
                    task.vaultMode.set(variant.stringEncryption.vaultMode)
                    task.enumInitializers.set(variant.stringEncryption.enumInitializers)
                    task.signatureBinding.set(variant.stringEncryption.signatureBinding)
                    task.flattenEnabled.set(variant.controlFlowFlattening.enabled)
                    task.flattenMethods.set(variant.controlFlowFlattening.methods)
                    task.staticStringEncryptionEnabled.set(variant.staticStringEncryption.enabled)
                    task.staticStringFields.set(variant.staticStringEncryption.fields)
                    task.stripSourceFile.set(variant.stripSourceFile)
                    task.stripDebugInfo.set(variant.stripDebugInfo)
                    task.distributedIntegrityEnabled.set(variant.distributedIntegrity.enabled)
                    task.distributedIntegrityDensity.set(variant.distributedIntegrity.density)
                    task.distributedIntegrityIncludePackages.set(variant.distributedIntegrity.includePackages)
                    task.distributedIntegrityExcludePackages.set(variant.distributedIntegrity.excludePackages)
                    task.distributedIntegrityExcludeMethods.set(variant.distributedIntegrity.excludeMethods)
                    task.distributedIntegrityHotPathAvoidance.set(variant.distributedIntegrity.hotPathAvoidance)
                    task.distributedIntegrityHotPaths.set(variant.distributedIntegrity.hotPaths)
                    task.assetEncryptionEnabled.set(variant.assetEncryption.enabled)
                    task.assetEncryptionGlobs.set(variant.assetEncryption.globs)
                    task.codeVirtualizationEnabled.set(variant.codeVirtualization.enabled)
                    task.codeVirtualizationMethods.set(variant.codeVirtualization.methods)
                    task.codeVirtualizationOnUnsupported.set(variant.codeVirtualization.onUnsupported)
                    task.codeVirtualizationEncryptBytecode.set(variant.codeVirtualization.encryptBytecode)
                    task.arithmeticObfuscationEnabled.set(variant.arithmeticObfuscation.enabled)
                    task.arithmeticObfuscationMethods.set(variant.arithmeticObfuscation.methods)
                    task.arithmeticObfuscationIntensity.set(variant.arithmeticObfuscation.intensity)
                    task.callHidingEnabled.set(variant.callHiding.enabled)
                    task.callHidingMethods.set(variant.callHiding.methods)
                    task.callHidingTargets.set(variant.callHiding.targets)
                    task.classEncryptionEnabled.set(variant.classEncryption.enabled)
                    task.classEncryptionClasses.set(variant.classEncryption.classes)
                    task.classEncryptionPackages.set(variant.classEncryption.packages)
                    task.classEncryptionEntryPoints.set(variant.classEncryption.entryPoints)
                    task.classEncryptionOnDirectReference.set(variant.classEncryption.onDirectReference)
                    task.classEncryptionPayloadLocation.set(variant.classEncryption.payloadLocation)
                    task.classEncryptionMinSdkPolicy.set(variant.classEncryption.minSdkPolicy)
                }
            }
        }
        keep.configure { }
    }

    private fun hookAndroidIfPresent(project: Project, extension: TakyaExtension) {
        val configure = {
            try {
                Class.forName("com.android.build.api.variant.ApplicationAndroidComponentsExtension")
                val hook = Class.forName("io.nubit.takya.gradle.android.TakyaAndroidHook")
                val instance = hook.getField("INSTANCE").get(null)
                hook.getMethod("configure", Project::class.java, TakyaExtension::class.java)
                    .invoke(instance, project, extension)
            } catch (error: ClassNotFoundException) {
                project.logger.info("Takya: AGP is not on the classpath; Android variant wiring skipped")
            } catch (error: ReflectiveOperationException) {
                throw IllegalStateException("Takya failed to configure AGP integration", error)
            }
        }
        project.pluginManager.withPlugin("com.android.application") { configure() }
    }
}
