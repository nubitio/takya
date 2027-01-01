package io.nubit.takya.gradle.android

import com.android.build.api.artifact.SingleArtifact
import com.android.build.api.variant.ApplicationAndroidComponentsExtension
import com.android.build.api.variant.ApplicationVariant
import io.nubit.takya.gradle.TakyaExtension
import io.nubit.takya.gradle.TakyaVariantConfig
import io.nubit.takya.gradle.internal.BinaryResolver
import io.nubit.takya.gradle.internal.DownloadRequest
import io.nubit.takya.gradle.internal.SigningSupport
import io.nubit.takya.gradle.tasks.GenerateTakyaConfigTask
import io.nubit.takya.gradle.tasks.GenerateTakyaKeepRulesTask
import io.nubit.takya.gradle.tasks.TakyaProtectApkTask
import io.nubit.takya.gradle.tasks.TakyaProtectBundleTask
import org.gradle.api.Project
import org.gradle.api.file.RegularFile
import org.gradle.api.provider.Provider
import java.io.File

object TakyaAndroidHook {
    fun configure(project: Project, extension: TakyaExtension) {
        val androidComponents =
            project.extensions.findByType(ApplicationAndroidComponentsExtension::class.java)
                ?: return
        androidComponents.onVariants { variant ->
            configureVariant(project, extension, variant)
        }
    }

    private fun configureVariant(
        project: Project,
        extension: TakyaExtension,
        variant: ApplicationVariant,
    ) {
        val variantConfig = resolveVariantConfig(extension, variant)
        val globallyEnabled = extension.enabled
        val variantEnabled = variantConfig?.enabled
        val defaultEnabled = variant.buildType != "debug"
        val keepTask =
            project.tasks.register(
                "generate${variant.name.replaceFirstChar { it.uppercase() }}TakyaKeepRules",
                GenerateTakyaKeepRulesTask::class.java,
            ) { task ->
                task.outputFile.set(
                    project.layout.buildDirectory.file("takya/${variant.name}/takya-rules.pro"),
                )
            }
        variant.proguardFiles.add(keepTask.flatMap { it.outputFile })

        val mappingProvider: Provider<RegularFile>? =
            if (variant.isMinifyEnabled) {
                variant.artifacts.get(SingleArtifact.OBFUSCATION_MAPPING_FILE)
            } else {
                null
            }

        val configTask =
            project.tasks.register(
                "generate${variant.name.replaceFirstChar { it.uppercase() }}TakyaConfig",
                GenerateTakyaConfigTask::class.java,
            ) { task ->
                task.variantName.set(variant.name)
                val strings = variantConfig?.stringEncryption
                task.stringEncryptionEnabled.set(strings?.enabled ?: project.provider { true })
                task.includePackages.set(strings?.includePackages ?: project.provider { emptyList() })
                task.excludePackages.set(strings?.excludePackages ?: project.provider { emptyList() })
                task.minLength.set(strings?.minLength ?: project.provider { 1 })
                if (strings != null) {
                    task.seed.set(strings.seed)
                    task.vaultMode.set(strings.vaultMode)
                    task.enumInitializers.set(strings.enumInitializers)
                    task.signatureBinding.set(strings.signatureBinding)
                } else {
                    task.vaultMode.convention("dex")
                    task.enumInitializers.convention(false)
                    task.signatureBinding.convention(false)
                }
                val flatten = variantConfig?.controlFlowFlattening
                task.flattenEnabled.set(flatten?.enabled ?: project.provider { false })
                task.flattenMethods.set(flatten?.methods ?: project.provider { emptyList() })
                val staticStrings = variantConfig?.staticStringEncryption
                task.staticStringEncryptionEnabled.set(staticStrings?.enabled ?: project.provider { false })
                task.staticStringFields.set(staticStrings?.fields ?: project.provider { emptyList() })
                task.stripSourceFile.set(variantConfig?.stripSourceFile ?: project.provider { false })
                task.stripDebugInfo.set(variantConfig?.stripDebugInfo ?: project.provider { false })
                val probes = variantConfig?.distributedIntegrity
                task.distributedIntegrityEnabled.set(probes?.enabled ?: project.provider { false })
                task.distributedIntegrityDensity.set(probes?.density ?: project.provider { 8 })
                task.distributedIntegrityExcludePackages.set(probes?.excludePackages ?: project.provider { emptyList() })
                task.distributedIntegrityExcludeMethods.set(probes?.excludeMethods ?: project.provider { emptyList() })
                task.distributedIntegrityHotPathAvoidance.set(probes?.hotPathAvoidance ?: project.provider { true })
                task.distributedIntegrityHotPaths.set(probes?.hotPaths ?: project.provider { emptyList() })
                val assets = variantConfig?.assetEncryption
                task.assetEncryptionEnabled.set(assets?.enabled ?: project.provider { false })
                task.assetEncryptionGlobs.set(assets?.globs ?: project.provider { emptyList() })
                val vm = variantConfig?.codeVirtualization
                task.codeVirtualizationEnabled.set(vm?.enabled ?: project.provider { false })
                task.codeVirtualizationMethods.set(vm?.methods ?: project.provider { emptyList() })
                task.codeVirtualizationOnUnsupported.set(vm?.onUnsupported ?: project.provider { "error" })
                task.codeVirtualizationEncryptBytecode.set(vm?.encryptBytecode ?: project.provider { true })
                val arithmetic = variantConfig?.arithmeticObfuscation
                task.arithmeticObfuscationEnabled.set(arithmetic?.enabled ?: project.provider { false })
                task.arithmeticObfuscationMethods.set(arithmetic?.methods ?: project.provider { emptyList() })
                task.arithmeticObfuscationIntensity.set(arithmetic?.intensity ?: project.provider { "medium" })
                val hiding = variantConfig?.callHiding
                task.callHidingEnabled.set(hiding?.enabled ?: project.provider { false })
                task.callHidingMethods.set(hiding?.methods ?: project.provider { emptyList() })
                task.callHidingTargets.set(hiding?.targets ?: project.provider { emptyList() })
                val classes = variantConfig?.classEncryption
                task.classEncryptionEnabled.set(classes?.enabled ?: project.provider { false })
                task.classEncryptionClasses.set(classes?.classes ?: project.provider { emptyList() })
                task.classEncryptionPackages.set(classes?.packages ?: project.provider { emptyList() })
                task.classEncryptionEntryPoints.set(classes?.entryPoints ?: project.provider { emptyList() })
                task.classEncryptionOnDirectReference.set(classes?.onDirectReference ?: project.provider { "error" })
                task.classEncryptionPayloadLocation.set(classes?.payloadLocation ?: project.provider { "asset" })
                task.classEncryptionMinSdkPolicy.set(classes?.minSdkPolicy ?: project.provider { "refuse" })
                val resources = variantConfig?.resourceObfuscation
                task.resourceObfuscationEnabled.set(resources?.enabled ?: project.provider { false })
                task.resourceWhitelist.set(resources?.whitelist ?: project.provider { emptyList() })
                task.resourceDryRun.set(resources?.dryRun ?: project.provider { false })
                val integrity = variantConfig?.integrity
                task.integrityEnabled.set(integrity?.enabled ?: project.provider { false })
                if (integrity != null) {
                    task.expectedCertSha256.set(integrity.expectedCertSha256)
                }
                task.integrityPolicy.set(integrity?.policy ?: project.provider { "report_only" })
                task.checkSignature.set(integrity?.checkSignature ?: project.provider { true })
                task.checkDex.set(integrity?.checkDex ?: project.provider { true })
                task.checkDebug.set(integrity?.checkDebug ?: project.provider { true })
                task.enableJni.set(integrity?.enableJni ?: project.provider { true })
                task.checkRoot.set(integrity?.checkRoot ?: project.provider { false })
                task.checkHooking.set(integrity?.checkHooking ?: project.provider { false })
                task.checkEmulator.set(integrity?.checkEmulator ?: project.provider { false })
                task.checkOverlay.set(integrity?.checkOverlay ?: project.provider { false })
                task.checkAccessibility.set(integrity?.checkAccessibility ?: project.provider { false })
                task.checkScreenCapture.set(integrity?.checkScreenCapture ?: project.provider { false })
                task.checkAppClone.set(integrity?.checkAppClone ?: project.provider { false })
                task.checkDeveloperOptions.set(integrity?.checkDeveloperOptions ?: project.provider { false })
                task.checkVpn.set(integrity?.checkVpn ?: project.provider { false })
                task.checkRootHiding.set(integrity?.checkRootHiding ?: project.provider { false })
                task.checkMalware.set(integrity?.checkMalware ?: project.provider { false })
                task.accessibilityAllowlist.set(
                    integrity?.accessibilityAllowlist ?: project.provider { emptyList() },
                )
                task.rootHidingThreshold.set(integrity?.rootHidingThreshold ?: project.provider { 0 })
                if (integrity != null) {
                    task.malwareListUrl.set(integrity.malwareListUrl)
                }
                task.malwareAllowlist.set(integrity?.malwareAllowlist ?: project.provider { emptyList() })
                val telemetry = variantConfig?.telemetry
                task.telemetryEnabled.set(telemetry?.enabled ?: project.provider { false })
                if (telemetry != null) {
                    task.telemetryEndpoint.set(telemetry.endpoint)
                }
                task.telemetrySampling.set(telemetry?.sampling ?: project.provider { 100 })
                task.telemetryBatchSize.set(telemetry?.batchSize ?: project.provider { 8 })
                task.telemetryMaxQueue.set(telemetry?.maxQueue ?: project.provider { 64 })
                task.telemetryIncludeDeviceModel.set(
                    telemetry?.includeDeviceModel ?: project.provider { false },
                )
                task.telemetryAttestSigningKey.set(
                    telemetry?.attestSigningKey ?: project.provider { false },
                )
                task.configFile.set(
                    project.layout.buildDirectory.file("takya/${variant.name}/takya-config.json"),
                )
            }

        val binaryProvider = project.provider { resolveBinary(project, extension) }
        val sdkDirProvider =
            project.provider {
                SigningSupport.resolveSdkDir(extension.sdkDirectory.orNull?.asFile)
                    ?: readLocalSdkDir(project)
            }

        val apkTask =
            project.tasks.register(
                "takyaProtect${variant.name.replaceFirstChar { it.uppercase() }}Apk",
                TakyaProtectApkTask::class.java,
            )
        val apkTransformRequest =
            variant.artifacts
                .use(apkTask)
                .wiredWithDirectories(
                    TakyaProtectApkTask::inputApkDirectory,
                    TakyaProtectApkTask::outputApkDirectory,
                )
                .toTransformMany(SingleArtifact.APK)

        apkTask.configure { task ->
            task.transformationRequest.set(apkTransformRequest)
            task.configFile.set(configTask.flatMap { it.configFile })
            if (mappingProvider != null) {
                task.mappingFile.set(mappingProvider)
            }
            task.reportDirectory.set(
                project.layout.buildDirectory.dir("takya/${variant.name}/apk-reports"),
            )
            task.takyaBinary.set(project.layout.file(binaryProvider))
            task.protectionEnabled.set(
                project.provider {
                    globallyEnabled.get() && (variantEnabled?.orNull ?: defaultEnabled)
                },
            )
            task.polymorphicBuild.set(
                project.provider {
                    variantConfig?.stringEncryption?.seed?.orNull.isNullOrBlank()
                        && System.getenv("TAKYA_BUILD_SEED").isNullOrBlank()
                },
            )
            configureApkSigning(project, task, variantConfig, sdkDirProvider)
        }

        val bundleTask =
            project.tasks.register(
                "takyaProtect${variant.name.replaceFirstChar { it.uppercase() }}Bundle",
                TakyaProtectBundleTask::class.java,
            )
        variant.artifacts
            .use(bundleTask)
            .wiredWithFiles(
                TakyaProtectBundleTask::inputBundleFile,
                TakyaProtectBundleTask::outputBundleFile,
            )
            .toTransform(SingleArtifact.BUNDLE)

        bundleTask.configure { task ->
            task.configFile.set(configTask.flatMap { it.configFile })
            if (mappingProvider != null) {
                task.mappingFile.set(mappingProvider)
            }
            task.reportFile.set(
                project.layout.buildDirectory.file("takya/${variant.name}/takya-report.json"),
            )
            task.takyaBinary.set(project.layout.file(binaryProvider))
            task.protectionEnabled.set(
                project.provider {
                    globallyEnabled.get() && (variantEnabled?.orNull ?: defaultEnabled)
                },
            )
            task.polymorphicBuild.set(
                project.provider {
                    variantConfig?.stringEncryption?.seed?.orNull.isNullOrBlank()
                        && System.getenv("TAKYA_BUILD_SEED").isNullOrBlank()
                },
            )
            configureBundleSigning(project, task, variantConfig, sdkDirProvider)
        }
    }

    private fun resolveVariantConfig(
        extension: TakyaExtension,
        variant: ApplicationVariant,
    ): TakyaVariantConfig? =
        extension.variants.findByName(variant.name)
            ?: variant.buildType?.let { extension.variants.findByName(it) }

    private fun resolveBinary(project: Project, extension: TakyaExtension): File {
        val search =
            listOf(
                project.layout.buildDirectory.dir("takya/cli").get().asFile,
                File(project.gradle.gradleUserHomeDir, "takya/cli"),
            )
        return BinaryResolver.resolve(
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
    }

    private fun configureApkSigning(
        project: Project,
        task: TakyaProtectApkTask,
        variantConfig: TakyaVariantConfig?,
        sdkDirProvider: Provider<File?>,
    ) {
        val signing = variantConfig?.signing
        task.signingEnabled.set(signing?.enabled ?: project.provider { false })
        if (signing != null) {
            task.keystoreFile.set(signing.keystoreFile)
            task.keystorePassword.set(signing.keystorePassword)
            task.keyAlias.set(signing.keyAlias)
            task.keyPassword.set(signing.keyPassword)
        }
        task.zipalignPath.fileProvider(
            project.provider {
                SigningSupport.findBuildTool(
                    sdkDirProvider.orNull,
                    signing?.zipalignPath?.orNull?.asFile,
                    "zipalign",
                )
            },
        )
        task.apksignerPath.fileProvider(
            project.provider {
                SigningSupport.findBuildTool(
                    sdkDirProvider.orNull,
                    signing?.apksignerPath?.orNull?.asFile,
                    "apksigner",
                )
            },
        )
    }

    private fun configureBundleSigning(
        project: Project,
        task: TakyaProtectBundleTask,
        variantConfig: TakyaVariantConfig?,
        sdkDirProvider: Provider<File?>,
    ) {
        val signing = variantConfig?.signing
        task.signingEnabled.set(signing?.enabled ?: project.provider { false })
        if (signing != null) {
            task.keystoreFile.set(signing.keystoreFile)
            task.keystorePassword.set(signing.keystorePassword)
            task.keyAlias.set(signing.keyAlias)
            task.keyPassword.set(signing.keyPassword)
        }
        task.jarsignerPath.fileProvider(
            project.provider {
                SigningSupport.findJarsigner(signing?.jarsignerPath?.orNull?.asFile)
                    ?: SigningSupport.findBuildTool(sdkDirProvider.orNull, null, "jarsigner")
            },
        )
    }

    private fun readLocalSdkDir(project: Project): File? {
        val local = project.rootProject.file("local.properties")
        if (!local.isFile) {
            return null
        }
        val line =
            local.readLines().firstOrNull { it.startsWith("sdk.dir=") } ?: return null
        val dir = File(line.removePrefix("sdk.dir=").replace("\\\\", "\\"))
        return dir.takeIf { it.isDirectory }
    }
}
