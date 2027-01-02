package io.nubit.takya.gradle.tasks

import io.nubit.takya.gradle.internal.TakyaConfigJson
import io.nubit.takya.gradle.internal.TakyaConfigModel
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.TaskAction

@CacheableTask
abstract class GenerateTakyaConfigTask : DefaultTask() {
    @get:Input
    abstract val variantName: Property<String>

    @get:Input
    abstract val stringEncryptionEnabled: Property<Boolean>

    @get:Input
    abstract val includePackages: ListProperty<String>

    @get:Input
    abstract val excludePackages: ListProperty<String>

    @get:Input
    abstract val minLength: Property<Int>

    @get:Input
    @get:Optional
    abstract val seed: Property<String>

    @get:Input
    abstract val resourceObfuscationEnabled: Property<Boolean>

    @get:Input
    abstract val resourceWhitelist: ListProperty<String>

    @get:Input
    abstract val resourceDryRun: Property<Boolean>

    @get:Input
    abstract val integrityEnabled: Property<Boolean>

    @get:Input
    @get:Optional
    abstract val expectedCertSha256: Property<String>

    @get:Input
    abstract val integrityPolicy: Property<String>

    @get:Input
    abstract val checkSignature: Property<Boolean>

    @get:Input
    abstract val checkDex: Property<Boolean>

    @get:Input
    abstract val checkDebug: Property<Boolean>

    @get:Input
    abstract val enableJni: Property<Boolean>

    @get:Input
    abstract val checkRoot: Property<Boolean>

    @get:Input
    abstract val checkHooking: Property<Boolean>

    @get:Input
    abstract val checkEmulator: Property<Boolean>

    @get:Input
    abstract val checkOverlay: Property<Boolean>

    @get:Input
    abstract val checkAccessibility: Property<Boolean>

    @get:Input
    abstract val checkScreenCapture: Property<Boolean>

    @get:Input
    abstract val checkAppClone: Property<Boolean>

    @get:Input
    abstract val checkDeveloperOptions: Property<Boolean>

    @get:Input
    abstract val checkVpn: Property<Boolean>

    @get:Input
    abstract val checkRootHiding: Property<Boolean>

    @get:Input
    abstract val checkMalware: Property<Boolean>

    @get:Input
    abstract val accessibilityAllowlist: ListProperty<String>

    @get:Input
    abstract val rootHidingThreshold: Property<Int>

    @get:Input
    @get:Optional
    abstract val malwareListUrl: Property<String>

    @get:Input
    abstract val malwareAllowlist: ListProperty<String>

    @get:Input
    abstract val telemetryEnabled: Property<Boolean>

    @get:Input
    @get:Optional
    abstract val telemetryEndpoint: Property<String>

    @get:Input
    abstract val telemetrySampling: Property<Int>

    @get:Input
    abstract val telemetryBatchSize: Property<Int>

    @get:Input
    abstract val telemetryMaxQueue: Property<Int>

    @get:Input
    abstract val telemetryIncludeDeviceModel: Property<Boolean>

    @get:Input
    abstract val telemetryAttestSigningKey: Property<Boolean>

    @get:Input
    abstract val vaultMode: Property<String>

    @get:Input
    abstract val enumInitializers: Property<Boolean>

    @get:Input
    abstract val signatureBinding: Property<Boolean>

    @get:Input
    abstract val flattenEnabled: Property<Boolean>

    @get:Input
    abstract val flattenMethods: ListProperty<String>

    @get:Input
    abstract val staticStringEncryptionEnabled: Property<Boolean>

    @get:Input
    abstract val staticStringFields: ListProperty<String>

    @get:Input
    abstract val stripSourceFile: Property<Boolean>

    @get:Input
    abstract val stripDebugInfo: Property<Boolean>

    @get:Input
    abstract val distributedIntegrityEnabled: Property<Boolean>

    @get:Input
    abstract val distributedIntegrityDensity: Property<Int>

    @get:Input
    abstract val distributedIntegrityIncludePackages: ListProperty<String>

    @get:Input
    abstract val distributedIntegrityExcludePackages: ListProperty<String>

    @get:Input
    abstract val distributedIntegrityExcludeMethods: ListProperty<String>

    @get:Input
    abstract val distributedIntegrityHotPathAvoidance: Property<Boolean>

    @get:Input
    abstract val distributedIntegrityHotPaths: ListProperty<String>

    @get:Input
    abstract val assetEncryptionEnabled: Property<Boolean>

    @get:Input
    abstract val assetEncryptionGlobs: ListProperty<String>

    @get:Input
    abstract val codeVirtualizationEnabled: Property<Boolean>

    @get:Input
    abstract val codeVirtualizationMethods: ListProperty<String>

    @get:Input
    abstract val codeVirtualizationOnUnsupported: Property<String>

    @get:Input
    abstract val codeVirtualizationEncryptBytecode: Property<Boolean>

    @get:Input
    abstract val arithmeticObfuscationEnabled: Property<Boolean>

    @get:Input
    abstract val arithmeticObfuscationMethods: ListProperty<String>

    @get:Input
    abstract val arithmeticObfuscationIntensity: Property<String>

    @get:Input
    abstract val callHidingEnabled: Property<Boolean>

    @get:Input
    abstract val callHidingMethods: ListProperty<String>

    @get:Input
    abstract val callHidingTargets: ListProperty<String>

    @get:Input
    abstract val classEncryptionEnabled: Property<Boolean>

    @get:Input
    abstract val classEncryptionClasses: ListProperty<String>

    @get:Input
    abstract val classEncryptionPackages: ListProperty<String>

    @get:Input
    abstract val classEncryptionEntryPoints: ListProperty<String>

    @get:Input
    abstract val classEncryptionOnDirectReference: Property<String>

    @get:Input
    abstract val classEncryptionPayloadLocation: Property<String>

    @get:Input
    abstract val classEncryptionMinSdkPolicy: Property<String>

    @get:OutputFile
    abstract val configFile: RegularFileProperty

    @TaskAction
    fun generate() {
        val model =
            TakyaConfigModel(
                variant = variantName.get(),
                mapping = null,
                report = null,
                stringEncryptionEnabled = stringEncryptionEnabled.get(),
                includePackages = includePackages.get(),
                excludePackages = excludePackages.get(),
                minLength = minLength.get(),
                seed = seed.orNull,
                resourceObfuscationEnabled = resourceObfuscationEnabled.get(),
                resourceWhitelist = resourceWhitelist.get(),
                resourceDryRun = resourceDryRun.get(),
                integrityEnabled = integrityEnabled.get(),
                expectedCertSha256 = expectedCertSha256.orNull,
                integrityPolicy = integrityPolicy.get(),
                checkSignature = checkSignature.get(),
                checkDex = checkDex.get(),
                checkDebug = checkDebug.get(),
                enableJni = enableJni.get(),
                checkRoot = checkRoot.get(),
                checkHooking = checkHooking.get(),
                checkEmulator = checkEmulator.get(),
                checkOverlay = checkOverlay.get(),
                checkAccessibility = checkAccessibility.get(),
                checkScreenCapture = checkScreenCapture.get(),
                checkAppClone = checkAppClone.get(),
                checkDeveloperOptions = checkDeveloperOptions.get(),
                checkVpn = checkVpn.get(),
                checkRootHiding = checkRootHiding.get(),
                checkMalware = checkMalware.get(),
                accessibilityAllowlist = accessibilityAllowlist.get(),
                rootHidingThreshold = rootHidingThreshold.get(),
                malwareListUrl = malwareListUrl.orNull,
                malwareAllowlist = malwareAllowlist.get(),
                telemetryEnabled = telemetryEnabled.get(),
                telemetryEndpoint = telemetryEndpoint.orNull,
                telemetrySampling = telemetrySampling.get(),
                telemetryBatchSize = telemetryBatchSize.get(),
                telemetryMaxQueue = telemetryMaxQueue.get(),
                telemetryIncludeDeviceModel = telemetryIncludeDeviceModel.get(),
                telemetryAttestSigningKey = telemetryAttestSigningKey.get(),
                vaultMode = vaultMode.get(),
                enumInitializers = enumInitializers.get(),
                signatureBinding = signatureBinding.get(),
                flattenEnabled = flattenEnabled.get(),
                flattenMethods = flattenMethods.get(),
                staticStringEncryptionEnabled = staticStringEncryptionEnabled.get(),
                staticStringFields = staticStringFields.get(),
                stripSourceFile = stripSourceFile.get(),
                stripDebugInfo = stripDebugInfo.get(),
                distributedIntegrityEnabled = distributedIntegrityEnabled.get(),
                distributedIntegrityDensity = distributedIntegrityDensity.get(),
                distributedIntegrityIncludePackages = distributedIntegrityIncludePackages.get(),
                distributedIntegrityExcludePackages = distributedIntegrityExcludePackages.get(),
                distributedIntegrityExcludeMethods = distributedIntegrityExcludeMethods.get(),
                distributedIntegrityHotPathAvoidance = distributedIntegrityHotPathAvoidance.get(),
                distributedIntegrityHotPaths = distributedIntegrityHotPaths.get(),
                assetEncryptionEnabled = assetEncryptionEnabled.get(),
                assetEncryptionGlobs = assetEncryptionGlobs.get(),
                codeVirtualizationEnabled = codeVirtualizationEnabled.get(),
                codeVirtualizationMethods = codeVirtualizationMethods.get(),
                codeVirtualizationOnUnsupported = codeVirtualizationOnUnsupported.get(),
                codeVirtualizationEncryptBytecode = codeVirtualizationEncryptBytecode.get(),
                arithmeticObfuscationEnabled = arithmeticObfuscationEnabled.get(),
                arithmeticObfuscationMethods = arithmeticObfuscationMethods.get(),
                arithmeticObfuscationIntensity = arithmeticObfuscationIntensity.get(),
                callHidingEnabled = callHidingEnabled.get(),
                callHidingMethods = callHidingMethods.get(),
                callHidingTargets = callHidingTargets.get(),
                classEncryptionEnabled = classEncryptionEnabled.get(),
                classEncryptionClasses = classEncryptionClasses.get(),
                classEncryptionPackages = classEncryptionPackages.get(),
                classEncryptionEntryPoints = classEncryptionEntryPoints.get(),
                classEncryptionOnDirectReference = classEncryptionOnDirectReference.get(),
                classEncryptionPayloadLocation = classEncryptionPayloadLocation.get(),
                classEncryptionMinSdkPolicy = classEncryptionMinSdkPolicy.get(),
            )
        TakyaConfigJson.write(configFile.get().asFile, model)
        logger.lifecycle("Takya: wrote {}", configFile.get().asFile)
    }
}
