package io.nubit.takya.gradle.internal

import java.io.File

data class TakyaConfigModel(
    val variant: String?,
    val mapping: String?,
    val report: String?,
    val stringEncryptionEnabled: Boolean,
    val includePackages: List<String>,
    val excludePackages: List<String>,
    val minLength: Int,
    val seed: String?,
    val resourceObfuscationEnabled: Boolean,
    val resourceWhitelist: List<String>,
    val resourceDryRun: Boolean,
    val integrityEnabled: Boolean,
    val expectedCertSha256: String?,
    val integrityPolicy: String,
    val checkSignature: Boolean,
    val checkDex: Boolean,
    val checkDebug: Boolean,
    val enableJni: Boolean,
    val checkRoot: Boolean,
    val checkHooking: Boolean,
    val checkEmulator: Boolean,
    val checkOverlay: Boolean,
    val checkAccessibility: Boolean,
    val checkScreenCapture: Boolean,
    val checkAppClone: Boolean,
    val checkDeveloperOptions: Boolean,
    val checkVpn: Boolean,
    val checkRootHiding: Boolean,
    val checkMalware: Boolean,
    val accessibilityAllowlist: List<String>,
    val rootHidingThreshold: Int,
    val malwareListUrl: String?,
    val malwareAllowlist: List<String>,
    val telemetryEnabled: Boolean,
    val telemetryEndpoint: String?,
    val telemetrySampling: Int,
    val telemetryBatchSize: Int,
    val telemetryMaxQueue: Int,
    val telemetryIncludeDeviceModel: Boolean,
    val telemetryAttestSigningKey: Boolean,
    val vaultMode: String,
    val enumInitializers: Boolean,
    val signatureBinding: Boolean,
    val flattenEnabled: Boolean,
    val flattenMethods: List<String>,
    val staticStringEncryptionEnabled: Boolean,
    val staticStringFields: List<String>,
    val stripSourceFile: Boolean,
    val stripDebugInfo: Boolean,
    val distributedIntegrityEnabled: Boolean,
    val distributedIntegrityDensity: Int,
    val distributedIntegrityIncludePackages: List<String>,
    val distributedIntegrityExcludePackages: List<String>,
    val distributedIntegrityExcludeMethods: List<String>,
    val distributedIntegrityHotPathAvoidance: Boolean,
    val distributedIntegrityHotPaths: List<String>,
    val assetEncryptionEnabled: Boolean,
    val assetEncryptionGlobs: List<String>,
    val codeVirtualizationEnabled: Boolean,
    val codeVirtualizationMethods: List<String>,
    val codeVirtualizationOnUnsupported: String,
    val codeVirtualizationEncryptBytecode: Boolean,
    val arithmeticObfuscationEnabled: Boolean,
    val arithmeticObfuscationMethods: List<String>,
    val arithmeticObfuscationIntensity: String,
    val callHidingEnabled: Boolean,
    val callHidingMethods: List<String>,
    val callHidingTargets: List<String>,
    val classEncryptionEnabled: Boolean,
    val classEncryptionClasses: List<String>,
    val classEncryptionPackages: List<String>,
    val classEncryptionEntryPoints: List<String>,
    val classEncryptionOnDirectReference: String,
    val classEncryptionPayloadLocation: String,
    val classEncryptionMinSdkPolicy: String,
)

/**
 * Deterministic `takya-config/v1` serializer. Field order is stable so the
 * Gradle Configuration Cache and the Rust CLI see identical bytes.
 */
object TakyaConfigJson {
    const val SCHEMA: String = "takya-config/v1"

    fun render(model: TakyaConfigModel): String {
        val sb = StringBuilder()
        sb.append("{\n")
        sb.append("  \"schema\": ").append(quote(SCHEMA)).append(",\n")
        sb.append("  \"variant\": ").append(nullable(model.variant)).append(",\n")
        sb.append("  \"mapping\": ").append(nullable(model.mapping)).append(",\n")
        sb.append("  \"report\": ").append(nullable(model.report)).append(",\n")
        sb.append("  \"stringEncryption\": {\n")
        sb.append("    \"enabled\": ").append(model.stringEncryptionEnabled).append(",\n")
        sb.append("    \"includePackages\": ").append(stringArray(model.includePackages)).append(",\n")
        sb.append("    \"excludePackages\": ").append(stringArray(model.excludePackages)).append(",\n")
        sb.append("    \"minLength\": ").append(model.minLength).append(",\n")
        sb.append("    \"seed\": ").append(nullable(model.seed)).append(",\n")
        sb.append("    \"vaultMode\": ").append(quote(model.vaultMode)).append(",\n")
        sb.append("    \"enumInitializers\": ").append(model.enumInitializers).append(",\n")
        sb.append("    \"signatureBinding\": ").append(model.signatureBinding).append("\n")
        sb.append("  },\n")
        sb.append("  \"resourceObfuscation\": {\n")
        sb.append("    \"enabled\": ").append(model.resourceObfuscationEnabled).append(",\n")
        sb.append("    \"whitelist\": ").append(stringArray(model.resourceWhitelist)).append(",\n")
        sb.append("    \"dryRun\": ").append(model.resourceDryRun).append("\n")
        sb.append("  },\n")
        sb.append("  \"integrity\": {\n")
        sb.append("    \"enabled\": ").append(model.integrityEnabled).append(",\n")
        sb.append("    \"expectedCertSha256\": ").append(nullable(model.expectedCertSha256)).append(",\n")
        sb.append("    \"policy\": ").append(quote(model.integrityPolicy)).append(",\n")
        sb.append("    \"checkSignature\": ").append(model.checkSignature).append(",\n")
        sb.append("    \"checkDex\": ").append(model.checkDex).append(",\n")
        sb.append("    \"checkDebug\": ").append(model.checkDebug).append(",\n")
        sb.append("    \"enableJni\": ").append(model.enableJni).append(",\n")
        sb.append("    \"checkRoot\": ").append(model.checkRoot).append(",\n")
        sb.append("    \"checkHooking\": ").append(model.checkHooking).append(",\n")
        sb.append("    \"checkEmulator\": ").append(model.checkEmulator).append(",\n")
        sb.append("    \"checkOverlay\": ").append(model.checkOverlay).append(",\n")
        sb.append("    \"checkAccessibility\": ").append(model.checkAccessibility).append(",\n")
        sb.append("    \"checkScreenCapture\": ").append(model.checkScreenCapture).append(",\n")
        sb.append("    \"checkAppClone\": ").append(model.checkAppClone).append(",\n")
        sb.append("    \"checkDeveloperOptions\": ").append(model.checkDeveloperOptions).append(",\n")
        sb.append("    \"checkVpn\": ").append(model.checkVpn).append(",\n")
        sb.append("    \"checkRootHiding\": ").append(model.checkRootHiding).append(",\n")
        sb.append("    \"checkMalware\": ").append(model.checkMalware).append(",\n")
        sb.append("    \"accessibilityAllowlist\": ").append(stringArray(model.accessibilityAllowlist)).append(",\n")
        sb.append("    \"rootHidingThreshold\": ").append(model.rootHidingThreshold).append(",\n")
        sb.append("    \"malwareListUrl\": ").append(nullable(model.malwareListUrl)).append(",\n")
        sb.append("    \"malwareAllowlist\": ").append(stringArray(model.malwareAllowlist)).append("\n")
        sb.append("  },\n")
        sb.append("  \"telemetry\": {\n")
        sb.append("    \"enabled\": ").append(model.telemetryEnabled).append(",\n")
        sb.append("    \"endpoint\": ").append(nullable(model.telemetryEndpoint)).append(",\n")
        sb.append("    \"sampling\": ").append(model.telemetrySampling).append(",\n")
        sb.append("    \"batchSize\": ").append(model.telemetryBatchSize).append(",\n")
        sb.append("    \"maxQueue\": ").append(model.telemetryMaxQueue).append(",\n")
        sb.append("    \"includeDeviceModel\": ").append(model.telemetryIncludeDeviceModel).append(",\n")
        sb.append("    \"attestSigningKey\": ").append(model.telemetryAttestSigningKey).append("\n")
        sb.append("  },\n")
        sb.append("  \"controlFlowFlattening\": {\n")
        sb.append("    \"enabled\": ").append(model.flattenEnabled).append(",\n")
        sb.append("    \"methods\": ").append(stringArray(model.flattenMethods)).append("\n")
        sb.append("  },\n")
        sb.append("  \"staticStringEncryption\": {\n")
        sb.append("    \"enabled\": ").append(model.staticStringEncryptionEnabled).append(",\n")
        sb.append("    \"fields\": ").append(stringArray(model.staticStringFields)).append("\n")
        sb.append("  },\n")
        sb.append("  \"stripSourceFile\": ").append(model.stripSourceFile).append(",\n")
        sb.append("  \"stripDebugInfo\": ").append(model.stripDebugInfo).append(",\n")
        sb.append("  \"distributedIntegrity\": {\n")
        sb.append("    \"enabled\": ").append(model.distributedIntegrityEnabled).append(",\n")
        sb.append("    \"density\": ").append(model.distributedIntegrityDensity).append(",\n")
        sb.append("    \"includePackages\": ").append(stringArray(model.distributedIntegrityIncludePackages)).append(",\n")
        sb.append("    \"excludePackages\": ").append(stringArray(model.distributedIntegrityExcludePackages)).append(",\n")
        sb.append("    \"excludeMethods\": ").append(stringArray(model.distributedIntegrityExcludeMethods)).append(",\n")
        sb.append("    \"hotPathAvoidance\": ").append(model.distributedIntegrityHotPathAvoidance).append(",\n")
        sb.append("    \"hotPaths\": ").append(stringArray(model.distributedIntegrityHotPaths)).append("\n")
        sb.append("  },\n")
        sb.append("  \"assetEncryption\": {\n")
        sb.append("    \"enabled\": ").append(model.assetEncryptionEnabled).append(",\n")
        sb.append("    \"globs\": ").append(stringArray(model.assetEncryptionGlobs)).append("\n")
        sb.append("  },\n")
        sb.append("  \"codeVirtualization\": {\n")
        sb.append("    \"enabled\": ").append(model.codeVirtualizationEnabled).append(",\n")
        sb.append("    \"methods\": ").append(stringArray(model.codeVirtualizationMethods)).append(",\n")
        sb.append("    \"onUnsupported\": ").append(quote(model.codeVirtualizationOnUnsupported)).append(",\n")
        sb.append("    \"encryptBytecode\": ").append(model.codeVirtualizationEncryptBytecode).append("\n")
        sb.append("  },\n")
        sb.append("  \"arithmeticObfuscation\": {\n")
        sb.append("    \"enabled\": ").append(model.arithmeticObfuscationEnabled).append(",\n")
        sb.append("    \"methods\": ").append(stringArray(model.arithmeticObfuscationMethods)).append(",\n")
        sb.append("    \"intensity\": ").append(quote(model.arithmeticObfuscationIntensity)).append("\n")
        sb.append("  },\n")
        sb.append("  \"callHiding\": {\n")
        sb.append("    \"enabled\": ").append(model.callHidingEnabled).append(",\n")
        sb.append("    \"methods\": ").append(stringArray(model.callHidingMethods)).append(",\n")
        sb.append("    \"targets\": ").append(stringArray(model.callHidingTargets)).append("\n")
        sb.append("  },\n")
        sb.append("  \"classEncryption\": {\n")
        sb.append("    \"enabled\": ").append(model.classEncryptionEnabled).append(",\n")
        sb.append("    \"classes\": ").append(stringArray(model.classEncryptionClasses)).append(",\n")
        sb.append("    \"packages\": ").append(stringArray(model.classEncryptionPackages)).append(",\n")
        sb.append("    \"entryPoints\": ").append(stringArray(model.classEncryptionEntryPoints)).append(",\n")
        sb.append("    \"onDirectReference\": ").append(quote(model.classEncryptionOnDirectReference)).append(",\n")
        sb.append("    \"payloadLocation\": ").append(quote(model.classEncryptionPayloadLocation)).append(",\n")
        sb.append("    \"minSdkPolicy\": ").append(quote(model.classEncryptionMinSdkPolicy)).append("\n")
        sb.append("  }\n")
        sb.append("}\n")
        return sb.toString()
    }

    fun write(file: File, model: TakyaConfigModel) {
        file.parentFile?.mkdirs()
        file.writeText(render(model))
    }

    private fun nullable(value: String?): String = if (value == null) "null" else quote(value)

    private fun stringArray(values: List<String>): String =
        values.joinToString(prefix = "[", postfix = "]") { quote(it) }

    private fun quote(value: String): String {
        val escaped =
            buildString(value.length + 2) {
                value.forEach { ch ->
                    when (ch) {
                        '\\' -> append("\\\\")
                        '"' -> append("\\\"")
                        '\n' -> append("\\n")
                        '\r' -> append("\\r")
                        '\t' -> append("\\t")
                        else -> append(ch)
                    }
                }
            }
        return "\"$escaped\""
    }
}
