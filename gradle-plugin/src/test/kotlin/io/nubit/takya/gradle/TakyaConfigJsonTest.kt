package io.nubit.takya.gradle

import io.nubit.takya.gradle.internal.TakyaConfigJson
import io.nubit.takya.gradle.internal.TakyaConfigModel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TakyaConfigJsonTest {
    @Test
    fun rendersDeterministicVersionedJson() {
        val json =
            TakyaConfigJson.render(
                TakyaConfigModel(
                    variant = "release",
                    mapping = null,
                    report = null,
                    stringEncryptionEnabled = true,
                    includePackages = listOf("io.nubit.sample"),
                    excludePackages = listOf("io.nubit.sample.legacy"),
                    minLength = 4,
                    seed = "74616b7961",
                    resourceObfuscationEnabled = false,
                    resourceWhitelist = listOf("drawable/ic_launcher*"),
                    resourceDryRun = false,
                    integrityEnabled = false,
                    expectedCertSha256 = null,
                    integrityPolicy = "report_only",
                    checkSignature = true,
                    checkDex = true,
                    checkDebug = true,
                    enableJni = true,
                    checkRoot = false,
                    checkHooking = false,
                    checkEmulator = false,
                    checkOverlay = false,
                    checkAccessibility = false,
                    checkScreenCapture = false,
                    checkAppClone = false,
                    checkDeveloperOptions = false,
                    checkVpn = false,
                    checkRootHiding = false,
                    checkMalware = false,
                    accessibilityAllowlist = emptyList(),
                    rootHidingThreshold = 0,
                    malwareListUrl = null,
                    malwareAllowlist = emptyList(),
                    telemetryEnabled = false,
                    telemetryEndpoint = null,
                    telemetrySampling = 100,
                    telemetryBatchSize = 8,
                    telemetryMaxQueue = 64,
                    telemetryIncludeDeviceModel = false,
                    telemetryAttestSigningKey = false,
                    vaultMode = "dex",
                    enumInitializers = false,
                    signatureBinding = false,
                    flattenEnabled = false,
                    flattenMethods = emptyList(),
                    staticStringEncryptionEnabled = false,
                    staticStringFields = emptyList(),
                    stripSourceFile = false,
                    stripDebugInfo = false,
                    distributedIntegrityEnabled = false,
                    distributedIntegrityDensity = 8,
                    distributedIntegrityIncludePackages = emptyList(),
                    distributedIntegrityExcludePackages = emptyList(),
                    distributedIntegrityExcludeMethods = emptyList(),
                    distributedIntegrityHotPathAvoidance = true,
                    distributedIntegrityHotPaths = emptyList(),
                    assetEncryptionEnabled = false,
                    assetEncryptionGlobs = emptyList(),
                    codeVirtualizationEnabled = false,
                    codeVirtualizationMethods = emptyList(),
                    codeVirtualizationOnUnsupported = "error",
                    codeVirtualizationEncryptBytecode = true,
                    arithmeticObfuscationEnabled = false,
                    arithmeticObfuscationMethods = emptyList(),
                    arithmeticObfuscationIntensity = "medium",
                    callHidingEnabled = false,
                    callHidingMethods = emptyList(),
                    callHidingTargets = emptyList(),
                    classEncryptionEnabled = false,
                    classEncryptionClasses = emptyList(),
                    classEncryptionPackages = emptyList(),
                    classEncryptionEntryPoints = emptyList(),
                    classEncryptionOnDirectReference = "error",
                    classEncryptionPayloadLocation = "asset",
                    classEncryptionMinSdkPolicy = "refuse",
                ),
            )
        val expected =
            """
            {
              "schema": "takya-config/v1",
              "variant": "release",
              "mapping": null,
              "report": null,
              "stringEncryption": {
                "enabled": true,
                "includePackages": ["io.nubit.sample"],
                "excludePackages": ["io.nubit.sample.legacy"],
                "minLength": 4,
                "seed": "74616b7961",
                "vaultMode": "dex",
                "enumInitializers": false,
                "signatureBinding": false
              },
              "resourceObfuscation": {
                "enabled": false,
                "whitelist": ["drawable/ic_launcher*"],
                "dryRun": false
              },
              "integrity": {
                "enabled": false,
                "expectedCertSha256": null,
                "policy": "report_only",
                "checkSignature": true,
                "checkDex": true,
                "checkDebug": true,
                "enableJni": true,
                "checkRoot": false,
                "checkHooking": false,
                "checkEmulator": false,
                "checkOverlay": false,
                "checkAccessibility": false,
                "checkScreenCapture": false,
                "checkAppClone": false,
                "checkDeveloperOptions": false,
                "checkVpn": false,
                "checkRootHiding": false,
                "checkMalware": false,
                "accessibilityAllowlist": [],
                "rootHidingThreshold": 0,
                "malwareListUrl": null,
                "malwareAllowlist": []
              },
              "telemetry": {
                "enabled": false,
                "endpoint": null,
                "sampling": 100,
                "batchSize": 8,
                "maxQueue": 64,
                "includeDeviceModel": false,
                "attestSigningKey": false
              },
              "controlFlowFlattening": {
                "enabled": false,
                "methods": []
              },
              "staticStringEncryption": {
                "enabled": false,
                "fields": []
              },
              "stripSourceFile": false,
              "stripDebugInfo": false,
              "distributedIntegrity": {
                "enabled": false,
                "density": 8,
                "includePackages": [],
                "excludePackages": [],
                "excludeMethods": [],
                "hotPathAvoidance": true,
                "hotPaths": []
              },
              "assetEncryption": {
                "enabled": false,
                "globs": []
              },
              "codeVirtualization": {
                "enabled": false,
                "methods": [],
                "onUnsupported": "error",
                "encryptBytecode": true
              },
              "arithmeticObfuscation": {
                "enabled": false,
                "methods": [],
                "intensity": "medium"
              },
              "callHiding": {
                "enabled": false,
                "methods": [],
                "targets": []
              },
              "classEncryption": {
                "enabled": false,
                "classes": [],
                "packages": [],
                "entryPoints": [],
                "onDirectReference": "error",
                "payloadLocation": "asset",
                "minSdkPolicy": "refuse"
              }
            }

            """.trimIndent()
        assertEquals(expected, json)
        assertTrue(json.contains("\"schema\": \"takya-config/v1\""))
    }

    @Test
    fun rendersEnabledTelemetryEndpoint() {
        val json =
            TakyaConfigJson.render(
                TakyaConfigModel(
                    variant = "release",
                    mapping = null,
                    report = null,
                    stringEncryptionEnabled = true,
                    includePackages = emptyList(),
                    excludePackages = emptyList(),
                    minLength = 1,
                    seed = null,
                    resourceObfuscationEnabled = false,
                    resourceWhitelist = emptyList(),
                    resourceDryRun = false,
                    integrityEnabled = true,
                    expectedCertSha256 = null,
                    integrityPolicy = "report_only",
                    checkSignature = true,
                    checkDex = true,
                    checkDebug = true,
                    enableJni = true,
                    checkRoot = false,
                    checkHooking = false,
                    checkEmulator = false,
                    checkOverlay = false,
                    checkAccessibility = false,
                    checkScreenCapture = false,
                    checkAppClone = false,
                    checkDeveloperOptions = false,
                    checkVpn = false,
                    checkRootHiding = false,
                    checkMalware = false,
                    accessibilityAllowlist = emptyList(),
                    rootHidingThreshold = 0,
                    malwareListUrl = null,
                    malwareAllowlist = emptyList(),
                    telemetryEnabled = true,
                    telemetryEndpoint = "https://collector.example/v1/events",
                    telemetrySampling = 25,
                    telemetryBatchSize = 4,
                    telemetryMaxQueue = 32,
                    telemetryIncludeDeviceModel = false,
                    telemetryAttestSigningKey = true,
                    vaultMode = "dex",
                    enumInitializers = false,
                    signatureBinding = false,
                    flattenEnabled = false,
                    flattenMethods = emptyList(),
                    staticStringEncryptionEnabled = false,
                    staticStringFields = emptyList(),
                    stripSourceFile = false,
                    stripDebugInfo = false,
                    distributedIntegrityEnabled = false,
                    distributedIntegrityDensity = 8,
                    distributedIntegrityIncludePackages = emptyList(),
                    distributedIntegrityExcludePackages = emptyList(),
                    distributedIntegrityExcludeMethods = emptyList(),
                    distributedIntegrityHotPathAvoidance = true,
                    distributedIntegrityHotPaths = emptyList(),
                    assetEncryptionEnabled = false,
                    assetEncryptionGlobs = emptyList(),
                    codeVirtualizationEnabled = false,
                    codeVirtualizationMethods = emptyList(),
                    codeVirtualizationOnUnsupported = "error",
                    codeVirtualizationEncryptBytecode = true,
                    arithmeticObfuscationEnabled = false,
                    arithmeticObfuscationMethods = emptyList(),
                    arithmeticObfuscationIntensity = "medium",
                    callHidingEnabled = false,
                    callHidingMethods = emptyList(),
                    callHidingTargets = emptyList(),
                    classEncryptionEnabled = false,
                    classEncryptionClasses = emptyList(),
                    classEncryptionPackages = emptyList(),
                    classEncryptionEntryPoints = emptyList(),
                    classEncryptionOnDirectReference = "error",
                    classEncryptionPayloadLocation = "asset",
                    classEncryptionMinSdkPolicy = "refuse",
                ),
            )
        assertTrue(json.contains("\"enabled\": true"))
        assertTrue(json.contains("https://collector.example/v1/events"))
        assertTrue(json.contains("\"sampling\": 25"))
        assertTrue(json.contains("\"attestSigningKey\": true"))
    }
}
