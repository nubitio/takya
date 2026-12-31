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
                    accessibilityAllowlist = emptyList(),
                    vaultMode = "dex",
                    enumInitializers = false,
                    flattenEnabled = false,
                    flattenMethods = emptyList(),
                    staticStringEncryptionEnabled = false,
                    staticStringFields = emptyList(),
                    stripSourceFile = false,
                    stripDebugInfo = false,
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
                "enumInitializers": false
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
                "accessibilityAllowlist": []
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
              "stripDebugInfo": false
            }

            """.trimIndent()
        assertEquals(expected, json)
        assertTrue(json.contains("\"schema\": \"takya-config/v1\""))
    }
}
