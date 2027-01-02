plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("io.nubit.takya")
}

android {
    namespace = "io.nubit.takya.sample"
    compileSdk = 34

    defaultConfig {
        applicationId = "io.nubit.takya.sample"
        minSdk = 24
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        create("release") {
            storeFile = rootProject.file("keystore/takya-sample.jks")
            storePassword = "takya-sample"
            keyAlias = "takya"
            keyPassword = "takya-sample"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
    sourceSets {
        getByName("main") {
            java.srcDir("../../../runtime/takya-runtime-android/src/main/java")
        }
    }
}

dependencies {
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
}

// -PtakyaSampleTampered builds what a repackaged app looks like to the runtime: the pinned
// certificate is not the one that signs the APK, under `fail_fast`. scripts/adb-smoke.sh checks
// on a device that the integrity check and the probes stop it (TAKYA_SMOKE_TAMPERED=1).
val tampered = providers.gradleProperty("takyaSampleTampered").isPresent

// -PtakyaSampleStrict builds the sample as it is, but under `fail_fast`. Under `report_only` a
// probe that fails on an app nobody touched goes unseen; here it stops a method and the smoke
// misses its line.
val strict = providers.gradleProperty("takyaSampleStrict").isPresent

takya {
    enabled.set(true)
    localBinaryPath.set(rootProject.layout.projectDirectory.file("../../target/debug/takya"))
    cliVersion.set("0.1.0")
    variants {
        register("release") {
            stringEncryption {
                enabled.set(true)
                includePackages.add("io.nubit.takya.sample")
                minLength.set(4)
                seed.set("74616b79612d73616d706c65")
                enumInitializers.set(true)
            }
            staticStringEncryption {
                enabled.set(true)
            }
            controlFlowFlattening {
                enabled.set(true)
            }
            codeVirtualization {
                enabled.set(true)
            }
            arithmeticObfuscation {
                enabled.set(true)
                intensity.set("medium")
            }
            callHiding {
                enabled.set(true)
                targets.add("io.nubit.takya.sample.ArithmeticCases.secretApi")
            }
            classEncryption {
                enabled.set(true)
                classes.add("io.nubit.takya.sample.EncryptedSecret")
                entryPoints.add("io.nubit.takya.sample.EncryptedCases")
            }
            resourceObfuscation {
                enabled.set(true)
                whitelist.add("mipmap/ic_launcher*")
                whitelist.add("string/app_name")
                whitelist.add("drawable/ic_launcher*")
                dryRun.set(false)
            }
            assetEncryption {
                enabled.set(true)
                globs.add("secret/**")
            }
            distributedIntegrity {
                // Off in the tampered build: a probe injected anywhere would stop the sample
                // before it logs what the smoke reads. ProbeCases calls the probe itself.
                enabled.set(!tampered)
            }
            integrity {
                enabled.set(true)
                expectedCertSha256.set(
                    if (tampered) {
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                    } else {
                        "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91"
                    },
                )
                policy.set(if (tampered || strict) "fail_fast" else "report_only")
                checkSignature.set(true)
                checkDex.set(true)
                checkDebug.set(true)
                enableJni.set(true)
                checkRootHiding.set(true)
                checkMalware.set(true)
            }
            signing {
                enabled.set(true)
                keystoreFile.set(rootProject.layout.projectDirectory.file("keystore/takya-sample.jks"))
                keystorePassword.set("takya-sample")
                keyAlias.set("takya")
                keyPassword.set("takya-sample")
            }
        }
    }
}
