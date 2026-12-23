plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("io.nubit.takya")
}

android {
    namespace = "io.nubit.takya.samplejni"
    compileSdk = 34

    defaultConfig {
        applicationId = "io.nubit.takya.samplejni"
        minSdk = 24
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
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
    sourceSets {
        getByName("main") {
            java.srcDir("../../../runtime/takya-runtime-android/src/main/java")
            jniLibs.srcDir("src/main/jniLibs")
        }
    }
}

takya {
    enabled.set(true)
    localBinaryPath.set(rootProject.layout.projectDirectory.file("../../target/debug/takya"))
    cliVersion.set("0.1.0")
    variants {
        register("release") {
            stringEncryption {
                enabled.set(true)
                includePackages.add("io.nubit.takya.samplejni")
                minLength.set(4)
                seed.set("74616b79612d6a6e69")
                vaultMode.set("native")
            }
            resourceObfuscation {
                enabled.set(false)
            }
            integrity {
                enabled.set(true)
                expectedCertSha256.set("7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91")
                policy.set("callback")
                checkSignature.set(true)
                checkDex.set(true)
                checkDebug.set(true)
                enableJni.set(true)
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
