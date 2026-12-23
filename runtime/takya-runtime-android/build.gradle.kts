plugins {
    id("com.android.library") version "8.7.3"
    `maven-publish`
}

group = "io.nubit.takya"
version = System.getenv("TAKYA_VERSION")?.removePrefix("v") ?: "0.1.0"

android {
    namespace = "io.nubit.takya.runtime"
    compileSdk = 34

    defaultConfig {
        minSdk = 21
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main") {
            java.srcDir("src/main/java")
            // libtakya_runtime_jni.so is dropped here by `cargo ndk` (see runtime/takya-runtime-jni).
            jniLibs.srcDir("src/main/jniLibs")
        }
        // The *Check.java host harness under src/test is driven by the CI javac step, not Gradle.
        getByName("test") { java.setSrcDirs(emptyList<String>()) }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "takya-runtime-android"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("Takya runtime (Android)")
                description.set("Runtime for apps hardened by Takya: string decoder and integrity checks")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
            }
        }
    }
    repositories {
        maven {
            name = "dist"
            url = uri(rootProject.layout.buildDirectory.dir("dist-repository"))
        }
    }
}
