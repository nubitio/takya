plugins {
    id("com.android.library") version "8.7.3"
    `maven-publish`
    signing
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

// Maven Central requires a javadoc jar. The AAR is Java sources without a Dokka/javadoc
// pipeline, so the published artifact is an empty jar with the expected classifier.
val javadocJar by tasks.registering(Jar::class) {
    archiveClassifier.set("javadoc")
}

publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "takya-runtime-android"
            afterEvaluate {
                from(components["release"])
                artifact(javadocJar)
            }
            pom {
                name.set("Takya runtime (Android)")
                description.set("Runtime for apps hardened by Takya: string decoder and integrity checks")
                url.set("https://github.com/nubitio/takya")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
                developers {
                    developer {
                        id.set("nubit")
                        name.set("Nubit Labs")
                        url.set("https://github.com/nubitio")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/nubitio/takya.git")
                    developerConnection.set("scm:git:ssh://git@github.com/nubitio/takya.git")
                    url.set("https://github.com/nubitio/takya")
                }
            }
        }
    }
    repositories {
        maven {
            name = "dist"
            url = uri(rootProject.layout.buildDirectory.dir("dist-repository"))
        }
        // Interim registry while Maven Central is not set up. Same io.nubit.takya
        // coordinates, so the move to Central is only a URL swap. GitHub Packages
        // requires a token (read:packages) even for public packages, so this serves
        // the internal pilots, not public OSS consumers. See docs/production-guide.md.
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/nubitio/takya")
            credentials {
                username = System.getenv("GITHUB_ACTOR")
                    ?: providers.gradleProperty("gpr.user").orNull.orEmpty()
                password = System.getenv("GITHUB_TOKEN")
                    ?: providers.gradleProperty("gpr.key").orNull.orEmpty()
            }
        }
    }
}

signing {
    val inMemoryKey =
        providers.gradleProperty("signingInMemoryKey")
            .orElse(providers.environmentVariable("ORG_GRADLE_PROJECT_signingInMemoryKey"))
            .orNull
    val inMemoryKeyId =
        providers.gradleProperty("signingInMemoryKeyId")
            .orElse(providers.environmentVariable("ORG_GRADLE_PROJECT_signingInMemoryKeyId"))
            .orNull
    val inMemoryKeyPassword =
        providers.gradleProperty("signingInMemoryKeyPassword")
            .orElse(providers.environmentVariable("ORG_GRADLE_PROJECT_signingInMemoryKeyPassword"))
            .orNull
    if (!inMemoryKey.isNullOrBlank()) {
        useInMemoryPgpKeys(inMemoryKeyId, inMemoryKey, inMemoryKeyPassword)
        sign(publishing.publications["release"])
    } else {
        isRequired = false
    }
}

tasks.register<Zip>("centralPortalBundle") {
    group = "publishing"
    description =
        "Zip the signed Maven layout for a manual Sonatype Central Portal upload. Does not publish."
    dependsOn("publishReleasePublicationToDistRepository")
    from(layout.buildDirectory.dir("dist-repository"))
    archiveFileName.set("takya-runtime-android-central-bundle.zip")
    destinationDirectory.set(layout.buildDirectory.dir("central-portal"))
}
