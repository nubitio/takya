import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.0.21"
    `java-gradle-plugin`
    `maven-publish`
}

group = "io.nubit.takya"
version = "0.1.0"

// AGP 8.x runs on JDK 17, so the plugin must load there even when it is built with a newer JDK.
tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjdk-release=17")
    }
}

// Maven repository layout inside build/, zipped by the release workflow:
// ./gradlew publishAllPublicationsToDistRepository
publishing {
    repositories {
        maven {
            name = "dist"
            url = uri(layout.buildDirectory.dir("dist-repository"))
        }
    }
}

dependencies {
    compileOnly("com.android.tools.build:gradle-api:8.7.3")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

sourceSets {
    create("functionalTest") {
        compileClasspath += sourceSets["main"].output + configurations["testRuntimeClasspath"]
        runtimeClasspath += output + compileClasspath
    }
}

configurations["functionalTestImplementation"].extendsFrom(configurations["testImplementation"])
configurations["functionalTestRuntimeOnly"].extendsFrom(configurations["testRuntimeOnly"])

gradlePlugin {
    plugins {
        create("takya") {
            id = "io.nubit.takya"
            implementationClass = "io.nubit.takya.gradle.TakyaPlugin"
            displayName = "Takya Android hardening"
            description = "Post-R8 APK/AAB hardening via the Takya Rust CLI"
        }
    }
    testSourceSets(sourceSets["functionalTest"])
}

val functionalTest by tasks.registering(Test::class) {
    description = "Gradle TestKit tests, including Configuration Cache reuse"
    group = "verification"
    testClassesDirs = sourceSets["functionalTest"].output.classesDirs
    classpath = sourceSets["functionalTest"].runtimeClasspath
    useJUnitPlatform()
    shouldRunAfter(tasks.test)
    val cliBinary = providers.gradleProperty("takyaCliBinary")
        .orElse(providers.environmentVariable("TAKYA_CLI_BINARY"))
        .orElse(
            layout.projectDirectory.file("../target/debug/takya").asFile.absolutePath,
        )
    systemProperty("takya.cli.binary", file(cliBinary.get()).absolutePath)
    systemProperty(
        "takya.fixture.dex",
        layout.projectDirectory.file("src/functionalTest/resources/fixtures/classes.dex").asFile.absolutePath,
    )
    outputs.upToDateWhen { false }
}

tasks.test {
    useJUnitPlatform()
}

tasks.named("check") {
    dependsOn(functionalTest)
}

tasks.named<ProcessResources>("processFunctionalTestResources") {
    duplicatesStrategy = DuplicatesStrategy.INCLUDE
}
