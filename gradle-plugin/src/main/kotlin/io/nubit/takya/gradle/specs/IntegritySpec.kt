package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import javax.inject.Inject

abstract class IntegritySpec @Inject constructor(objects: ObjectFactory) {
    @get:Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    @get:Optional
    val expectedCertSha256: Property<String> = objects.property(String::class.java)

    @get:Input
    val policy: Property<String> = objects.property(String::class.java).convention("report_only")

    @get:Input
    val checkSignature: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    @get:Input
    val checkDex: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    @get:Input
    val checkDebug: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    @get:Input
    val enableJni: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    @get:Input
    val checkRoot: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkHooking: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkEmulator: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkOverlay: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkAccessibility: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkScreenCapture: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkAppClone: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkDeveloperOptions: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkVpn: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkRootHiding: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val checkMalware: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val accessibilityAllowlist: ListProperty<String> =
        objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val rootHidingThreshold: Property<Int> = objects.property(Int::class.java).convention(0)

    @get:Input
    @get:Optional
    val malwareListUrl: Property<String> = objects.property(String::class.java)

    @get:Input
    val malwareAllowlist: ListProperty<String> =
        objects.listProperty(String::class.java).convention(emptyList())
}
