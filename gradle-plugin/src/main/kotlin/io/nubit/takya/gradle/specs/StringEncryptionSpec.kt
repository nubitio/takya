package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import javax.inject.Inject

abstract class StringEncryptionSpec @Inject constructor(objects: ObjectFactory) {
    @get:Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    @get:Input
    val includePackages: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val excludePackages: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val minLength: Property<Int> = objects.property(Int::class.java).convention(1)

    @get:Input
    @get:Optional
    val seed: Property<String> = objects.property(String::class.java)

    @get:Input
    val vaultMode: Property<String> = objects.property(String::class.java).convention("dex")

    /** Also encrypt enum constant names and constructor arguments. Off by default. */
    @get:Input
    val enumInitializers: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    /** Bind the vault key to the signing certificate (ADR-011 / ADR-015). Off by default. */
    @get:Input
    val signatureBinding: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
}
