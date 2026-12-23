package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import javax.inject.Inject

abstract class ResourceObfuscationSpec @Inject constructor(objects: ObjectFactory) {
    @get:Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val whitelist: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val dryRun: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
}
