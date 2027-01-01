package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import javax.inject.Inject

abstract class ClassEncryptionSpec @Inject constructor(objects: ObjectFactory) {
    @get:Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val classes: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val packages: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val entryPoints: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val onDirectReference: Property<String> = objects.property(String::class.java).convention("error")

    @get:Input
    val payloadLocation: Property<String> = objects.property(String::class.java).convention("asset")

    @get:Input
    val minSdkPolicy: Property<String> = objects.property(String::class.java).convention("refuse")
}
