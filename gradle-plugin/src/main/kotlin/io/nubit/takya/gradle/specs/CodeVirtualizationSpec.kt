package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import javax.inject.Inject

abstract class CodeVirtualizationSpec @Inject constructor(objects: ObjectFactory) {
    @get:Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val methods: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:Input
    val onUnsupported: Property<String> = objects.property(String::class.java).convention("error")

    @get:Input
    val encryptBytecode: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
}
