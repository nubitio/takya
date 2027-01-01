package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import javax.inject.Inject

abstract class AssetEncryptionSpec @Inject constructor(objects: ObjectFactory) {
    @get:org.gradle.api.tasks.Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:org.gradle.api.tasks.Input
    val globs: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
}
