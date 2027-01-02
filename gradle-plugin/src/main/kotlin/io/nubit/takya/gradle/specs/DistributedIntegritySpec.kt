package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import javax.inject.Inject

abstract class DistributedIntegritySpec @Inject constructor(objects: ObjectFactory) {
    @get:org.gradle.api.tasks.Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:org.gradle.api.tasks.Input
    val density: Property<Int> = objects.property(Int::class.java).convention(8)

    /** Packages whose methods may get a probe: the app's own. Empty means every package. */
    @get:org.gradle.api.tasks.Input
    val includePackages: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:org.gradle.api.tasks.Input
    val excludePackages: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:org.gradle.api.tasks.Input
    val excludeMethods: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())

    @get:org.gradle.api.tasks.Input
    val hotPathAvoidance: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    @get:org.gradle.api.tasks.Input
    val hotPaths: ListProperty<String> = objects.listProperty(String::class.java).convention(emptyList())
}
