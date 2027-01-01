package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import javax.inject.Inject

abstract class TelemetrySpec @Inject constructor(objects: ObjectFactory) {
    @get:Input
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    @get:Optional
    val endpoint: Property<String> = objects.property(String::class.java)

    @get:Input
    val sampling: Property<Int> = objects.property(Int::class.java).convention(100)

    @get:Input
    val batchSize: Property<Int> = objects.property(Int::class.java).convention(8)

    @get:Input
    val maxQueue: Property<Int> = objects.property(Int::class.java).convention(64)

    @get:Input
    val includeDeviceModel: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    @get:Input
    val attestSigningKey: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
}
