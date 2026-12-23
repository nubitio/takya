package io.nubit.takya.gradle.specs

import org.gradle.api.model.ObjectFactory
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
}
