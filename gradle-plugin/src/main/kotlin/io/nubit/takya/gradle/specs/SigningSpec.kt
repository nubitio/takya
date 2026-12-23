package io.nubit.takya.gradle.specs

import org.gradle.api.file.RegularFileProperty
import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.Property
import javax.inject.Inject

abstract class SigningSpec @Inject constructor(objects: ObjectFactory) {
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    val keystoreFile: RegularFileProperty = objects.fileProperty()
    val keystorePassword: Property<String> = objects.property(String::class.java)
    val keyAlias: Property<String> = objects.property(String::class.java)
    val keyPassword: Property<String> = objects.property(String::class.java)
    val zipalignPath: RegularFileProperty = objects.fileProperty()
    val apksignerPath: RegularFileProperty = objects.fileProperty()
    val jarsignerPath: RegularFileProperty = objects.fileProperty()
}
