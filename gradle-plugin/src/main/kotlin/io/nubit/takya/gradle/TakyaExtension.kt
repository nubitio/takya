package io.nubit.takya.gradle

import org.gradle.api.Action
import org.gradle.api.NamedDomainObjectContainer
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.Property
import javax.inject.Inject

abstract class TakyaExtension @Inject constructor(objects: ObjectFactory) {
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
    val localBinaryPath: RegularFileProperty = objects.fileProperty()
    // Must name a CLI with checksums in takya-cli-checksums.properties (see RELEASING.md).
    val cliVersion: Property<String> = objects.property(String::class.java).convention("1.1.0")
    val downloadCli: Property<Boolean> = objects.property(Boolean::class.java).convention(true)
    val cliDownloadBaseUrl: Property<String> =
        objects.property(String::class.java).convention(
            io.nubit.takya.gradle.internal.CliDownloader.DEFAULT_BASE_URL,
        )
    val runtimeVersion: Property<String> = objects.property(String::class.java).convention("1.1.0")
    val sdkDirectory: DirectoryProperty = objects.directoryProperty()
    val variants: NamedDomainObjectContainer<TakyaVariantConfig> =
        objects.domainObjectContainer(TakyaVariantConfig::class.java)

    fun variants(action: Action<in NamedDomainObjectContainer<TakyaVariantConfig>>) {
        action.execute(variants)
    }
}
