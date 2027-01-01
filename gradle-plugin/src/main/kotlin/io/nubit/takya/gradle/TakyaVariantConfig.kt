package io.nubit.takya.gradle

import io.nubit.takya.gradle.specs.ArithmeticObfuscationSpec
import io.nubit.takya.gradle.specs.AssetEncryptionSpec
import io.nubit.takya.gradle.specs.CodeVirtualizationSpec
import io.nubit.takya.gradle.specs.CallHidingSpec
import io.nubit.takya.gradle.specs.ClassEncryptionSpec
import io.nubit.takya.gradle.specs.ControlFlowFlatteningSpec
import io.nubit.takya.gradle.specs.DistributedIntegritySpec
import io.nubit.takya.gradle.specs.IntegritySpec
import io.nubit.takya.gradle.specs.ResourceObfuscationSpec
import io.nubit.takya.gradle.specs.SigningSpec
import io.nubit.takya.gradle.specs.StaticStringEncryptionSpec
import io.nubit.takya.gradle.specs.StringEncryptionSpec
import io.nubit.takya.gradle.specs.TelemetrySpec
import org.gradle.api.Action
import org.gradle.api.Named
import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Nested
import javax.inject.Inject

abstract class TakyaVariantConfig @Inject constructor(
    private val variantName: String,
    objects: ObjectFactory,
) : Named {
    val enabled: Property<Boolean> = objects.property(Boolean::class.java).convention(true)

    @get:Nested
    val stringEncryption: StringEncryptionSpec = objects.newInstance(StringEncryptionSpec::class.java)

    @get:Nested
    val resourceObfuscation: ResourceObfuscationSpec = objects.newInstance(ResourceObfuscationSpec::class.java)

    @get:Nested
    val integrity: IntegritySpec = objects.newInstance(IntegritySpec::class.java)

    @get:Nested
    val telemetry: TelemetrySpec = objects.newInstance(TelemetrySpec::class.java)

    @get:Nested
    val signing: SigningSpec = objects.newInstance(SigningSpec::class.java)

    @get:Nested
    val controlFlowFlattening: ControlFlowFlatteningSpec =
        objects.newInstance(ControlFlowFlatteningSpec::class.java)

    @get:Nested
    val staticStringEncryption: StaticStringEncryptionSpec =
        objects.newInstance(StaticStringEncryptionSpec::class.java)

    @get:Nested
    val distributedIntegrity: DistributedIntegritySpec =
        objects.newInstance(DistributedIntegritySpec::class.java)

    @get:Nested
    val assetEncryption: AssetEncryptionSpec = objects.newInstance(AssetEncryptionSpec::class.java)

    @get:Nested
    val codeVirtualization: CodeVirtualizationSpec =
        objects.newInstance(CodeVirtualizationSpec::class.java)

    @get:Nested
    val arithmeticObfuscation: ArithmeticObfuscationSpec =
        objects.newInstance(ArithmeticObfuscationSpec::class.java)

    @get:Nested
    val callHiding: CallHidingSpec = objects.newInstance(CallHidingSpec::class.java)

    @get:Nested
    val classEncryption: ClassEncryptionSpec = objects.newInstance(ClassEncryptionSpec::class.java)

    val stripSourceFile: Property<Boolean> = objects.property(Boolean::class.java).convention(false)
    val stripDebugInfo: Property<Boolean> = objects.property(Boolean::class.java).convention(false)

    override fun getName(): String = variantName

    fun stringEncryption(action: Action<in StringEncryptionSpec>) {
        action.execute(stringEncryption)
    }

    fun resourceObfuscation(action: Action<in ResourceObfuscationSpec>) {
        action.execute(resourceObfuscation)
    }

    fun integrity(action: Action<in IntegritySpec>) {
        action.execute(integrity)
    }

    fun telemetry(action: Action<in TelemetrySpec>) {
        action.execute(telemetry)
    }

    fun signing(action: Action<in SigningSpec>) {
        action.execute(signing)
    }

    fun controlFlowFlattening(action: Action<in ControlFlowFlatteningSpec>) {
        action.execute(controlFlowFlattening)
    }

    fun staticStringEncryption(action: Action<in StaticStringEncryptionSpec>) {
        action.execute(staticStringEncryption)
    }

    fun distributedIntegrity(action: Action<in DistributedIntegritySpec>) {
        action.execute(distributedIntegrity)
    }

    fun assetEncryption(action: Action<in AssetEncryptionSpec>) {
        action.execute(assetEncryption)
    }

    fun codeVirtualization(action: Action<in CodeVirtualizationSpec>) {
        action.execute(codeVirtualization)
    }

    fun arithmeticObfuscation(action: Action<in ArithmeticObfuscationSpec>) {
        action.execute(arithmeticObfuscation)
    }

    fun callHiding(action: Action<in CallHidingSpec>) {
        action.execute(callHiding)
    }

    fun classEncryption(action: Action<in ClassEncryptionSpec>) {
        action.execute(classEncryption)
    }
}
