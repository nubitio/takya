package io.nubit.takya.sample;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.os.Build;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;

import io.nubit.takya.runtime.TakyaClasses;
import io.nubit.takya.runtime.TakyaNativeBridge;

/**
 * connectedCheck runs on {@code main} only. This test needs API 26+, the Takya
 * runtime and {@code libtakya_runtime_jni.so} packaged for the device ABI.
 */
@RunWith(AndroidJUnit4.class)
public class EncryptedClassTest {
    @Test
    public void loadsEncryptedSecretThroughEntryPoint() throws Exception {
        Assume.assumeTrue(Build.VERSION.SDK_INT >= 26);
        Assume.assumeTrue(TakyaNativeBridge.isAvailable());
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SecretApi api =
                (SecretApi)
                        TakyaClasses.newInstance(context, "io.nubit.takya.sample.EncryptedSecret");
        assertEquals("takya-class-ok", api.reveal());
        Class<?> loaded = TakyaClasses.load(context, "io.nubit.takya.sample.EncryptedSecret");
        assertTrue(SecretApi.class.isAssignableFrom(loaded));
    }
}
