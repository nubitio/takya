package io.nubit.takya.sample;

import android.content.Context;
import android.os.Build;

import io.nubit.takya.runtime.TakyaClasses;
import io.nubit.takya.runtime.TakyaNativeBridge;

/** Entry point allowed to load the encrypted implementation. */
public final class EncryptedCases {
    private EncryptedCases() {}

    public static String load(Context context) {
        if (Build.VERSION.SDK_INT < 26) {
            return "encrypted=skipped-api";
        }
        if (!TakyaNativeBridge.isAvailable()) {
            return "encrypted=native-unavailable";
        }
        try {
            SecretApi api =
                    (SecretApi)
                            TakyaClasses.newInstance(
                                    context, "io.nubit.takya.sample.EncryptedSecret");
            return "encrypted=" + api.reveal();
        } catch (RuntimeException e) {
            return "encrypted=error:" + e.getClass().getSimpleName();
        }
    }
}
