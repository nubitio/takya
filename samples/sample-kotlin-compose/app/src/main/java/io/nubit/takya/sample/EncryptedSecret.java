package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaEncryptClass;

/** Implementation extracted into the TKC1 payload. Reach it only through {@link SecretApi}. */
@TakyaEncryptClass
public final class EncryptedSecret implements SecretApi {
    @Override
    public String reveal() {
        return "takya-class-ok";
    }
}
