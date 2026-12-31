package io.nubit.takya.runtime;

import android.content.Context;

import com.google.android.gms.tasks.Task;
import com.google.android.play.core.integrity.IntegrityManager;
import com.google.android.play.core.integrity.IntegrityManagerFactory;
import com.google.android.play.core.integrity.IntegrityTokenRequest;
import com.google.android.play.core.integrity.IntegrityTokenResponse;

/**
 * Optional helper around Play Integrity. Not packaged in takya-runtime-android.
 *
 * <p>The nonce should be the same single-use value the backend issued for Key
 * Attestation, encoded as URL-safe Base64 without padding (Play Integrity
 * requirement).
 */
public final class TakyaPlayIntegrity {
    private TakyaPlayIntegrity() {}

    public static Task<String> requestToken(Context context, String nonce, long cloudProjectNumber) {
        IntegrityManager manager = IntegrityManagerFactory.create(context.getApplicationContext());
        IntegrityTokenRequest request = IntegrityTokenRequest.builder()
                .setNonce(nonce)
                .setCloudProjectNumber(cloudProjectNumber)
                .build();
        return manager.requestIntegrityToken(request).continueWith(task -> {
            IntegrityTokenResponse response = task.getResult();
            return response.token();
        });
    }
}
