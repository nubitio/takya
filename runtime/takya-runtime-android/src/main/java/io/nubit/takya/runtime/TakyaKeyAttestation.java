package io.nubit.takya.runtime;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;

import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;

/**
 * On-device helper that generates an attested EC P-256 key in {@code AndroidKeyStore}.
 *
 * <p>Key attestation is available from API 24. StrongBox is attempted on API 28+ when
 * {@link TakyaAttestationOptions#preferStrongBox} is true. The returned certificate chain
 * must be verified off-device; see {@code takya verify-attestation}.
 */
public final class TakyaKeyAttestation {
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";

    private TakyaKeyAttestation() {}

    public static TakyaAttestationResult attest(TakyaAttestationOptions options) {
        if (options == null) {
            return TakyaAttestationResult.error(
                    TakyaAttestationResult.Status.ERROR, "options must not be null");
        }
        String validation = options.validationError();
        if (validation != null) {
            return TakyaAttestationResult.error(TakyaAttestationResult.Status.ERROR, validation);
        }
        if (Build.VERSION.SDK_INT < 24) {
            return TakyaAttestationResult.error(
                    TakyaAttestationResult.Status.UNSUPPORTED_API,
                    "Android Key Attestation requires API 24+");
        }
        try {
            return generate(options);
        } catch (Exception e) {
            return TakyaAttestationResult.error(
                    TakyaAttestationResult.Status.ERROR,
                    e.getMessage() == null ? e.getClass().getName() : e.getMessage());
        }
    }

    private static TakyaAttestationResult generate(TakyaAttestationOptions options) throws Exception {
        String alias = options.resolvedAlias();
        boolean usedStrongBox = false;
        if (options.preferStrongBox && Build.VERSION.SDK_INT >= 28) {
            try {
                generateKey(alias, options.challenge, true);
                usedStrongBox = true;
            } catch (StrongBoxUnavailableException e) {
                if (!options.fallbackToTee) {
                    return TakyaAttestationResult.error(
                            TakyaAttestationResult.Status.HARDWARE_UNAVAILABLE,
                            "StrongBox is unavailable and fallbackToTee is false");
                }
                generateKey(alias, options.challenge, false);
            }
        } else {
            generateKey(alias, options.challenge, false);
        }

        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);
        Certificate[] chain = keyStore.getCertificateChain(alias);
        if (chain == null || chain.length == 0) {
            return TakyaAttestationResult.error(
                    TakyaAttestationResult.Status.ERROR, "AndroidKeyStore returned an empty certificate chain");
        }
        List<byte[]> der = new ArrayList<byte[]>(chain.length);
        for (int i = 0; i < chain.length; i++) {
            der.add(chain[i].getEncoded());
        }

        byte[] signature = null;
        if (options.payloadToSign != null) {
            PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, null);
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(privateKey);
            signer.update(options.payloadToSign);
            signature = signer.sign();
        }
        return new TakyaAttestationResult(
                TakyaAttestationResult.Status.OK, der, usedStrongBox, signature, null);
    }

    private static void generateKey(String alias, byte[] challenge, boolean strongBox)
            throws Exception {
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE);
        KeyGenParameterSpec.Builder builder =
                new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .setAttestationChallenge(challenge);
        if (strongBox && Build.VERSION.SDK_INT >= 28) {
            builder.setIsStrongBoxBacked(true);
        }
        generator.initialize(builder.build());
        generator.generateKeyPair();
    }
}
