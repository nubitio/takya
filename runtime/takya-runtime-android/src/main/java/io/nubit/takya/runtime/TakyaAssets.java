package io.nubit.takya.runtime;

import android.content.Context;
import android.content.res.AssetManager;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Transparent access to assets encrypted by {@code takya protect}.
 *
 * <p>Call {@link #open(Context, String)} instead of {@link AssetManager#open(String)}
 * for files listed in {@code assetEncryption.globs}. Unencrypted assets pass
 * through unchanged. Decryption uses the per-build vault key; when
 * {@code signatureBinding} is on, a re-signed APK cannot recover that key.
 */
public final class TakyaAssets {
    private static final byte[] MAGIC = new byte[] {'T', 'K', 'A', '1'};
    private static final byte[] KEY_DOMAIN = "takya-asset-key-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NONCE_DOMAIN = "takya-asset-v1".getBytes(StandardCharsets.US_ASCII);

    private TakyaAssets() {}

    /** Open {@code path} from the app assets, decrypting when the blob is {@code TKA1}. */
    public static InputStream open(Context context, String path) throws IOException {
        AssetManager assets = context.getAssets();
        InputStream raw = assets.open(path);
        byte[] blob = readAll(raw);
        if (!looksEncrypted(blob)) {
            return new ByteArrayInputStream(blob);
        }
        byte[] plain = decrypt(blob, path);
        return new TakyaAssetInputStream(plain);
    }

    /** Decrypt an in-memory asset blob. Visible for host tests. */
    static byte[] decrypt(byte[] blob, String path) {
        if (TakyaNativeBridge.isAvailable()) {
            try {
                byte[] nativePlain =
                        TakyaNativeBridge.decryptAsset(
                                blob,
                                path,
                                TakyaStringVault.BIND,
                                TakyaStringVault.KEY,
                                TakyaStringVault.NONCE,
                                (TakyaStringVault.MODE & 1) != 0,
                                (TakyaStringVault.MODE & 2) != 0);
                if (nativePlain != null) {
                    return nativePlain;
                }
            } catch (UnsatisfiedLinkError ignored) {
                // Fall through to the Java decoder.
            }
        }
        return decryptJava(blob, path);
    }

    static boolean looksEncrypted(byte[] blob) {
        return blob != null
                && blob.length >= 4
                && blob[0] == MAGIC[0]
                && blob[1] == MAGIC[1]
                && blob[2] == MAGIC[2]
                && blob[3] == MAGIC[3];
    }

    static byte[] decryptJava(byte[] blob, String path) {
        if (blob == null || blob.length < 8 || !looksEncrypted(blob)) {
            throw new IllegalStateException("Takya asset magic mismatch");
        }
        byte[] master = vaultMaster();
        byte[] key = assetKey(master, path);
        byte[] nonce = assetNonce(key, path);
        byte[] cipher = new byte[blob.length - 8];
        System.arraycopy(blob, 8, cipher, 0, cipher.length);
        return TakyaStrings.chacha20Xor(key, nonce, cipher);
    }

    private static byte[] vaultMaster() {
        byte[] loaded = TakyaStringVault.KEY;
        if ((TakyaStringVault.MODE & 2) != 0) {
            if (TakyaNativeBridge.isAvailable()) {
                loaded = TakyaNativeBridge.recoverBoundKey(TakyaStringVault.BIND);
            }
            if (loaded == null) {
                loaded = TakyaSignature.recoverKey(TakyaStringVault.BIND);
            }
            if (loaded == null) {
                throw new IllegalStateException(
                        "Takya vault key is not bound to this app's signature");
            }
        }
        if (loaded == null || loaded.length != 32) {
            throw new IllegalStateException("Takya vault key is missing");
        }
        if ((TakyaStringVault.MODE & 1) != 0) {
            throw new IllegalStateException(
                    "assetEncryption with vaultMode=native requires libtakya_runtime_jni.so");
        }
        return loaded;
    }

    private static byte[] assetKey(byte[] master, String path) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(master);
            digest.update(KEY_DOMAIN);
            digest.update(path.getBytes(StandardCharsets.UTF_8));
            return digest.digest();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static byte[] assetNonce(byte[] key, String path) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(key);
            digest.update(NONCE_DOMAIN);
            digest.update(path.getBytes(StandardCharsets.UTF_8));
            byte[] hash = digest.digest();
            byte[] nonce = new byte[12];
            System.arraycopy(hash, 0, nonce, 0, 12);
            return nonce;
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }
}
