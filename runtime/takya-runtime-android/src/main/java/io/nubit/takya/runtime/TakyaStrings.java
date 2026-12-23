package io.nubit.takya.runtime;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * Minimal runtime decoder for strings encrypted by Takya stage 2.
 *
 * <p>Cipher: IETF ChaCha20 (RFC 8439). For vault index {@code i} the 12-byte nonce is
 * the first 12 bytes of {@code SHA-256(key || "takya-string-v1" || i_le32)}. The
 * payload blob is {@code TKY1 | count:u32le | {len:u32le | ciphertext}*}.
 *
 * <p>Decoded values are cached in an {@link AtomicReferenceArray} so hot loops and
 * Compose recomposition do not re-decrypt on every call.
 */
public final class TakyaStrings {
    private static final byte[] NONCE_DOMAIN = "takya-string-v1".getBytes(StandardCharsets.US_ASCII);
    private static final Object LOCK = new Object();
    private static volatile AtomicReferenceArray<String> cache;
    private static volatile byte[][] ciphertexts;
    private static volatile byte[] key;

    private TakyaStrings() {}

    public static String d(int id) {
        AtomicReferenceArray<String> local = cache;
        if (local != null) {
            String hit = local.get(id);
            if (hit != null) {
                return hit;
            }
        }
        ensureInit();
        local = cache;
        String hit = local.get(id);
        if (hit != null) {
            return hit;
        }
        String decoded = decrypt(id);
        local.compareAndSet(id, null, decoded);
        String stored = local.get(id);
        return stored != null ? stored : decoded;
    }

    private static void ensureInit() {
        if (cache != null) {
            return;
        }
        synchronized (LOCK) {
            if (cache != null) {
                return;
            }
            byte[] loadedKey = TakyaStringVault.KEY;
            byte[] payload = TakyaStringVault.PAYLOAD;
            if (loadedKey == null || loadedKey.length != 32) {
                throw new IllegalStateException("Takya vault key is missing");
            }
            byte[][] entries = parsePayload(payload);
            key = loadedKey;
            ciphertexts = entries;
            cache = new AtomicReferenceArray<String>(entries.length);
        }
    }

    private static String decrypt(int id) {
        byte[][] entries = ciphertexts;
        byte[] loadedKey = key;
        if (entries == null || loadedKey == null || id < 0 || id >= entries.length) {
            throw new IllegalArgumentException("Takya string id out of range: " + id);
        }
        if (TakyaStringVault.MODE == 1) {
            return TakyaNativeBridge.decryptString(
                    loadedKey, TakyaStringVault.NONCE, TakyaStringVault.PAYLOAD, id);
        }
        byte[] nonce = nonceForIndex(loadedKey, id);
        byte[] plain = chacha20Xor(loadedKey, nonce, entries[id]);
        return new String(plain, StandardCharsets.UTF_8);
    }

    static byte[][] parsePayload(byte[] blob) {
        if (blob == null || blob.length < 8
                || blob[0] != 'T' || blob[1] != 'K' || blob[2] != 'Y' || blob[3] != '1') {
            throw new IllegalStateException("Takya payload magic mismatch");
        }
        int count = readU32(blob, 4);
        byte[][] entries = new byte[count][];
        int cursor = 8;
        for (int i = 0; i < count; i++) {
            int len = readU32(blob, cursor);
            cursor += 4;
            byte[] entry = new byte[len];
            System.arraycopy(blob, cursor, entry, 0, len);
            cursor += len;
            entries[i] = entry;
        }
        return entries;
    }

    static byte[] nonceForIndex(byte[] keyBytes, int index) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(keyBytes);
            digest.update(NONCE_DOMAIN);
            digest.update(new byte[] {
                (byte) index,
                (byte) (index >>> 8),
                (byte) (index >>> 16),
                (byte) (index >>> 24)
            });
            byte[] hash = digest.digest();
            byte[] nonce = new byte[12];
            System.arraycopy(hash, 0, nonce, 0, 12);
            return nonce;
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static byte[] chacha20Xor(byte[] keyBytes, byte[] nonce, byte[] input) {
        byte[] out = new byte[input.length];
        int counter = 0;
        int offset = 0;
        while (offset < input.length) {
            byte[] block = chacha20Block(keyBytes, counter, nonce);
            int take = Math.min(64, input.length - offset);
            for (int i = 0; i < take; i++) {
                out[offset + i] = (byte) (input[offset + i] ^ block[i]);
            }
            offset += take;
            counter++;
        }
        return out;
    }

    private static byte[] chacha20Block(byte[] keyBytes, int counter, byte[] nonce) {
        int[] state = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = readU32(keyBytes, i * 4);
        }
        state[12] = counter;
        state[13] = readU32(nonce, 0);
        state[14] = readU32(nonce, 4);
        state[15] = readU32(nonce, 8);
        int[] working = state.clone();
        for (int i = 0; i < 10; i++) {
            quarterRound(working, 0, 4, 8, 12);
            quarterRound(working, 1, 5, 9, 13);
            quarterRound(working, 2, 6, 10, 14);
            quarterRound(working, 3, 7, 11, 15);
            quarterRound(working, 0, 5, 10, 15);
            quarterRound(working, 1, 6, 11, 12);
            quarterRound(working, 2, 7, 8, 13);
            quarterRound(working, 3, 4, 9, 14);
        }
        byte[] out = new byte[64];
        for (int i = 0; i < 16; i++) {
            writeU32(out, i * 4, working[i] + state[i]);
        }
        return out;
    }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] = s[a] + s[b];
        s[d] = rotateLeft(s[d] ^ s[a], 16);
        s[c] = s[c] + s[d];
        s[b] = rotateLeft(s[b] ^ s[c], 12);
        s[a] = s[a] + s[b];
        s[d] = rotateLeft(s[d] ^ s[a], 8);
        s[c] = s[c] + s[d];
        s[b] = rotateLeft(s[b] ^ s[c], 7);
    }

    private static int rotateLeft(int value, int bits) {
        return (value << bits) | (value >>> (32 - bits));
    }

    private static int readU32(byte[] data, int offset) {
        return (data[offset] & 0xff)
                | ((data[offset + 1] & 0xff) << 8)
                | ((data[offset + 2] & 0xff) << 16)
                | ((data[offset + 3] & 0xff) << 24);
    }

    private static void writeU32(byte[] data, int offset, int value) {
        data[offset] = (byte) value;
        data[offset + 1] = (byte) (value >>> 8);
        data[offset + 2] = (byte) (value >>> 16);
        data[offset + 3] = (byte) (value >>> 24);
    }
}
