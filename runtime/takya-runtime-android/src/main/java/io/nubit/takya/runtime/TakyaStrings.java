package io.nubit.takya.runtime;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicReferenceArray;

/**
 * Runtime decoder for strings encrypted by Takya.
 *
 * <p>Cipher: IETF ChaCha20 (RFC 8439). Shard keys are
 * {@code SHA-256(master || "takya-shard-v2" || shard_le32)}. The nonce for
 * {@code (shard, local, salt)} is the first 12 bytes of
 * {@code SHA-256(shard_key || "takya-string-v2" || local_le32 || salt_le32)}.
 * The payload blob is {@code TKY2 | count | mix | shard_count | entries}.
 *
 * <p>Call-sites pass a mixed index and a per-site salt. Decoded values are
 * cached by physical index so hot loops do not re-decrypt.
 */
public final class TakyaStrings {
    private static final byte[] NONCE_DOMAIN = "takya-string-v2".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SHARD_DOMAIN = "takya-shard-v2".getBytes(StandardCharsets.US_ASCII);
    private static final Object LOCK = new Object();
    private static volatile AtomicReferenceArray<String> cache;
    private static volatile Entry[] entries;
    private static volatile byte[] master;
    private static volatile int mix;

    private TakyaStrings() {}

    public static String d(int mixedId, int salt) {
        ensureInit();
        int physical = mixedId ^ salt ^ mix;
        AtomicReferenceArray<String> local = cache;
        if (physical >= 0 && physical < local.length()) {
            String hit = local.get(physical);
            if (hit != null) {
                return hit;
            }
        }
        String decoded = decrypt(physical, salt);
        if (physical >= 0 && physical < local.length()) {
            local.compareAndSet(physical, null, decoded);
            String stored = local.get(physical);
            return stored != null ? stored : decoded;
        }
        return decoded;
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
            boolean bound = (TakyaStringVault.MODE & 2) != 0;
            boolean nativeMode = (TakyaStringVault.MODE & 1) != 0;
            if (bound && nativeMode) {
                // Native vault + binding (ADR-015): unwrap inside the .so using
                // the APK certificate computed natively. Java never holds the key.
                loadedKey = new byte[32];
            } else if (bound) {
                // Prefer the native certificate digest; fall back to PackageManager
                // only when the .so is absent (dex vault).
                if (TakyaNativeBridge.isAvailable()) {
                    loadedKey = TakyaNativeBridge.recoverBoundKey(TakyaStringVault.BIND);
                }
                if (loadedKey == null) {
                    loadedKey = TakyaSignature.recoverKey(TakyaStringVault.BIND);
                }
                if (loadedKey == null) {
                    throw new IllegalStateException(
                            "Takya vault key is not bound to this app's signature");
                }
            }
            if (loadedKey == null || loadedKey.length != 32) {
                throw new IllegalStateException("Takya vault key is missing");
            }
            Parsed parsed = parsePayload(payload);
            master = loadedKey;
            mix = parsed.mix;
            entries = parsed.entries;
            cache = new AtomicReferenceArray<String>(parsed.entries.length);
        }
    }

    private static String decrypt(int physical, int salt) {
        Entry[] table = entries;
        byte[] loadedMaster = master;
        if (table == null || loadedMaster == null || physical < 0 || physical >= table.length) {
            throw new IllegalArgumentException("Takya string id out of range: " + physical);
        }
        if ((TakyaStringVault.MODE & 1) != 0) {
            if ((TakyaStringVault.MODE & 2) != 0) {
                return TakyaNativeBridge.decryptBoundString(
                        TakyaStringVault.BIND,
                        TakyaStringVault.NONCE,
                        TakyaStringVault.PAYLOAD,
                        physical,
                        salt,
                        true);
            }
            return TakyaNativeBridge.decryptString(
                    loadedMaster, TakyaStringVault.NONCE, TakyaStringVault.PAYLOAD, physical, salt);
        }
        Entry entry = table[physical];
        byte[] key = shardKey(loadedMaster, entry.shard);
        byte[] nonce = nonceForEntry(key, entry.local, salt);
        byte[] plain = chacha20Xor(key, nonce, entry.ciphertext);
        return new String(plain, StandardCharsets.UTF_8);
    }

    static Parsed parsePayload(byte[] blob) {
        if (blob == null || blob.length < 16
                || blob[0] != 'T' || blob[1] != 'K' || blob[2] != 'Y' || blob[3] != '2') {
            throw new IllegalStateException("Takya payload magic mismatch");
        }
        int count = readU32(blob, 4);
        int mixValue = readU32(blob, 8);
        int shards = readU32(blob, 12);
        Entry[] parsed = new Entry[count];
        int cursor = 16;
        for (int i = 0; i < count; i++) {
            int shard = readU32(blob, cursor);
            int local = readU32(blob, cursor + 4);
            int len = readU32(blob, cursor + 8);
            cursor += 12;
            byte[] cipher = new byte[len];
            System.arraycopy(blob, cursor, cipher, 0, len);
            cursor += len;
            parsed[i] = new Entry(shard, local, cipher);
        }
        return new Parsed(mixValue, shards, parsed);
    }

    static byte[] shardKey(byte[] masterKey, int shard) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(masterKey);
            digest.update(SHARD_DOMAIN);
            digest.update(le32(shard));
            return digest.digest();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static byte[] nonceForEntry(byte[] keyBytes, int local, int salt) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(keyBytes);
            digest.update(NONCE_DOMAIN);
            digest.update(le32(local));
            digest.update(le32(salt));
            byte[] hash = digest.digest();
            byte[] nonce = new byte[12];
            System.arraycopy(hash, 0, nonce, 0, 12);
            return nonce;
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] chacha20Xor(byte[] keyBytes, byte[] nonce, byte[] input) {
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

    private static byte[] le32(int value) {
        return new byte[] {
            (byte) value,
            (byte) (value >>> 8),
            (byte) (value >>> 16),
            (byte) (value >>> 24)
        };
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

    static final class Entry {
        final int shard;
        final int local;
        final byte[] ciphertext;

        Entry(int shard, int local, byte[] ciphertext) {
            this.shard = shard;
            this.local = local;
            this.ciphertext = ciphertext;
        }
    }

    static final class Parsed {
        final int mix;
        final int shardCount;
        final Entry[] entries;

        Parsed(int mix, int shardCount, Entry[] entries) {
            this.mix = mix;
            this.shardCount = shardCount;
            this.entries = entries;
        }
    }
}
