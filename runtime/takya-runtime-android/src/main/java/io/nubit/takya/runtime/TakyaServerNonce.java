package io.nubit.takya.runtime;

import java.nio.charset.StandardCharsets;

/**
 * Decodes a single-use nonce issued by the attestation backend.
 *
 * <p>The reference server returns lowercase hex. Apps may also receive standard Base64.
 * The decoded bytes are passed to {@link TakyaAttestationOptions#withChallenge(byte[])}.
 */
public final class TakyaServerNonce {
    private TakyaServerNonce() {}

    public static byte[] decode(String nonce) {
        if (nonce == null) {
            throw new IllegalArgumentException("nonce must not be null");
        }
        String trimmed = nonce.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("nonce must not be empty");
        }
        if (looksLikeHex(trimmed)) {
            return decodeHex(trimmed);
        }
        byte[] decoded = decodeBase64(trimmed);
        if (decoded.length == 0) {
            throw new IllegalArgumentException("nonce is not valid hex or Base64");
        }
        return decoded;
    }

    public static TakyaAttestationOptions optionsForNonce(String nonce) {
        return TakyaAttestationOptions.withChallenge(decode(nonce));
    }

    static boolean looksLikeHex(String value) {
        if ((value.length() & 1) != 0 || value.length() < 2) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    static byte[] decodeHex(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(value.charAt(i * 2), 16);
            int lo = Character.digit(value.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("nonce is not valid hex");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    static byte[] decodeBase64(String value) {
        String padded = value.replace('-', '+').replace('_', '/');
        int pad = (4 - (padded.length() % 4)) % 4;
        StringBuilder builder = new StringBuilder(padded);
        for (int i = 0; i < pad; i++) {
            builder.append('=');
        }
        String input = builder.toString();
        int[] table = new int[128];
        for (int i = 0; i < table.length; i++) {
            table[i] = -1;
        }
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < alphabet.length(); i++) {
            table[alphabet.charAt(i)] = i;
        }
        int len = input.length();
        int outLen = (len / 4) * 3;
        if (input.endsWith("==")) {
            outLen -= 2;
        } else if (input.endsWith("=")) {
            outLen -= 1;
        }
        byte[] out = new byte[Math.max(outLen, 0)];
        int o = 0;
        for (int i = 0; i < len; i += 4) {
            int n = 0;
            int pads = 0;
            for (int j = 0; j < 4; j++) {
                char c = input.charAt(i + j);
                if (c == '=') {
                    pads++;
                    n <<= 6;
                    continue;
                }
                if (c >= 128 || table[c] < 0) {
                    return new byte[0];
                }
                n = (n << 6) | table[c];
            }
            if (o < out.length) {
                out[o++] = (byte) ((n >> 16) & 0xff);
            }
            if (pads < 2 && o < out.length) {
                out[o++] = (byte) ((n >> 8) & 0xff);
            }
            if (pads < 1 && o < out.length) {
                out[o++] = (byte) (n & 0xff);
            }
        }
        return out;
    }

    public static String utf8(byte[] nonce) {
        return new String(nonce, StandardCharsets.UTF_8);
    }
}
