package io.nubit.takya.runtime;

/** Host-testable Base64 and PEM helpers for attestation certificate chains. */
final class TakyaAttestationEncoding {
    private static final char[] ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();

    private TakyaAttestationEncoding() {}

    static String base64(byte[] data) {
        if (data == null || data.length == 0) {
            return "";
        }
        StringBuilder out = new StringBuilder(((data.length + 2) / 3) * 4);
        int i = 0;
        while (i + 2 < data.length) {
            int n = ((data[i] & 0xff) << 16) | ((data[i + 1] & 0xff) << 8) | (data[i + 2] & 0xff);
            out.append(ALPHABET[(n >>> 18) & 63]);
            out.append(ALPHABET[(n >>> 12) & 63]);
            out.append(ALPHABET[(n >>> 6) & 63]);
            out.append(ALPHABET[n & 63]);
            i += 3;
        }
        int remaining = data.length - i;
        if (remaining == 1) {
            int n = (data[i] & 0xff) << 16;
            out.append(ALPHABET[(n >>> 18) & 63]);
            out.append(ALPHABET[(n >>> 12) & 63]);
            out.append('=');
            out.append('=');
        } else if (remaining == 2) {
            int n = ((data[i] & 0xff) << 16) | ((data[i + 1] & 0xff) << 8);
            out.append(ALPHABET[(n >>> 18) & 63]);
            out.append(ALPHABET[(n >>> 12) & 63]);
            out.append(ALPHABET[(n >>> 6) & 63]);
            out.append('=');
        }
        return out.toString();
    }

    static String pemCertificate(byte[] der) {
        String b64 = base64(der);
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN CERTIFICATE-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            int end = Math.min(i + 64, b64.length());
            pem.append(b64, i, end);
            pem.append('\n');
        }
        pem.append("-----END CERTIFICATE-----\n");
        return pem.toString();
    }
}
