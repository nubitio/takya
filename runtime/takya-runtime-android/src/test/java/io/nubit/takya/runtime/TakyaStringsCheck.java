package io.nubit.takya.runtime;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Cross-language decrypt check. Arguments:
 * {@code TakyaStringsCheck <key.bin> <payload.bin> <expected.txt> <salts.bin>}
 * where {@code expected.txt} contains one UTF-8 string per line in physical
 * vault order and {@code salts.bin} holds one little-endian u32 salt per entry.
 */
public final class TakyaStringsCheck {
    public static void main(String[] args) throws Exception {
        if (args.length != 4) {
            throw new IllegalArgumentException(
                    "usage: TakyaStringsCheck <key.bin> <payload.bin> <expected.txt> <salts.bin>");
        }
        byte[] key = Files.readAllBytes(Path.of(args[0]));
        byte[] payload = Files.readAllBytes(Path.of(args[1]));
        String expectedText = Files.readString(Path.of(args[2]), StandardCharsets.UTF_8);
        byte[] saltBytes = Files.readAllBytes(Path.of(args[3]));
        String[] expected = expectedText.split("\n", -1);
        if (expected.length > 0 && expected[expected.length - 1].isEmpty()) {
            String[] trimmed = new String[expected.length - 1];
            System.arraycopy(expected, 0, trimmed, 0, trimmed.length);
            expected = trimmed;
        }
        TakyaStringVault.KEY = key;
        TakyaStringVault.PAYLOAD = payload;
        TakyaStrings.Parsed parsed = TakyaStrings.parsePayload(payload);
        if (parsed.entries.length != expected.length) {
            throw new AssertionError(
                    "entry count " + parsed.entries.length + " != expected " + expected.length);
        }
        if (saltBytes.length != expected.length * 4) {
            throw new AssertionError("salts.bin length mismatch");
        }
        for (int i = 0; i < expected.length; i++) {
            int salt = (saltBytes[i * 4] & 0xff)
                    | ((saltBytes[i * 4 + 1] & 0xff) << 8)
                    | ((saltBytes[i * 4 + 2] & 0xff) << 16)
                    | ((saltBytes[i * 4 + 3] & 0xff) << 24);
            int mixed = i ^ salt ^ parsed.mix;
            String decoded = TakyaStrings.d(mixed, salt);
            if (!expected[i].equals(decoded)) {
                throw new AssertionError(
                        "mismatch at " + i + ": '" + decoded + "' != '" + expected[i] + "'");
            }
            String cached = TakyaStrings.d(mixed, salt);
            if (decoded != cached && !decoded.equals(cached)) {
                throw new AssertionError("cache returned a different value at " + i);
            }
        }
        System.out.println("OK decrypted " + expected.length + " strings");
    }
}
