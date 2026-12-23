package io.nubit.takya.runtime;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Cross-language decrypt check. Arguments:
 * {@code TakyaStringsCheck <key.bin> <payload.bin> <expected.txt>}
 * where {@code expected.txt} contains one UTF-8 string per line.
 */
public final class TakyaStringsCheck {
    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException(
                    "usage: TakyaStringsCheck <key.bin> <payload.bin> <expected.txt>");
        }
        byte[] key = Files.readAllBytes(Path.of(args[0]));
        byte[] payload = Files.readAllBytes(Path.of(args[1]));
        String expectedText = Files.readString(Path.of(args[2]), StandardCharsets.UTF_8);
        String[] expected = expectedText.split("\n", -1);
        if (expected.length > 0 && expected[expected.length - 1].isEmpty()) {
            String[] trimmed = new String[expected.length - 1];
            System.arraycopy(expected, 0, trimmed, 0, trimmed.length);
            expected = trimmed;
        }
        TakyaStringVault.KEY = key;
        TakyaStringVault.PAYLOAD = payload;
        byte[][] entries = TakyaStrings.parsePayload(payload);
        if (entries.length != expected.length) {
            throw new AssertionError(
                    "entry count " + entries.length + " != expected " + expected.length);
        }
        for (int i = 0; i < expected.length; i++) {
            String decoded = TakyaStrings.d(i);
            if (!expected[i].equals(decoded)) {
                throw new AssertionError(
                        "mismatch at " + i + ": '" + decoded + "' != '" + expected[i] + "'");
            }
            String cached = TakyaStrings.d(i);
            if (decoded != cached && !decoded.equals(cached)) {
                throw new AssertionError("cache returned a different value at " + i);
            }
        }
        System.out.println("OK decrypted " + expected.length + " strings");
    }
}
