package io.nubit.takya.runtime;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Host JVM check of attestation options validation and Base64/PEM encoding. */
public final class TakyaKeyAttestationCheck {
    public static void main(String[] args) {
        TakyaAttestationOptions missing = new TakyaAttestationOptions(null, null, true, true, null);
        require(missing.validationError() != null, "null challenge is rejected");

        TakyaAttestationOptions empty =
                new TakyaAttestationOptions(null, new byte[0], true, true, null);
        require(empty.validationError() != null, "empty challenge is rejected");

        TakyaAttestationOptions blankAlias =
                new TakyaAttestationOptions("  ", new byte[] {1, 2, 3}, true, true, null);
        require(blankAlias.validationError() != null, "blank alias is rejected");

        byte[] challenge = "nonce-from-backend".getBytes(StandardCharsets.UTF_8);
        TakyaAttestationOptions ok = TakyaAttestationOptions.withChallenge(challenge);
        require(ok.validationError() == null, "non-empty challenge is accepted");
        require(ok.preferStrongBox && ok.fallbackToTee, "StrongBox defaults");
        require(ok.resolvedAlias().startsWith("takya-attest-"), "ephemeral alias");

        TakyaAttestationOptions named =
                new TakyaAttestationOptions("app-attest", challenge, false, false, challenge);
        require("app-attest".equals(named.resolvedAlias()), "explicit alias");
        require(named.payloadToSign != null && named.payloadToSign.length == challenge.length, "payload");

        require("".equals(TakyaAttestationEncoding.base64(new byte[0])), "empty base64");
        require("YQ==".equals(TakyaAttestationEncoding.base64(new byte[] {'a'})), "base64 pad 1");
        require("YWI=".equals(TakyaAttestationEncoding.base64(new byte[] {'a', 'b'})), "base64 pad 2");
        require("YWJj".equals(TakyaAttestationEncoding.base64(new byte[] {'a', 'b', 'c'})), "base64");

        byte[] fakeDer = new byte[] {0x30, 0x03, 0x02, 0x01, 0x01};
        String pem = TakyaAttestationEncoding.pemCertificate(fakeDer);
        require(pem.startsWith("-----BEGIN CERTIFICATE-----\n"), "pem begin");
        require(pem.endsWith("-----END CERTIFICATE-----\n"), "pem end");
        require(pem.contains(TakyaAttestationEncoding.base64(fakeDer)), "pem body");

        List<byte[]> chain = new ArrayList<byte[]>();
        chain.add(fakeDer);
        chain.add(fakeDer);
        TakyaAttestationResult result =
                new TakyaAttestationResult(
                        TakyaAttestationResult.Status.OK, chain, true, new byte[] {9}, null);
        require(result.certificateChainBase64().size() == 2, "base64 chain size");
        require(result.certificateChainPem().split("BEGIN CERTIFICATE").length == 3, "pem chain");
        require(result.usedStrongBox, "strongbox flag");
        require(result.signature != null && result.signature[0] == 9, "signature copied");

        TakyaAttestationResult unsupported =
                TakyaAttestationResult.error(
                        TakyaAttestationResult.Status.UNSUPPORTED_API, "API 24+ required");
        require(unsupported.status == TakyaAttestationResult.Status.UNSUPPORTED_API, "unsupported");
        require(unsupported.certificateChainDer.isEmpty(), "empty chain on error");
        require("API 24+ required".equals(unsupported.errorMessage), "error message");

        TakyaAttestationResult hardware =
                TakyaAttestationResult.error(
                        TakyaAttestationResult.Status.HARDWARE_UNAVAILABLE, "StrongBox missing");
        require(
                hardware.status == TakyaAttestationResult.Status.HARDWARE_UNAVAILABLE,
                "hardware unavailable");

        TakyaAttestationResult error =
                TakyaAttestationResult.error(TakyaAttestationResult.Status.ERROR, "boom");
        require(error.status == TakyaAttestationResult.Status.ERROR, "error status");

        byte[] hexNonce = TakyaServerNonce.decode("6e6f6e63652d66726f6d2d6261636b656e64");
        require("nonce-from-backend".equals(TakyaServerNonce.utf8(hexNonce)), "hex nonce");
        byte[] b64Nonce = TakyaServerNonce.decode("bm9uY2UtZnJvbS1iYWNrZW5k");
        require("nonce-from-backend".equals(TakyaServerNonce.utf8(b64Nonce)), "base64 nonce");
        require(
                TakyaServerNonce.optionsForNonce("6e6f6e63652d66726f6d2d6261636b656e64")
                        .validationError()
                        == null,
                "options from server nonce");
        boolean emptyRejected = false;
        try {
            TakyaServerNonce.decode("  ");
        } catch (IllegalArgumentException expected) {
            emptyRejected = true;
        }
        require(emptyRejected, "empty nonce rejected");

        System.out.println("TakyaKeyAttestationCheck OK");
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
