package io.nubit.takya.runtime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Structured outcome of {@link TakyaKeyAttestation#attest(TakyaAttestationOptions)}.
 *
 * <p>The certificate chain is produced on-device and must be verified by a trusted backend
 * ({@code takya verify-attestation}). This object never claims the chain is valid.
 */
public final class TakyaAttestationResult {
    public enum Status {
        OK,
        UNSUPPORTED_API,
        HARDWARE_UNAVAILABLE,
        ERROR
    }

    public final Status status;
    public final List<byte[]> certificateChainDer;
    public final boolean usedStrongBox;
    public final byte[] signature;
    public final String errorMessage;

    public TakyaAttestationResult(
            Status status,
            List<byte[]> certificateChainDer,
            boolean usedStrongBox,
            byte[] signature,
            String errorMessage) {
        this.status = status;
        if (certificateChainDer == null) {
            this.certificateChainDer = Collections.emptyList();
        } else {
            List<byte[]> copy = new ArrayList<byte[]>(certificateChainDer.size());
            for (int i = 0; i < certificateChainDer.size(); i++) {
                byte[] cert = certificateChainDer.get(i);
                copy.add(cert == null ? new byte[0] : cert.clone());
            }
            this.certificateChainDer = Collections.unmodifiableList(copy);
        }
        this.usedStrongBox = usedStrongBox;
        this.signature = signature == null ? null : signature.clone();
        this.errorMessage = errorMessage;
    }

    public static TakyaAttestationResult error(Status status, String message) {
        return new TakyaAttestationResult(status, null, false, null, message);
    }

    /** Base64 (standard alphabet) encodings of {@link #certificateChainDer}. */
    public List<String> certificateChainBase64() {
        List<String> out = new ArrayList<String>(certificateChainDer.size());
        for (int i = 0; i < certificateChainDer.size(); i++) {
            out.add(TakyaAttestationEncoding.base64(certificateChainDer.get(i)));
        }
        return Collections.unmodifiableList(out);
    }

    /** PEM blocks for every certificate in {@link #certificateChainDer}. */
    public String certificateChainPem() {
        StringBuilder pem = new StringBuilder();
        for (int i = 0; i < certificateChainDer.size(); i++) {
            pem.append(TakyaAttestationEncoding.pemCertificate(certificateChainDer.get(i)));
        }
        return pem.toString();
    }

    @Override
    public String toString() {
        return "TakyaAttestationResult{status="
                + status
                + ", certificates="
                + certificateChainDer.size()
                + ", usedStrongBox="
                + usedStrongBox
                + ", signature="
                + (signature == null ? "null" : signature.length + " bytes")
                + ", errorMessage="
                + errorMessage
                + "}";
    }
}
