package io.nubit.takya.runtime;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * {@link InputStream} over a decrypted asset. Closing wipes the plaintext buffer.
 */
public final class TakyaAssetInputStream extends InputStream {
    private final byte[] plain;
    private final ByteArrayInputStream inner;

    TakyaAssetInputStream(byte[] plain) {
        this.plain = plain;
        this.inner = new ByteArrayInputStream(plain);
    }

    @Override
    public int read() {
        return inner.read();
    }

    @Override
    public int read(byte[] b, int off, int len) {
        return inner.read(b, off, len);
    }

    @Override
    public int available() {
        return inner.available();
    }

    @Override
    public void close() throws IOException {
        for (int i = 0; i < plain.length; i++) {
            plain[i] = 0;
        }
        inner.close();
    }
}
