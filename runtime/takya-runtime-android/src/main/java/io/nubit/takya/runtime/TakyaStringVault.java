package io.nubit.takya.runtime;

/**
 * Placeholder vault replaced by {@code takya protect}. The protector rewrites
 * {@code <clinit>} so {@link #KEY} and {@link #PAYLOAD} hold the per-build key
 * and the encrypted string table.
 */
public final class TakyaStringVault {
    private TakyaStringVault() {}

    public static byte[] KEY = new byte[0];
    public static byte[] PAYLOAD = new byte[0];
}
