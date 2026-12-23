package io.nubit.takya.runtime;

/**
 * Placeholder vault replaced by {@code takya protect}. The protector rewrites
 * {@code <clinit>} so {@link #KEY} and {@link #PAYLOAD} hold the per-build key
 * and the encrypted string table. {@link #MODE} is {@code 0} for the Java
 * decoder and {@code 1} when decryption must run in {@code takya-runtime-jni}.
 */
public final class TakyaStringVault {
    private TakyaStringVault() {}

    public static byte[] KEY = new byte[0];
    public static byte[] PAYLOAD = new byte[0];
    /** {@code 0} = dex/Java decoder (default), {@code 1} = native JNI decoder. */
    public static int MODE = 0;
}
