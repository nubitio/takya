package io.nubit.takya.runtime;

/**
 * Per-build material for encrypted classes. {@code takya protect} fills these
 * fields after R8. {@code MODE} bit 0 = payload lives in {@code assets/takya-classes.tkc};
 * bit 1 = {@code KEY} is wrapped in {@code BIND}.
 */
public final class TakyaClassVault {
    public static byte[] PAYLOAD = new byte[0];
    public static byte[] KEY = new byte[0];
    public static byte[] BIND = new byte[0];
    public static byte[] HASH = new byte[0];
    public static byte[] NAMES = new byte[0];
    public static int MODE = 0;

    private TakyaClassVault() {}
}
