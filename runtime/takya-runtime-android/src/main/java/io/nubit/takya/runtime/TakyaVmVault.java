package io.nubit.takya.runtime;

/**
 * Per-build VM vault filled by {@code takya protect}. R8 must keep the fields;
 * the protector replaces {@code <clinit>} with the encrypted blobs.
 */
public final class TakyaVmVault {
    public static byte[] BLOBS;
    public static byte[] KEY;
    public static byte[] ISA;
    public static byte[] BIND;
    public static int MODE;

    private TakyaVmVault() {}
}
