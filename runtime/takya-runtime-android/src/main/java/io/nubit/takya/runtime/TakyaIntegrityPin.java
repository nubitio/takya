package io.nubit.takya.runtime;

/**
 * Placeholder replaced by {@code takya protect --integrity}, which rewrites {@code <clinit>} so
 * {@link #CONFIG} holds the policy, the checks and the expected certificate of the build.
 *
 * <p>R8 must keep this class and {@link #CONFIG} so the field is not inlined before protect
 * patches it. Per-build synthetic renaming leaves this class name unchanged.
 */
public final class TakyaIntegrityPin {
    private TakyaIntegrityPin() {}

    public static byte[] CONFIG = new byte[0];
}
