package io.nubit.takya.runtime;

/**
 * Placeholder vault replaced by {@code takya protect}. The protector rewrites
 * {@code <clinit>} so {@link #KEY} and {@link #PAYLOAD} hold the per-build key
 * material and the encrypted string table.
 *
 * <p>{@link #MODE} is a bit set: bit&nbsp;0 ({@code 1}) selects the native
 * JNI decoder instead of the Java one; bit&nbsp;1 ({@code 2}) means the key is
 * bound to the signing certificate (ADR-011). In native mode {@link #KEY} is
 * XOR-masked and {@link #NONCE} is the per-build unmasking nonce; the raw
 * ChaCha20 key is recovered only inside the JNI library. When bound,
 * {@link #KEY} is empty and the key is recovered at runtime from {@link #BIND}
 * using the installed app's own signing certificate.
 */
public final class TakyaStringVault {
    private TakyaStringVault() {}

    public static byte[] KEY = new byte[0];
    public static byte[] PAYLOAD = new byte[0];
    /** Per-build nonce used to unmask {@link #KEY} when {@link #MODE} bit 0 is set. */
    public static byte[] NONCE = new byte[0];
    /**
     * Signature-bound key table (ADR-011): repeated {@code wrapped[32] || auth[16]}.
     * Empty unless {@link #MODE} bit 1 is set.
     */
    public static byte[] BIND = new byte[0];
    /** Bit 0 = native JNI decoder; bit 1 = signature-bound key. {@code 0} = plain Java decoder. */
    public static int MODE = 0;
}
