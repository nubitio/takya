package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaKeep;
import io.nubit.takya.runtime.TakyaNativeBridge;
import io.nubit.takya.runtime.TakyaVirtualize;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * Virtualized helpers. The Compose sample does not always package
 * {@code libtakya_runtime_jni.so}; if the library is missing the methods stay
 * listed as unavailable instead of crashing {@link MainActivity}.
 *
 * <p>Each case is a shape that only fails on a device, in the native host: the values come from
 * calls R8 cannot evaluate, so the virtualized method really reads them at run time.
 */
public final class VmCases {
    private VmCases() {}

    public static List<String> all() {
        if (!TakyaNativeBridge.isAvailable()) {
            return Arrays.asList("vm=unavailable");
        }
        // One case per line, each on its own: a failure names its case and hides no other.
        return Arrays.asList(
                run("vm-add", () -> add(20, 22)),
                run("vm-mix", () -> mix(7, 3)),
                run("vm-switch", () -> packed(2)),
                run("vm-div", () -> safeDiv(84, 2)),
                run("vm-obj", () -> label("takya")),
                run("vm-arr", () -> sum(new int[] {2, 3, 4})),
                run("vm-field", () -> new Counter(5).twice()),
                run("vm-npe", () -> nullSafe(null)),
                run("vm-literal", () -> secretLiteral()),
                run("vm-nested", () -> nested(Integer.parseInt("20"))),
                run("vm-bool", () -> countShort(Arrays.asList("a", "bcd", "", "ef"))),
                run("vm-narrow", () -> narrow(new byte[] {-1, -2}, new short[] {-300}, new char[] {'A'})),
                run("vm-arrays", () -> arrays(Integer.parseInt("3"))),
                run(
                        "vm-fields",
                        () ->
                                new Narrow(
                                                (byte) Integer.parseInt("-3"),
                                                (short) Integer.parseInt("-1000"),
                                                (char) Integer.parseInt("66"),
                                                Boolean.parseBoolean("true"))
                                        .total()),
                run("vm-caught", () -> parseOr("not-a-number", -7)),
                run("vm-thrown", () -> thrownType("not-a-number")),
                run("vm-private", () -> new Counter(Integer.parseInt("5")).positive()));
    }

    private static String run(String name, Callable<Object> body) {
        try {
            return name + "=" + body.call();
        } catch (Throwable t) {
            return name + "=error:" + t;
        }
    }

    @TakyaVirtualize
    public static int add(int a, int b) {
        return a + b;
    }

    @TakyaVirtualize
    public static int mix(int a, int b) {
        int v = (a + b) * 3;
        v ^= a << 2;
        return v < 0 ? -v : v;
    }

    @TakyaVirtualize
    public static int packed(int value) {
        switch (value) {
            case 0:
                return 10;
            case 1:
                return 20;
            case 2:
                return 30;
            default:
                return 0;
        }
    }

    @TakyaVirtualize
    public static int safeDiv(int a, int b) {
        return a / b;
    }

    @TakyaVirtualize
    public static String label(String name) {
        return name + "-vm";
    }

    @TakyaVirtualize
    public static int sum(int[] values) {
        int total = 0;
        for (int value : values) {
            total += value;
        }
        return total;
    }

    @TakyaVirtualize
    public static int nullSafe(String value) {
        try {
            return value.length();
        } catch (NullPointerException e) {
            return -1;
        }
    }

    /** A literal long enough to be encrypted: the body calls the per-build string decoder. */
    @TakyaVirtualize
    public static String secretLiteral() {
        return "virtualized-literal";
    }

    /** Calls another virtualized method: the interpreter is entered again on the same thread. */
    @TakyaVirtualize
    public static int nested(int value) {
        return add(value, 1) * 2;
    }

    /** {@code boolean} results of interface and virtual calls decide the branches. */
    @TakyaVirtualize
    public static int countShort(List<String> values) {
        int count = 0;
        for (String value : values) {
            if (value.length() < 3 && !value.isEmpty()) {
                count++;
            }
        }
        return count;
    }

    /** {@code byte} and {@code short} elements are signed, {@code char} is not. */
    @TakyaVirtualize
    public static int narrow(byte[] bytes, short[] shorts, char[] chars) {
        return bytes[0] + bytes[1] + shorts[0] + chars[0];
    }

    /**
     * Every primitive array type is filled, written and read back. JNI has one set of functions
     * per element type, and the instruction alone does not tell an {@code int[]} from a
     * {@code float[]} or a {@code long[]} from a {@code double[]}.
     */
    @TakyaVirtualize
    public static int arrays(int seed) {
        float[] floats = {1.5f, 2.5f};
        double[] doubles = {0.25, 0.5};
        long[] longs = {1L << 40, 2L};
        boolean[] flags = {true, false};
        char[] chars = {'t', 'k'};
        short[] shorts = {-2, 300};
        floats[0] += seed;
        doubles[1] += seed;
        longs[1] += seed;
        flags[1] = seed > 2;
        chars[1] = (char) ('a' + seed);
        shorts[0] -= seed;
        int total = (int) (floats[0] * 2) + (int) (doubles[1] * 2);
        total += (int) (longs[0] >> 40) + (int) longs[1];
        total += chars[0] + chars[1] + shorts[0] + shorts[1];
        if (flags[0] && flags[1]) {
            total += 1000;
        }
        return total;
    }

    /** The callee throws and the handler is in the virtualized method. */
    @TakyaVirtualize
    public static int parseOr(String text, int fallback) {
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    /** The callee throws and nothing here catches it: the caller must see that exception. */
    @TakyaVirtualize
    public static int parse(String text) {
        return Integer.parseInt(text) + 1;
    }

    private static String thrownType(String text) {
        try {
            return "none:" + parse(text);
        } catch (RuntimeException e) {
            return e.getClass().getSimpleName();
        }
    }

    public static final class Narrow {
        private final byte small;
        private final short mid;
        private final char letter;
        private final boolean on;

        public Narrow(byte small, short mid, char letter, boolean on) {
            this.small = small;
            this.mid = mid;
            this.letter = letter;
            this.on = on;
        }

        @TakyaVirtualize
        public int total() {
            return small + mid + letter + (on ? 1 : 0);
        }
    }

    public static final class Counter {
        private int value;

        public Counter(int value) {
            this.value = value;
        }

        @TakyaVirtualize
        public int twice() {
            return value * 2;
        }

        /** A private method is called without virtual dispatch and returns a {@code boolean}. */
        @TakyaVirtualize
        public boolean positive() {
            return isPositive();
        }

        @TakyaKeep
        private boolean isPositive() {
            return value > 0;
        }
    }
}
