package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaNativeBridge;
import io.nubit.takya.runtime.TakyaVirtualize;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * Phase-1 virtualized helpers. The Compose sample does not always package
 * {@code libtakya_runtime_jni.so}; if the library is missing the methods stay
 * listed as unavailable instead of crashing {@link MainActivity}.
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
                run("vm-npe", () -> nullSafe(null)));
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

    public static final class Counter {
        private int value;

        public Counter(int value) {
            this.value = value;
        }

        @TakyaVirtualize
        public int twice() {
            return value * 2;
        }
    }
}
