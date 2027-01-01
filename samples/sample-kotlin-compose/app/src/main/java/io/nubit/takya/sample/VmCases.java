package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaNativeBridge;
import io.nubit.takya.runtime.TakyaVirtualize;
import java.util.Arrays;
import java.util.List;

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
        try {
            return Arrays.asList(
                    "vm-add=" + add(20, 22),
                    "vm-mix=" + mix(7, 3),
                    "vm-switch=" + packed(2),
                    "vm-div=" + safeDiv(84, 2));
        } catch (Throwable t) {
            return Arrays.asList("vm=error:" + t.getClass().getSimpleName());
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
}
