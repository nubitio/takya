package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaHideCalls;
import io.nubit.takya.runtime.TakyaObfuscateArithmetic;
import java.util.Arrays;
import java.util.List;

/** Sample methods for MBA rewriting and call hiding after R8. */
public final class ArithmeticCases {
    private ArithmeticCases() {}

    public static List<String> all() {
        return Arrays.asList(
                "mba=" + mix(21, 21),
                "hidden=" + hiddenLength("takya"));
    }

    @TakyaObfuscateArithmetic
    public static int mix(int a, int b) {
        int sum = a + b;
        int mixed = (sum ^ 0x5a5a) + (a & b);
        return mixed - 0x5a5a;
    }

    @TakyaHideCalls
    public static int hiddenLength(String value) {
        return secretApi(value);
    }

    public static int secretApi(String value) {
        return value.length();
    }
}
