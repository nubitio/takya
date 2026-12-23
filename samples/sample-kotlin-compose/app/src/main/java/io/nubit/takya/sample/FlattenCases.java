package io.nubit.takya.sample;

import io.nubit.takya.runtime.TakyaEncrypt;
import io.nubit.takya.runtime.TakyaFlatten;
import java.util.Arrays;
import java.util.List;

/**
 * Methods exercised by {@code @TakyaFlatten} after R8: try/catch, packed-switch
 * and sparse-switch. Results are logged by {@link MainActivity}.
 */
public final class FlattenCases {
    private FlattenCases() {}

    @TakyaEncrypt
    public static final String STATIC_SECRET = "static-final-secret-takya";

    public static List<String> all() {
        return Arrays.asList(
                "flatten-catch=" + catchDivide(0),
                "flatten-catch-ok=" + catchDivide(2),
                "flatten-packed=" + packedSwitch(2),
                "flatten-sparse=" + sparseSwitch(42),
                "static=" + STATIC_SECRET);
    }

    @TakyaFlatten
    public static String catchDivide(int value) {
        try {
            int quotient = 84 / value;
            return "ok-" + quotient;
        } catch (ArithmeticException e) {
            return "caught-div0";
        }
    }

    @TakyaFlatten
    public static String packedSwitch(int value) {
        switch (value) {
            case 0:
                return "packed-zero";
            case 1:
                return "packed-one";
            case 2:
                return "packed-two";
            case 3:
                return "packed-three";
            case 4:
                return "packed-four";
            case 5:
                return "packed-five";
            case 6:
                return "packed-six";
            case 7:
                return "packed-seven";
            default:
                return "packed-other";
        }
    }

    @TakyaFlatten
    public static String sparseSwitch(int value) {
        switch (value) {
            case 7:
                return "sparse-seven";
            case 42:
                return "sparse-forty-two";
            case 100:
                return "sparse-hundred";
            case 500:
                return "sparse-five-hundred";
            case 1000:
                return "sparse-thousand";
            case 5000:
                return "sparse-five-thousand";
            default:
                return "sparse-other";
        }
    }
}
