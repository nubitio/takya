package io.nubit.takya.runtime;

/** Host-side checks for {@link TakyaCalls} prototype parsing and dispatch. */
public final class TakyaCallsCheck {
    private TakyaCallsCheck() {}

    public static int add(int a, int b) {
        return a + b;
    }

    public static void main(String[] args) {
        Class<?>[] parsed = TakyaCalls.parseProto("(ILjava/lang/String;[J)V");
        if (parsed.length != 3
                || parsed[0] != int.class
                || parsed[1] != String.class
                || parsed[2] != long[].class) {
            throw new AssertionError("proto parse");
        }
        try {
            int sum = TakyaCallsCheck.add(2, 40);
            if (sum != 42) {
                throw new AssertionError("direct add");
            }
            java.lang.reflect.Method method =
                    TakyaCallsCheck.class.getDeclaredMethod("add", int.class, int.class);
            Object boxed = method.invoke(null, 19, 23);
            if (!(boxed instanceof Integer) || ((Integer) boxed) != 42) {
                throw new AssertionError("reflect add");
            }
        } catch (ReflectiveOperationException ex) {
            throw new AssertionError(ex);
        }
        System.out.println("TakyaCallsCheck ok");
    }
}
