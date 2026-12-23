package takya.fixtures;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

@Retention(RetentionPolicy.RUNTIME)
@interface Marker {
    String value();
}

@Marker("kotlin-like")
public class Stage1Fixture {
    public static final String GREETING = "hello-takya";
    public int counter;

    public native void nativeHook();

    public String greet(boolean fail) {
        try {
            if (fail) {
                throw new RuntimeException("boom");
            }
            return GREETING + "-ok";
        } catch (RuntimeException ex) {
            return "hello-takya";
        }
    }

    public static int choose(int value) {
        switch (value) {
            case 1:
                return 10;
            case 2:
                return 20;
            case 7:
                return 70;
            default:
                return -1;
        }
    }
}
