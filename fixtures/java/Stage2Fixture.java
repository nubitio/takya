package takya.fixtures;

import io.nubit.takya.runtime.TakyaKeep;

enum Stage2Color {
    RED,
    GREEN;

    String describe() {
        return "enum-method-secret-takya:" + name();
    }
}

enum Stage2Plan {
    BASIC("plan-basic-secret-key"),
    TEAM("plan-team-secret-key");

    final String key;

    Stage2Plan(String key) {
        this.key = key;
    }
}

@TakyaKeep
class KeptSecrets {
    public static String kept() {
        return "kept-by-annotation-takya";
    }
}

public class Stage2Fixture {
    public static final String COMPILE_TIME = "compile-time-constant";

    public String sensitive() {
        return "https://api.takya.example/v1/secret-token";
    }

    public String spanishAndEmoji() {
        return "canción española 🔐";
    }

    public String branchAndCatch(boolean fail) {
        try {
            if (fail) {
                throw new RuntimeException("boom-stage2");
            }
            if (fail ^ true) {
                return "branch-true-secret";
            }
            return "branch-false-secret";
        } catch (RuntimeException ex) {
            return "handler-secret";
        }
    }

    public int choose(int value) {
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

    public Class<?> reflect() throws Exception {
        return Class.forName("takya.fixtures.Stage2Fixture");
    }

    public String enumName() {
        return Stage2Color.RED.name();
    }

    @TakyaKeep
    public String keptMethod() {
        return "kept-method-literal";
    }
}
