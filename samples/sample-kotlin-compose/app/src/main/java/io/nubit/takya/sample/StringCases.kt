package io.nubit.takya.sample

/**
 * Method shapes where replacing a `const-string` by a call is easy to get wrong. Every class here is
 * kept by R8 so the shape reaches the Takya string pass, and `device-tests` checks the results.
 */
object StringCases {
    fun all(): List<String> =
        listOf(
            "params=" + withParameters(7, 1L shl 40, 2.5, "arg"),
            "catch=" + previousValueInHandler("not-a-number"),
            "loop=" + loopFromFirstInstruction(3),
            "sync=" + insideSynchronized(),
            "unicode=" + unicode(),
            "surrogate=" + unpairedSurrogateLength(),
            "switch=" + switchOnString("second-option"),
            "lambda=" + insideLambda().invoke("in"),
            "enum=" + Tier.valueOf("PRO").label() + "/" + Tier.FREE.name,
        )

    /** Wide arguments: parameters live in the last registers of the frame. */
    fun withParameters(a: Int, b: Long, c: Double, d: String): String =
        "literal-with-params|" + a + "|" + b + "|" + c + "|" + d

    /** The handler reads the value the variable had before the literal was assigned. */
    fun previousValueInHandler(input: String): String {
        var stage = "before-parse-stage"
        return try {
            input.toInt()
            stage = "after-parse-stage"
            stage
        } catch (e: NumberFormatException) {
            stage + "/handler-literal"
        }
    }

    fun loopFromFirstInstruction(times: Int): String {
        val out = StringBuilder()
        var i = times
        while (i > 0) {
            out.append("loop-literal;")
            i--
        }
        return out.toString()
    }

    fun insideSynchronized(): String = synchronized(this) { "synchronized-literal" }

    fun unicode(): String = "ñandú 日本 🔐"

    /** An unpaired surrogate has no UTF-8 form, so Takya must leave this literal alone. */
    fun unpairedSurrogateLength(): String {
        val value = "abc\uD83D-def"
        return "" + value.length + ":" + value[3].code
    }

    fun switchOnString(value: String): String =
        when (value) {
            "first-option" -> "picked-first"
            "second-option" -> "picked-second"
            else -> "picked-none"
        }

    fun insideLambda(): (String) -> String = { value -> "lambda-literal($value)" }
}

/**
 * A method of an enum class is ordinary code and its literals are encrypted. This sample also
 * sets `enumInitializers`, so the constant names and constructor arguments in the static
 * initialiser are encrypted too; `valueOf` must keep working.
 */
enum class Tier(val key: String) {
    FREE("tier-free-key"),
    PRO("tier-pro-key");

    fun label(): String = "enum-method-literal:" + key
}
