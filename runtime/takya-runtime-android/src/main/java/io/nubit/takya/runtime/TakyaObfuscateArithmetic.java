package io.nubit.takya.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method whose integer arithmetic, bitwise operations and constants
 * may be rewritten with mixed boolean-arithmetic identities. Opt-in only:
 * methods without this annotation (and not listed in
 * {@code arithmeticObfuscation.methods}) keep their original bytecode.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.CONSTRUCTOR, ElementType.TYPE})
public @interface TakyaObfuscateArithmetic {
}
