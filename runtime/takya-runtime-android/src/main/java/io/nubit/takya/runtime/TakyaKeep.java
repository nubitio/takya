package io.nubit.takya.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a class or method whose {@code const-string} literals must stay in clear text.
 * Retention is RUNTIME so the annotation remains in the DEX after javac/d8 without
 * extra keep rules, which is required for post-R8 processing.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.CONSTRUCTOR})
public @interface TakyaKeep {
}
