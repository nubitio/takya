package io.nubit.takya.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method whose control-flow graph may be flattened by Takya.
 * Opt-in only: methods without this annotation (and not listed in
 * {@code controlFlowFlattening.methods}) keep their original CFG.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.CONSTRUCTOR, ElementType.TYPE})
public @interface TakyaFlatten {
}
