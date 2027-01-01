package io.nubit.takya.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method for Takya code virtualization (ADR-016). Phase 1 accepts
 * static methods with primitive parameters and a body limited to arithmetic,
 * compares, branches, switches and local registers.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.TYPE})
public @interface TakyaVirtualize {
}
