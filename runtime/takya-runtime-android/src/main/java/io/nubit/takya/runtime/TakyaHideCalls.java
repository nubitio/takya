package io.nubit.takya.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a caller whose matching {@code invoke-*} sites may be rewritten to
 * generated trampolines. Combined with {@code callHiding.targets}: without a
 * target list the annotation has no effect, so ordinary calls stay direct.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.METHOD, ElementType.CONSTRUCTOR, ElementType.TYPE})
public @interface TakyaHideCalls {
}
