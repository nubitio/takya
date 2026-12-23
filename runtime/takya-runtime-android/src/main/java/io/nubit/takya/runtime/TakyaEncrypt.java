package io.nubit.takya.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a {@code static final String} field, or a class whose such fields,
 * whose constant should be encrypted. The protector moves the initializer
 * into {@code <clinit>} so the string pass can rewrite it. Annotation values
 * and framework constants stay untouched.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.FIELD, ElementType.TYPE})
public @interface TakyaEncrypt {
}
