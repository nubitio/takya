package io.nubit.takya.runtime;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a class whose DEX definition is extracted into an encrypted {@code TKC1}
 * payload. Nested classes are included. The rest of the app must reach the
 * class through an unencrypted interface or {@link TakyaClasses#load}.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
public @interface TakyaEncryptClass {
}
