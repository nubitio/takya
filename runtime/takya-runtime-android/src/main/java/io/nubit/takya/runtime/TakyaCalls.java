package io.nubit.takya.runtime;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Indirect dispatcher used by generated call-hiding trampolines.
 *
 * <p>Class, method and prototype names arrive as vault ids and are decrypted
 * with {@link TakyaStrings#d(int, int)}. Resolved {@link Method} /
 * {@link Constructor} instances are cached. On API 26+ a {@link MethodHandle}
 * is cached as well and invoked with {@code invokeWithArguments}.
 *
 * <p>Checked exceptions thrown by the target are rethrown: {@link
 * InvocationTargetException} is unwrapped, {@link RuntimeException} and
 * {@link Error} propagate as-is, and any other {@link Throwable} is wrapped
 * in {@link UndeclaredThrowableException}-style {@link RuntimeException} only
 * when it is not already unchecked. Callers that declared a checked exception
 * still observe the original type because it is sneaky-thrown.
 */
public final class TakyaCalls {
    public static final int KIND_STATIC = 0;
    public static final int KIND_VIRTUAL = 1;
    public static final int KIND_INTERFACE = 2;
    public static final int KIND_CTOR = 3;

    private static final ConcurrentHashMap<String, Object> CACHE = new ConcurrentHashMap<>();
    private static final boolean METHOD_HANDLES = sdkInt() >= 26;

    private TakyaCalls() {}

    public static Object invoke(
            int kind,
            int classMixed,
            int classSalt,
            int nameMixed,
            int nameSalt,
            int protoMixed,
            int protoSalt,
            Object receiver,
            Object[] args) {
        String className = TakyaStrings.d(classMixed, classSalt);
        String methodName = TakyaStrings.d(nameMixed, nameSalt);
        String proto = TakyaStrings.d(protoMixed, protoSalt);
        String key = kind + "|" + className + "|" + methodName + "|" + proto;
        try {
            Class<?> owner = Class.forName(className);
            Class<?>[] params = parseProto(proto);
            Object[] packed = args == null ? new Object[0] : args;
            if (kind == KIND_CTOR) {
                Constructor<?> ctor = resolveCtor(key, owner, params);
                return ctor.newInstance(packed);
            }
            Method method = resolveMethod(key, owner, methodName, params);
            if (METHOD_HANDLES) {
                MethodHandle handle = resolveHandle(key + "|mh", method, kind);
                if (kind == KIND_STATIC) {
                    return handle.invokeWithArguments(packed);
                }
                Object[] withRecv = new Object[packed.length + 1];
                withRecv[0] = receiver;
                System.arraycopy(packed, 0, withRecv, 1, packed.length);
                return handle.invokeWithArguments(withRecv);
            }
            return method.invoke(kind == KIND_STATIC ? null : receiver, packed);
        } catch (InvocationTargetException ex) {
            throw sneaky(ex.getCause() != null ? ex.getCause() : ex);
        } catch (RuntimeException | Error ex) {
            throw ex;
        } catch (Throwable ex) {
            throw sneaky(ex);
        }
    }

    private static Method resolveMethod(String key, Class<?> owner, String name, Class<?>[] params)
            throws NoSuchMethodException {
        Object hit = CACHE.get(key);
        if (hit instanceof Method) {
            return (Method) hit;
        }
        Method method = findMethod(owner, name, params);
        method.setAccessible(true);
        CACHE.putIfAbsent(key, method);
        Object stored = CACHE.get(key);
        return stored instanceof Method ? (Method) stored : method;
    }

    private static Constructor<?> resolveCtor(String key, Class<?> owner, Class<?>[] params)
            throws NoSuchMethodException {
        Object hit = CACHE.get(key);
        if (hit instanceof Constructor) {
            return (Constructor<?>) hit;
        }
        Constructor<?> ctor = owner.getDeclaredConstructor(params);
        ctor.setAccessible(true);
        CACHE.putIfAbsent(key, ctor);
        Object stored = CACHE.get(key);
        return stored instanceof Constructor ? (Constructor<?>) stored : ctor;
    }

    private static MethodHandle resolveHandle(String key, Method method, int kind)
            throws IllegalAccessException {
        Object hit = CACHE.get(key);
        if (hit instanceof MethodHandle) {
            return (MethodHandle) hit;
        }
        MethodHandles.Lookup lookup = MethodHandles.lookup();
        MethodHandle handle = lookup.unreflect(method);
        CACHE.putIfAbsent(key, handle);
        Object stored = CACHE.get(key);
        return stored instanceof MethodHandle ? (MethodHandle) stored : handle;
    }

    private static Method findMethod(Class<?> owner, String name, Class<?>[] params)
            throws NoSuchMethodException {
        Class<?> cursor = owner;
        while (cursor != null) {
            try {
                return cursor.getDeclaredMethod(name, params);
            } catch (NoSuchMethodException ignored) {
                cursor = cursor.getSuperclass();
            }
        }
        return owner.getMethod(name, params);
    }

    static Class<?>[] parseProto(String proto) {
        int start = proto.indexOf('(');
        int end = proto.indexOf(')');
        if (start < 0 || end < start) {
            throw new IllegalArgumentException("bad proto");
        }
        java.util.ArrayList<Class<?>> types = new java.util.ArrayList<>();
        int i = start + 1;
        while (i < end) {
            int next = skipType(proto, i);
            types.add(classForDesc(proto.substring(i, next)));
            i = next;
        }
        return types.toArray(new Class<?>[0]);
    }

    private static int skipType(String proto, int i) {
        char c = proto.charAt(i);
        if (c == '[') {
            return skipType(proto, i + 1);
        }
        if (c == 'L') {
            int semi = proto.indexOf(';', i);
            return semi < 0 ? proto.length() : semi + 1;
        }
        return i + 1;
    }

    private static Class<?> classForDesc(String desc) {
        switch (desc) {
            case "Z":
                return boolean.class;
            case "B":
                return byte.class;
            case "S":
                return short.class;
            case "C":
                return char.class;
            case "I":
                return int.class;
            case "J":
                return long.class;
            case "F":
                return float.class;
            case "D":
                return double.class;
            default:
                try {
                    if (desc.startsWith("L") && desc.endsWith(";")) {
                        return Class.forName(desc.substring(1, desc.length() - 1).replace('/', '.'));
                    }
                    return Class.forName(desc.replace('/', '.'));
                } catch (ClassNotFoundException ex) {
                    throw new IllegalArgumentException(desc, ex);
                }
        }
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> RuntimeException sneaky(Throwable ex) throws E {
        throw (E) ex;
    }

    private static int sdkInt() {
        try {
            Class<?> version = Class.forName("android.os.Build$VERSION");
            return version.getField("SDK_INT").getInt(null);
        } catch (Throwable ignored) {
            return 26;
        }
    }
}
