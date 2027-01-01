package io.nubit.takya.runtime;

import android.content.Context;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import dalvik.system.InMemoryDexClassLoader;

/**
 * Loads classes that {@code takya protect} moved into an encrypted payload.
 *
 * <p>{@link InMemoryDexClassLoader} requires API 26. On older devices this
 * class refuses to load the payload: writing a decrypted DEX to disk is out
 * of scope. The in-memory DEX is interpreted or JIT-compiled; dex2oat does
 * not AOT it.
 */
public final class TakyaClasses {
    private static final Object LOCK = new Object();
    private static volatile ClassLoader loader;

    private TakyaClasses() {}

    /** Decrypt the payload if needed and return the child-first loader. */
    public static ClassLoader loader(Context context) {
        ClassLoader existing = loader;
        if (existing != null) {
            return existing;
        }
        synchronized (LOCK) {
            if (loader == null) {
                loader = open(context);
            }
            return loader;
        }
    }

    /** Load an encrypted class by binary name ({@code com.example.Secret}). */
    public static Class<?> load(Context context, String name) throws ClassNotFoundException {
        return loader(context).loadClass(name);
    }

    /**
     * Load {@code name} and invoke its no-arg constructor. The instance can be
     * cast to an unencrypted interface implemented by the encrypted class.
     */
    public static Object newInstance(Context context, String name) {
        try {
            return load(context, name).getDeclaredConstructor().newInstance();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Takya could not instantiate encrypted class " + name, e);
        }
    }

    private static ClassLoader open(Context context) {
        if (Build.VERSION.SDK_INT < 26) {
            throw new UnsupportedOperationException(
                    "Takya class encryption requires API 26+ (InMemoryDexClassLoader)");
        }
        if (!TakyaNativeBridge.isAvailable()) {
            throw new IllegalStateException(
                    "class encryption requires libtakya_runtime_jni.so");
        }
        byte[] blob = TakyaClassVault.PAYLOAD;
        if (blob == null || blob.length == 0) {
            blob = readAsset(context, "takya-classes.tkc");
        }
        boolean bound = (TakyaClassVault.MODE & 2) != 0;
        byte[] plain =
                TakyaNativeBridge.decryptClassPayload(
                        blob, TakyaClassVault.KEY, TakyaClassVault.BIND, bound);
        checkHash(plain, TakyaClassVault.HASH);
        Set<String> names = parseNames(TakyaClassVault.NAMES);
        ByteBuffer buffer = ByteBuffer.wrap(plain);
        ClassLoader parent = context.getClassLoader();
        return new EncryptedLoader(buffer, parent, names);
    }

    private static byte[] readAsset(Context context, String name) {
        try (InputStream in = context.getAssets().open(name)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Takya class payload asset is missing", e);
        }
    }

    private static void checkHash(byte[] plain, byte[] expected) {
        if (expected == null || expected.length != 32) {
            return;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(plain);
            int diff = 0;
            for (int i = 0; i < 32; i++) {
                diff |= digest[i] ^ expected[i];
            }
            if (diff != 0) {
                throw new IllegalStateException("Takya class payload integrity check failed");
            }
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Set<String> parseNames(byte[] raw) {
        if (raw == null || raw.length == 0) {
            return Collections.emptySet();
        }
        String text = new String(raw, StandardCharsets.UTF_8);
        Set<String> names = new HashSet<>();
        for (String line : text.split("\n")) {
            if (!line.isEmpty()) {
                names.add(line);
            }
        }
        return names;
    }

    /** Child-first only for names that were extracted into the payload. */
    private static final class EncryptedLoader extends InMemoryDexClassLoader {
        private final Set<String> encrypted;

        EncryptedLoader(ByteBuffer dex, ClassLoader parent, Set<String> encrypted) {
            super(dex, parent);
            this.encrypted = encrypted;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (encrypted.contains(name)) {
                synchronized (this) {
                    Class<?> loaded = findLoadedClass(name);
                    if (loaded == null) {
                        loaded = findClass(name);
                    }
                    if (resolve) {
                        resolveClass(loaded);
                    }
                    return loaded;
                }
            }
            return super.loadClass(name, resolve);
        }
    }
}
