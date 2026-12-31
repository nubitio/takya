package io.nubit.takya.runtime;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Opt-in, self-hosted threat telemetry. Nothing is sent unless {@code takya protect}
 * pinned {@code telemetry.enabled} and an HTTPS endpoint the app developer owns.
 *
 * <p>Events are queued on disk, batched, signed with a Keystore key and posted with
 * {@link HttpURLConnection}. Failures never crash the host and never block the UI thread.
 * A compromised device can suppress reports; absence of events is itself a signal.
 */
public final class TakyaTelemetry {
    private static final String KEY_ALIAS = "takya-telemetry";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final ExecutorService EXECUTOR =
            Executors.newSingleThreadExecutor(
                    runnable -> {
                        Thread thread = new Thread(runnable, "takya-telemetry");
                        thread.setDaemon(true);
                        return thread;
                    });
    private static final Object LOCK = new Object();
    private static volatile String developerUserId;
    private static volatile Context appContext;
    private static volatile TakyaIntegrityConfig pinned;

    private TakyaTelemetry() {}

    /**
     * Optional identifier supplied by the host app. Takya never reads advertising id,
     * IMEI or {@code ANDROID_ID}. Passing {@code null} clears a previous value.
     */
    public static void setUserId(String userId) {
        developerUserId = userId;
    }

    /** Record an attestation verdict from the host backend flow. No-op when telemetry is off. */
    public static void reportAttestation(Context context, String verdict, String detail) {
        try {
            Context app = context == null ? appContext : context.getApplicationContext();
            TakyaIntegrityConfig config = configOf(app);
            if (!ready(config) || app == null) {
                return;
            }
            long now = System.currentTimeMillis() / 1000L;
            TakyaTelemetryStore store = store(app, config);
            ensureInstallId(store);
            TakyaTelemetryCodec.Event event =
                    new TakyaTelemetryCodec.Event(
                            "ATTESTATION_VERDICT",
                            (verdict == null ? "" : verdict)
                                    + (detail == null || detail.isEmpty() ? "" : ":" + detail),
                            0,
                            now);
            if (TakyaTelemetryCodec.sampled(
                    store.installId(), event.type, store.nextSeq(), config.telemetrySampling)) {
                store.enqueue(event);
                scheduleFlush(app, config, false);
            }
        } catch (Throwable ignored) {
            // Telemetry must never crash the host.
        }
    }

    /** Replace the per-install pseudonymous id. Sequence numbers restart at 1. */
    public static void rotateInstallId(Context context) {
        try {
            Context app = context.getApplicationContext();
            TakyaIntegrityConfig config = configOf(app);
            if (config == null) {
                return;
            }
            TakyaTelemetryStore store = store(app, config);
            store.rotateInstallId(randomId());
        } catch (Throwable ignored) {
            // ignore
        }
    }

    static void observe(Context context, TakyaIntegrityConfig config, TakyaIntegrityResult result) {
        if (context == null || !ready(config) || result == null) {
            return;
        }
        Context app = context.getApplicationContext();
        appContext = app;
        pinned = config;
        long now = System.currentTimeMillis() / 1000L;
        TakyaTelemetryStore store = store(app, config);
        ensureInstallId(store);
        List<TakyaTelemetryCodec.Event> events = TakyaTelemetryCodec.eventsFromResult(result, now);
        boolean queued = false;
        for (int i = 0; i < events.size(); i++) {
            TakyaTelemetryCodec.Event event = events.get(i);
            if (TakyaTelemetryCodec.sampled(
                    store.installId(), event.type, store.nextSeq() + i, config.telemetrySampling)) {
                store.enqueue(event);
                queued = true;
            }
        }
        if (queued) {
            scheduleFlush(app, config, false);
        }
    }

    static void flushBestEffort(Context context, long timeoutMs) {
        try {
            Context app = context == null ? appContext : context.getApplicationContext();
            TakyaIntegrityConfig config = pinned != null ? pinned : configOf(app);
            if (app == null || !ready(config)) {
                return;
            }
            final Context host = app;
            final TakyaIntegrityConfig pinnedConfig = config;
            Thread worker =
                    new Thread(
                            () -> flushOnce(host, pinnedConfig),
                            "takya-telemetry-flush");
            worker.setDaemon(true);
            worker.start();
            worker.join(timeoutMs);
        } catch (Throwable ignored) {
            // Best-effort: fail_fast still proceeds to abort.
        }
    }

    private static boolean ready(TakyaIntegrityConfig config) {
        return config != null
                && config.telemetryEnabled
                && TakyaTelemetryCodec.httpsEndpoint(config.telemetryEndpoint);
    }

    private static TakyaIntegrityConfig configOf(Context context) {
        if (pinned != null) {
            return pinned;
        }
        return TakyaIntegrityConfig.parse(TakyaIntegrityPin.CONFIG);
    }

    private static TakyaTelemetryStore store(Context context, TakyaIntegrityConfig config) {
        File dir = context.getFilesDir();
        return new TakyaTelemetryStore(dir, config.telemetryMaxQueue);
    }

    private static void ensureInstallId(TakyaTelemetryStore store) {
        if (store.installId() == null || store.installId().isEmpty()) {
            store.saveMeta(randomId(), 1);
        }
    }

    private static String randomId() {
        byte[] bytes = new byte[16];
        new SecureRandom().nextBytes(bytes);
        return TakyaIntegrity.toHex(bytes);
    }

    private static void scheduleFlush(Context app, TakyaIntegrityConfig config, boolean immediate) {
        EXECUTOR.execute(
                () -> {
                    try {
                        if (!immediate) {
                            Thread.sleep(250);
                        }
                        int attempt = 0;
                        while (attempt < 3) {
                            if (flushOnce(app, config)) {
                                if (store(app, config).size() == 0) {
                                    return;
                                }
                            }
                            attempt++;
                            Thread.sleep(1000L << (attempt - 1));
                        }
                    } catch (Throwable ignored) {
                        // Retry on the next integrity check.
                    }
                });
    }

    private static boolean flushOnce(Context app, TakyaIntegrityConfig config) {
        synchronized (LOCK) {
            try {
                TakyaTelemetryStore store = store(app, config);
                List<TakyaTelemetryCodec.Event> events = store.peek(config.telemetryBatchSize);
                if (events.isEmpty()) {
                    return true;
                }
                ensureKey(config.telemetryAttestSigningKey);
                String publicKey = publicKeyBase64();
                if (publicKey == null || publicKey.isEmpty()) {
                    return false;
                }
                long seq = store.nextSeq();
                String nonce = randomId();
                String policy =
                        config.policy == null ? "report_only" : policyName(config.policy);
                String manufacturer = "";
                String model = "";
                if (config.telemetryIncludeDeviceModel) {
                    manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER;
                    model = Build.MODEL == null ? "" : Build.MODEL;
                }
                TakyaTelemetryCodec.Batch batch =
                        new TakyaTelemetryCodec.Batch(
                                store.installId(),
                                seq,
                                nonce,
                                System.currentTimeMillis() / 1000L,
                                appVersion(app),
                                appBuild(app),
                                TakyaTelemetryCodec.TAKYA_VERSION,
                                policy,
                                Build.VERSION.SDK_INT,
                                manufacturer,
                                model,
                                developerUserId,
                                events,
                                publicKey,
                                "",
                                attestationChain(config.telemetryAttestSigningKey),
                                cachedChallenge);
                byte[] signature = sign(TakyaTelemetryCodec.canonicalBytes(batch));
                if (signature == null) {
                    return false;
                }
                batch.signature = TakyaAttestationEncoding.base64(signature);
                String body = TakyaTelemetryCodec.toJson(batch);
                if (!post(config.telemetryEndpoint, body)) {
                    return false;
                }
                store.drop(events.size());
                store.saveMeta(store.installId(), seq + 1);
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        }
    }

    private static String policyName(TakyaIntegrityPolicy policy) {
        if (policy == TakyaIntegrityPolicy.FAIL_FAST) {
            return "fail_fast";
        }
        if (policy == TakyaIntegrityPolicy.CALLBACK) {
            return "callback";
        }
        return "report_only";
    }

    private static String appVersion(Context context) {
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            return info.versionName == null ? "" : info.versionName;
        } catch (Throwable ignored) {
            return "";
        }
    }

    @SuppressWarnings("deprecation")
    private static String appBuild(Context context) {
        try {
            PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            if (Build.VERSION.SDK_INT >= 28) {
                return Long.toString(info.getLongVersionCode());
            }
            return Integer.toString(info.versionCode);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static void ensureKey(boolean attest) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
        keyStore.load(null);
        if (keyStore.containsAlias(KEY_ALIAS)) {
            return;
        }
        if (attest && Build.VERSION.SDK_INT >= 24) {
            byte[] challenge = new byte[16];
            new SecureRandom().nextBytes(challenge);
            TakyaAttestationResult attested =
                    TakyaKeyAttestation.attest(
                            new TakyaAttestationOptions(KEY_ALIAS, challenge, true, true, null));
            if (attested.status == TakyaAttestationResult.Status.OK) {
                cachedChallenge = TakyaIntegrity.toHex(challenge);
                cacheChain(attested);
                return;
            }
        }
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec =
                new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .build();
        generator.initialize(spec);
        generator.generateKeyPair();
    }

    private static List<String> cachedChain = new ArrayList<String>();
    private static String cachedChallenge = "";

    private static void cacheChain(TakyaAttestationResult attested) {
        List<String> pem = new ArrayList<String>();
        if (attested != null && attested.certificateChainDer != null) {
            for (int i = 0; i < attested.certificateChainDer.size(); i++) {
                pem.add(TakyaAttestationEncoding.pemCertificate(attested.certificateChainDer.get(i)));
            }
        }
        cachedChain = pem;
    }

    private static List<String> attestationChain(boolean attest) {
        if (!attest) {
            return new ArrayList<String>();
        }
        if (!cachedChain.isEmpty()) {
            return new ArrayList<String>(cachedChain);
        }
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            Certificate[] chain = keyStore.getCertificateChain(KEY_ALIAS);
            List<String> pem = new ArrayList<String>();
            if (chain != null) {
                for (int i = 0; i < chain.length; i++) {
                    pem.add(TakyaAttestationEncoding.pemCertificate(chain[i].getEncoded()));
                }
            }
            cachedChain = pem;
            return new ArrayList<String>(pem);
        } catch (Throwable ignored) {
            return new ArrayList<String>();
        }
    }

    private static String publicKeyBase64() {
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            Certificate certificate = keyStore.getCertificate(KEY_ALIAS);
            if (certificate == null) {
                return "";
            }
            return TakyaAttestationEncoding.base64(certificate.getPublicKey().getEncoded());
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static byte[] sign(byte[] payload) {
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEYSTORE);
            keyStore.load(null);
            PrivateKey key = (PrivateKey) keyStore.getKey(KEY_ALIAS, null);
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(key);
            signer.update(payload);
            return signer.sign();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean post(String endpoint, String body) {
        HttpURLConnection connection = null;
        try {
            URL url = new URL(endpoint);
            if (!"https".equalsIgnoreCase(url.getProtocol())) {
                return false;
            }
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(3000);
            connection.setInstanceFollowRedirects(false);
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            byte[] bytes = body.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(bytes.length);
            OutputStream out = connection.getOutputStream();
            out.write(bytes);
            out.close();
            int code = connection.getResponseCode();
            drain(connection);
            return code >= 200 && code < 300;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static void drain(HttpURLConnection connection) {
        InputStream in = null;
        try {
            in = connection.getInputStream();
        } catch (Throwable ignored) {
            in = connection.getErrorStream();
        }
        if (in == null) {
            return;
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            int total = 0;
            while ((n = in.read(buf)) >= 0 && total < 8192) {
                out.write(buf, 0, n);
                total += n;
            }
        } catch (Throwable ignored) {
            // ignore
        } finally {
            try {
                in.close();
            } catch (Exception ignored) {
                // ignore
            }
        }
    }
}
