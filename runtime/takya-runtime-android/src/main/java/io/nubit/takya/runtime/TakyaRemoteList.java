package io.nubit.takya.runtime;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * The last copy of a list that the host publishes at an HTTPS address, kept in memory and in a
 * file of the app, and refreshed on a thread of its own.
 *
 * <p>{@link #lastKnown} never opens a connection on the calling thread. {@code
 * TakyaIntegrity.check} is usually called from the main thread, where Android refuses network
 * access: fetching there meant that the remote list was never used, and anywhere else it made
 * the check wait for the network. The price is that the first check of a fresh install sees
 * only the list packaged in the APK; the remote one joins from the next check on, and from the
 * first check of later launches.
 */
final class TakyaRemoteList {
    interface Fetcher {
        /** The body at {@code url}, or {@code null} when it could not be fetched. */
        String fetch(String url);
    }

    /** A copy older than this is refreshed; it is still used while the refresh runs. */
    static final long MAX_AGE_MS = 6L * 60L * 60L * 1000L;

    /** After a fetch, successful or not, the next one waits at least this long. */
    static final long RETRY_MS = 60L * 1000L;

    static final int MAX_BYTES = 256_000;

    private static final Object LOCK = new Object();
    private static String url;
    private static String body;
    private static long fetchedAt;
    private static long attemptedAt;
    private static boolean attempted;
    private static Thread refresh;

    private TakyaRemoteList() {}

    /**
     * The last list fetched from {@code listUrl}, or {@code null} when there is none yet. Starts
     * a refresh in the background when the copy is missing or old.
     */
    static String lastKnown(
            final String listUrl, final File cacheFile, final long nowMs, final Fetcher fetcher) {
        synchronized (LOCK) {
            if (!listUrl.equals(url)) {
                url = listUrl;
                body = read(cacheFile);
                fetchedAt = body == null ? 0L : cacheFile.lastModified();
                attempted = false;
            }
            boolean stale = body == null || nowMs < fetchedAt || nowMs - fetchedAt > MAX_AGE_MS;
            boolean mayTry = !attempted || nowMs < attemptedAt || nowMs - attemptedAt >= RETRY_MS;
            if (stale && mayTry && (refresh == null || !refresh.isAlive())) {
                attempted = true;
                attemptedAt = nowMs;
                Thread worker =
                        new Thread(
                                new Runnable() {
                                    @Override
                                    public void run() {
                                        refresh(listUrl, cacheFile, nowMs, fetcher);
                                    }
                                },
                                "takya-remote-list");
                worker.setDaemon(true);
                refresh = worker;
                worker.start();
            }
            return body;
        }
    }

    private static void refresh(String listUrl, File cacheFile, long nowMs, Fetcher fetcher) {
        String fetched;
        try {
            fetched = fetcher.fetch(listUrl);
        } catch (Throwable ignored) {
            return;
        }
        if (fetched == null || fetched.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            return;
        }
        write(cacheFile, fetched);
        synchronized (LOCK) {
            if (listUrl.equals(url)) {
                body = fetched;
                fetchedAt = nowMs;
            }
        }
    }

    private static String read(File file) {
        if (file == null || !file.isFile() || file.length() > MAX_BYTES) {
            return null;
        }
        FileInputStream in = null;
        try {
            in = new FileInputStream(file);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Exception ignored) {
                    // ignore
                }
            }
        }
    }

    /** Through a temporary file, so that a process killed half-way leaves the old copy. */
    private static void write(File file, String text) {
        if (file == null) {
            return;
        }
        File temp = new File(file.getPath() + ".tmp");
        FileOutputStream out = null;
        try {
            File dir = file.getParentFile();
            if (dir != null) {
                dir.mkdirs();
            }
            out = new FileOutputStream(temp);
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.close();
            out = null;
            if (!temp.renameTo(file)) {
                temp.delete();
            }
        } catch (Exception e) {
            temp.delete();
        } finally {
            if (out != null) {
                try {
                    out.close();
                } catch (Exception ignored) {
                    // ignore
                }
            }
        }
    }

    /** For the host check: waits for the refresh that {@link #lastKnown} started, if any. */
    static void awaitRefresh(long timeoutMs) throws InterruptedException {
        Thread worker;
        synchronized (LOCK) {
            worker = refresh;
        }
        if (worker != null) {
            worker.join(timeoutMs);
        }
    }

    /** For the host check: what a new process starts with. */
    static void forget() {
        synchronized (LOCK) {
            url = null;
            body = null;
            fetchedAt = 0L;
            attempted = false;
            refresh = null;
        }
    }
}
