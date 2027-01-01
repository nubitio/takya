package io.nubit.takya.runtime;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Bounded on-disk queue of telemetry events. Host-testable: uses {@link File} only.
 */
final class TakyaTelemetryStore {
    private final File queueFile;
    private final File metaFile;
    private final int maxQueue;

    TakyaTelemetryStore(File directory, int maxQueue) {
        this.queueFile = new File(directory, "takya-telemetry.queue");
        this.metaFile = new File(directory, "takya-telemetry.meta");
        this.maxQueue = maxQueue < 8 ? 8 : Math.min(maxQueue, 256);
    }

    synchronized void enqueue(TakyaTelemetryCodec.Event event) {
        if (event == null) {
            return;
        }
        List<TakyaTelemetryCodec.Event> events = readAll();
        events.add(event);
        while (events.size() > maxQueue) {
            events.remove(0);
        }
        writeAll(events);
    }

    synchronized List<TakyaTelemetryCodec.Event> peek(int batchSize) {
        List<TakyaTelemetryCodec.Event> events = readAll();
        int n = batchSize < 1 ? 1 : batchSize;
        if (events.size() <= n) {
            return events;
        }
        return new ArrayList<TakyaTelemetryCodec.Event>(events.subList(0, n));
    }

    synchronized void drop(int count) {
        if (count <= 0) {
            return;
        }
        List<TakyaTelemetryCodec.Event> events = readAll();
        if (count >= events.size()) {
            writeAll(new ArrayList<TakyaTelemetryCodec.Event>());
            return;
        }
        writeAll(new ArrayList<TakyaTelemetryCodec.Event>(events.subList(count, events.size())));
    }

    synchronized int size() {
        return readAll().size();
    }

    synchronized String installId() {
        Meta meta = readMeta();
        return meta.installId;
    }

    synchronized long nextSeq() {
        return readMeta().seq;
    }

    synchronized void saveMeta(String installId, long seq) {
        writeMeta(new Meta(installId == null ? "" : installId, seq));
    }

    synchronized void rotateInstallId(String installId) {
        writeMeta(new Meta(installId == null ? "" : installId, 1));
    }

    private List<TakyaTelemetryCodec.Event> readAll() {
        List<TakyaTelemetryCodec.Event> events = new ArrayList<TakyaTelemetryCodec.Event>();
        if (!queueFile.isFile()) {
            return events;
        }
        BufferedReader reader = null;
        try {
            reader =
                    new BufferedReader(
                            new InputStreamReader(new FileInputStream(queueFile), StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                TakyaTelemetryCodec.Event event = TakyaTelemetryCodec.parseEventLine(line);
                if (event != null) {
                    events.add(event);
                }
            }
        } catch (Exception ignored) {
            return events;
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                    // ignore
                }
            }
        }
        return events;
    }

    private void writeAll(List<TakyaTelemetryCodec.Event> events) {
        FileOutputStream out = null;
        try {
            File parent = queueFile.getParentFile();
            if (parent != null) {
                parent.mkdirs();
            }
            out = new FileOutputStream(queueFile);
            OutputStreamWriter writer = new OutputStreamWriter(out, StandardCharsets.UTF_8);
            for (int i = 0; i < events.size(); i++) {
                writer.write(TakyaTelemetryCodec.eventLine(events.get(i)));
                writer.write('\n');
            }
            writer.flush();
        } catch (Exception ignored) {
            // Persistence must never crash the host app.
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

    private static final class Meta {
        final String installId;
        final long seq;

        Meta(String installId, long seq) {
            this.installId = installId;
            this.seq = seq;
        }
    }

    private Meta readMeta() {
        if (!metaFile.isFile()) {
            return new Meta("", 1);
        }
        BufferedReader reader = null;
        try {
            reader =
                    new BufferedReader(
                            new InputStreamReader(new FileInputStream(metaFile), StandardCharsets.UTF_8));
            String id = reader.readLine();
            String seqLine = reader.readLine();
            long seq = 1;
            if (seqLine != null) {
                try {
                    seq = Long.parseLong(seqLine.trim());
                } catch (NumberFormatException ignored) {
                    seq = 1;
                }
            }
            return new Meta(id == null ? "" : id.trim(), seq < 1 ? 1 : seq);
        } catch (Exception ignored) {
            return new Meta("", 1);
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                    // ignore
                }
            }
        }
    }

    private void writeMeta(Meta meta) {
        FileOutputStream out = null;
        try {
            File parent = metaFile.getParentFile();
            if (parent != null) {
                parent.mkdirs();
            }
            out = new FileOutputStream(metaFile);
            OutputStreamWriter writer = new OutputStreamWriter(out, StandardCharsets.UTF_8);
            writer.write(meta.installId);
            writer.write('\n');
            writer.write(Long.toString(meta.seq));
            writer.write('\n');
            writer.flush();
        } catch (Exception ignored) {
            // ignore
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
}
