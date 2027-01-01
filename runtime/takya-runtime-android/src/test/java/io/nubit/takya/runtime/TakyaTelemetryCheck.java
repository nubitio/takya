package io.nubit.takya.runtime;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Host JVM check of telemetry pin decoding, queue bounds, batching and serialization. */
public final class TakyaTelemetryCheck {
    public static void main(String[] args) throws Exception {
        require(!TakyaTelemetryCodec.httpsEndpoint("http://example/v1"), "http rejected");
        require(TakyaTelemetryCodec.httpsEndpoint("https://collector.example/v1/events"), "https accepted");
        require(TakyaTelemetryCodec.sampled("id", "ROOT_DETECTED", 1, 100), "sampling 100 keeps");
        require(!TakyaTelemetryCodec.sampled("id", "ROOT_DETECTED", 1, 0), "sampling 0 drops");

        TakyaIntegrityResult rooted =
                new TakyaIntegrityResult(
                        false,
                        true,
                        true,
                        false,
                        false,
                        false,
                        false,
                        true,
                        true,
                        false,
                        false,
                        1,
                        0,
                        0,
                        findings("ROOT_DETECTED bits=0x1 signals=su_path detail=su_path:/sbin/su"));
        List<TakyaTelemetryCodec.Event> events = TakyaTelemetryCodec.eventsFromResult(rooted, 10);
        require(events.size() == 1, "one root event");
        require("ROOT_DETECTED".equals(events.get(0).type), "root type");
        require(events.get(0).detail.contains("su_path"), "root detail");

        File dir = new File(System.getProperty("java.io.tmpdir"), "takya-telemetry-check-" + System.nanoTime());
        require(dir.mkdirs(), "temp dir");
        TakyaTelemetryStore store = new TakyaTelemetryStore(dir, 8);
        store.saveMeta("install-a", 1);
        for (int i = 0; i < 10; i++) {
            store.enqueue(new TakyaTelemetryCodec.Event("VPN_DETECTED", "n" + i, 1, i));
        }
        require(store.size() == 8, "queue is bounded");
        List<TakyaTelemetryCodec.Event> batch = store.peek(4);
        require(batch.size() == 4, "batch size");
        require("n2".equals(batch.get(0).detail), "oldest events dropped first");
        store.drop(4);
        require(store.size() == 4, "drop removes the batch");
        store.rotateInstallId("install-b");
        require("install-b".equals(store.installId()), "install id rotates");
        require(store.nextSeq() == 1, "sequence restarts");

        List<TakyaTelemetryCodec.Event> payload = new ArrayList<TakyaTelemetryCodec.Event>();
        payload.add(new TakyaTelemetryCodec.Event("ROOT_DETECTED", "su_path", 1, 99));
        TakyaTelemetryCodec.Batch signed =
                new TakyaTelemetryCodec.Batch(
                        "install-b",
                        1,
                        "nonce",
                        100,
                        "1.0",
                        "2",
                        TakyaTelemetryCodec.TAKYA_VERSION,
                        "report_only",
                        34,
                        "",
                        "",
                        "",
                        payload,
                        "cHVibGlj",
                        "c2ln",
                        new ArrayList<String>());
        String json = TakyaTelemetryCodec.toJson(signed);
        require(json.contains("\"schema\":\"takya-telemetry/v1\""), "schema");
        require(json.contains("\"type\":\"ROOT_DETECTED\""), "event type in json");
        require(!json.contains("imei") && !json.contains("androidId"), "no device identifiers");
        byte[] canonical = TakyaTelemetryCodec.canonicalBytes(signed);
        String canonicalText = new String(canonical, StandardCharsets.UTF_8);
        require(canonicalText.startsWith("takya-telemetry/v1\ninstall-b\n1\n"), "canonical prefix");

        byte[] pin = telemetryPin();
        TakyaIntegrityConfig config = TakyaIntegrityConfig.parse(pin);
        require(config != null, "telemetry pin parses");
        require(config.telemetryEnabled, "telemetry enabled");
        require(
                "https://collector.example/v1/events".equals(config.telemetryEndpoint),
                "endpoint pinned");
        require(config.telemetrySampling == 50, "sampling pinned");
        require(config.telemetryBatchSize == 4, "batch pinned");
        require(!config.checkRoot, "telemetry pin leaves unrelated checks off");

        byte[] legacy = new byte[38];
        legacy[0] = 'T';
        legacy[1] = 'K';
        legacy[2] = 'I';
        legacy[3] = '1';
        legacy[4] = 0;
        legacy[5] = 0x0f;
        TakyaIntegrityConfig old = TakyaIntegrityConfig.parse(legacy);
        require(old != null && !old.telemetryEnabled, "legacy pin stays decodable");

        System.out.println("TakyaTelemetryCheck OK");
    }

    private static byte[] telemetryPin() {
        byte[] endpoint = "https://collector.example/v1/events".getBytes(StandardCharsets.UTF_8);
        // 38-byte TKI1 + 4-byte empty extension header + TKT1 payload, padded even.
        int ext = 42;
        int tkt = 12 + endpoint.length;
        int len = ext + tkt;
        if ((len & 1) != 0) {
            len++;
        }
        byte[] blob = new byte[len];
        blob[0] = 'T';
        blob[1] = 'K';
        blob[2] = 'I';
        blob[3] = '1';
        blob[4] = 0;
        blob[5] = 0x0f;
        blob[38] = 0;
        blob[39] = 0;
        blob[40] = 0;
        blob[41] = 0;
        int c = 42;
        blob[c] = 'T';
        blob[c + 1] = 'K';
        blob[c + 2] = 'T';
        blob[c + 3] = '1';
        blob[c + 4] = 1; // enabled
        blob[c + 5] = 50;
        blob[c + 6] = 4;
        blob[c + 7] = 0;
        blob[c + 8] = 32;
        blob[c + 9] = 0;
        blob[c + 10] = (byte) (endpoint.length & 0xff);
        blob[c + 11] = (byte) ((endpoint.length >> 8) & 0xff);
        System.arraycopy(endpoint, 0, blob, c + 12, endpoint.length);
        return blob;
    }

    private static List<String> findings(String finding) {
        List<String> list = new ArrayList<String>();
        list.add(finding);
        return list;
    }

    private static void require(boolean condition, String what) {
        if (!condition) {
            throw new AssertionError(what);
        }
    }
}
