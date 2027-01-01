package io.nubit.takya.runtime;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Host-testable telemetry encoding: event mapping, sampling, canonical bytes for
 * signatures, and a compact JSON batch. Free of Android APIs.
 */
final class TakyaTelemetryCodec {
    static final String SCHEMA = "takya-telemetry/v1";
    static final String TAKYA_VERSION = "1.1.0";

    static final class Event {
        final String type;
        final String detail;
        final int bits;
        final long timestamp;

        Event(String type, String detail, int bits, long timestamp) {
            this.type = type == null ? "" : type;
            this.detail = detail == null ? "" : detail;
            this.bits = bits;
            this.timestamp = timestamp;
        }
    }

    static final class Batch {
        final String installId;
        final long seq;
        final String nonce;
        final long timestamp;
        final String appVersion;
        final String appBuild;
        final String takyaVersion;
        final String policy;
        final int sdkInt;
        final String manufacturer;
        final String model;
        final String userId;
        final List<Event> events;
        final String publicKey;
        String signature;
        final List<String> attestationChain;
        final String attestationChallenge;

        Batch(
                String installId,
                long seq,
                String nonce,
                long timestamp,
                String appVersion,
                String appBuild,
                String takyaVersion,
                String policy,
                int sdkInt,
                String manufacturer,
                String model,
                String userId,
                List<Event> events,
                String publicKey,
                String signature,
                List<String> attestationChain) {
            this(
                    installId,
                    seq,
                    nonce,
                    timestamp,
                    appVersion,
                    appBuild,
                    takyaVersion,
                    policy,
                    sdkInt,
                    manufacturer,
                    model,
                    userId,
                    events,
                    publicKey,
                    signature,
                    attestationChain,
                    "");
        }

        Batch(
                String installId,
                long seq,
                String nonce,
                long timestamp,
                String appVersion,
                String appBuild,
                String takyaVersion,
                String policy,
                int sdkInt,
                String manufacturer,
                String model,
                String userId,
                List<Event> events,
                String publicKey,
                String signature,
                List<String> attestationChain,
                String attestationChallenge) {
            this.installId = nz(installId);
            this.seq = seq;
            this.nonce = nz(nonce);
            this.timestamp = timestamp;
            this.appVersion = nz(appVersion);
            this.appBuild = nz(appBuild);
            this.takyaVersion = nz(takyaVersion);
            this.policy = nz(policy);
            this.sdkInt = sdkInt;
            this.manufacturer = nz(manufacturer);
            this.model = nz(model);
            this.userId = nz(userId);
            this.events = events == null ? new ArrayList<Event>() : events;
            this.publicKey = nz(publicKey);
            this.signature = nz(signature);
            this.attestationChain =
                    attestationChain == null ? new ArrayList<String>() : attestationChain;
            this.attestationChallenge = nz(attestationChallenge);
        }
    }

    private TakyaTelemetryCodec() {}

    static boolean httpsEndpoint(String endpoint) {
        return endpoint != null && endpoint.startsWith("https://") && endpoint.length() > 8;
    }

    static boolean sampled(String installId, String type, long seq, int samplingPercent) {
        int sampling = samplingPercent;
        if (sampling >= 100) {
            return true;
        }
        if (sampling <= 0) {
            return false;
        }
        int hash = 0;
        String material = nz(installId) + "|" + nz(type) + "|" + seq;
        for (int i = 0; i < material.length(); i++) {
            hash = 31 * hash + material.charAt(i);
        }
        int bucket = (hash & 0x7fffffff) % 100;
        return bucket < sampling;
    }

    static List<Event> eventsFromResult(TakyaIntegrityResult result, long timestamp) {
        List<Event> events = new ArrayList<Event>();
        if (result == null) {
            return events;
        }
        if (!result.signatureMatches) {
            events.add(new Event("SIGNATURE_MISMATCH", firstFinding(result, "certificate"), 0, timestamp));
        }
        if (!result.dexMatches) {
            events.add(new Event("DEX_TAMPER", firstFinding(result, "DEX"), 0, timestamp));
        }
        if (result.debuggable || result.debuggerAttached) {
            String detail = result.debuggable ? "flag_debuggable" : "";
            if (result.debuggerAttached) {
                detail = detail.isEmpty() ? "debugger_attached" : detail + ",debugger_attached";
            }
            events.add(new Event("DEBUG_DETECTED", detail, 0, timestamp));
        }
        if (result.nativeTracerDetected || result.suspiciousMapsDetected) {
            String detail = result.nativeTracerDetected ? "tracer" : "";
            if (result.suspiciousMapsDetected) {
                detail = detail.isEmpty() ? "maps" : detail + ",maps";
            }
            events.add(new Event("TAMPER_DETECTED", detail, 0, timestamp));
        }
        if (result.rootDetected) {
            events.add(new Event("ROOT_DETECTED", detailFor(result, "ROOT_DETECTED"), result.rootSignals, timestamp));
        }
        if (result.hookingDetected) {
            events.add(
                    new Event(
                            "HOOKING_DETECTED",
                            detailFor(result, "HOOKING_DETECTED"),
                            result.hookingSignals,
                            timestamp));
        }
        if (result.emulatorDetected) {
            events.add(
                    new Event(
                            "EMULATOR_DETECTED",
                            detailFor(result, "EMULATOR_DETECTED"),
                            result.emulatorSignals,
                            timestamp));
        }
        if (result.overlayDetected) {
            events.add(
                    new Event(
                            "OVERLAY_DETECTED",
                            detailFor(result, "OVERLAY_DETECTED"),
                            result.overlaySignals,
                            timestamp));
        }
        if (result.accessibilityDetected) {
            events.add(
                    new Event(
                            "ACCESSIBILITY_DETECTED",
                            detailFor(result, "ACCESSIBILITY_DETECTED"),
                            result.accessibilitySignals,
                            timestamp));
        }
        if (result.screenCaptureDetected) {
            events.add(
                    new Event(
                            "SCREEN_CAPTURE_DETECTED",
                            detailFor(result, "SCREEN_CAPTURE_DETECTED"),
                            result.screenCaptureSignals,
                            timestamp));
        }
        if (result.appCloneDetected) {
            events.add(
                    new Event(
                            "APP_CLONE_DETECTED",
                            detailFor(result, "APP_CLONE_DETECTED"),
                            result.appCloneSignals,
                            timestamp));
        }
        if (result.developerOptionsDetected) {
            events.add(
                    new Event(
                            "DEVELOPER_OPTIONS_DETECTED",
                            detailFor(result, "DEVELOPER_OPTIONS_DETECTED"),
                            result.developerOptionsSignals,
                            timestamp));
        }
        if (result.vpnDetected) {
            events.add(new Event("VPN_DETECTED", detailFor(result, "VPN_DETECTED"), result.vpnSignals, timestamp));
        }
        if (result.rootHidingDetected) {
            events.add(
                    new Event(
                            "ROOT_HIDING_DETECTED",
                            detailFor(result, "ROOT_HIDING_DETECTED"),
                            result.rootHidingSignals,
                            timestamp));
        }
        if (result.malwareDetected) {
            events.add(
                    new Event(
                            "MALWARE_DETECTED",
                            detailFor(result, "MALWARE_DETECTED"),
                            result.malwareSignals,
                            timestamp));
        }
        if (!result.valid && events.isEmpty()) {
            events.add(new Event("INTEGRITY_FAILURE", joinFindings(result), 0, timestamp));
        }
        return events;
    }

    static byte[] canonicalBytes(Batch batch) {
        StringBuilder sb = new StringBuilder();
        sb.append(SCHEMA).append('\n');
        sb.append(batch.installId).append('\n');
        sb.append(batch.seq).append('\n');
        sb.append(batch.nonce).append('\n');
        sb.append(batch.timestamp).append('\n');
        sb.append(batch.appVersion).append('\n');
        sb.append(batch.appBuild).append('\n');
        sb.append(batch.takyaVersion).append('\n');
        sb.append(batch.policy).append('\n');
        sb.append(batch.sdkInt).append('\n');
        sb.append(batch.manufacturer).append('\n');
        sb.append(batch.model).append('\n');
        sb.append(batch.userId).append('\n');
        sb.append(batch.events.size()).append('\n');
        for (int i = 0; i < batch.events.size(); i++) {
            Event event = batch.events.get(i);
            sb.append(event.type)
                    .append('\t')
                    .append(event.detail)
                    .append('\t')
                    .append(event.bits)
                    .append('\t')
                    .append(event.timestamp)
                    .append('\n');
        }
        sb.append(batch.publicKey).append('\n');
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    static String toJson(Batch batch) {
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        field(sb, "schema", SCHEMA, true);
        field(sb, "installId", batch.installId, false);
        sb.append(",\"seq\":").append(batch.seq);
        field(sb, "nonce", batch.nonce, false);
        sb.append(",\"timestamp\":").append(batch.timestamp);
        field(sb, "appVersion", batch.appVersion, false);
        field(sb, "appBuild", batch.appBuild, false);
        field(sb, "takyaVersion", batch.takyaVersion, false);
        field(sb, "policy", batch.policy, false);
        sb.append(",\"sdkInt\":").append(batch.sdkInt);
        field(sb, "manufacturer", batch.manufacturer, false);
        field(sb, "model", batch.model, false);
        field(sb, "userId", batch.userId, false);
        sb.append(",\"events\":[");
        for (int i = 0; i < batch.events.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            Event event = batch.events.get(i);
            sb.append('{');
            field(sb, "type", event.type, true);
            field(sb, "detail", event.detail, false);
            sb.append(",\"bits\":").append(event.bits);
            sb.append(",\"timestamp\":").append(event.timestamp);
            sb.append('}');
        }
        sb.append(']');
        field(sb, "publicKey", batch.publicKey, false);
        field(sb, "signature", batch.signature, false);
        sb.append(",\"attestationChain\":[");
        for (int i = 0; i < batch.attestationChain.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(escape(batch.attestationChain.get(i))).append('"');
        }
        sb.append(']');
        field(sb, "attestationChallenge", batch.attestationChallenge, false);
        sb.append('}');
        return sb.toString();
    }

    static String eventLine(Event event) {
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        field(sb, "type", event.type, true);
        field(sb, "detail", event.detail, false);
        sb.append(",\"bits\":").append(event.bits);
        sb.append(",\"timestamp\":").append(event.timestamp);
        sb.append('}');
        return sb.toString();
    }

    static Event parseEventLine(String line) {
        if (line == null || line.isEmpty()) {
            return null;
        }
        String type = jsonString(line, "type");
        if (type == null || type.isEmpty()) {
            return null;
        }
        String detail = jsonString(line, "detail");
        int bits = jsonInt(line, "bits");
        long ts = jsonLong(line, "timestamp");
        return new Event(type, detail == null ? "" : detail, bits, ts);
    }

    private static void field(StringBuilder sb, String name, String value, boolean first) {
        if (!first) {
            sb.append(',');
        }
        sb.append('"').append(name).append("\":\"").append(escape(value)).append('"');
    }

    static String escape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '\\':
                    sb.append("\\\\");
                    break;
                case '"':
                    sb.append("\\\"");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    sb.append(ch);
            }
        }
        return sb.toString();
    }

    private static String jsonString(String json, String key) {
        String needle = "\"" + key + "\":\"";
        int start = json.indexOf(needle);
        if (start < 0) {
            return null;
        }
        start += needle.length();
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < json.length(); i++) {
            char ch = json.charAt(i);
            if (ch == '\\' && i + 1 < json.length()) {
                sb.append(json.charAt(i + 1));
                i++;
                continue;
            }
            if (ch == '"') {
                break;
            }
            sb.append(ch);
        }
        return sb.toString();
    }

    private static int jsonInt(String json, String key) {
        return (int) jsonLong(json, key);
    }

    private static long jsonLong(String json, String key) {
        String needle = "\"" + key + "\":";
        int start = json.indexOf(needle);
        if (start < 0) {
            return 0;
        }
        start += needle.length();
        int end = start;
        if (end < json.length() && json.charAt(end) == '-') {
            end++;
        }
        while (end < json.length() && json.charAt(end) >= '0' && json.charAt(end) <= '9') {
            end++;
        }
        if (end == start) {
            return 0;
        }
        try {
            return Long.parseLong(json.substring(start, end));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String detailFor(TakyaIntegrityResult result, String code) {
        if (result.findings == null) {
            return "";
        }
        for (int i = 0; i < result.findings.size(); i++) {
            String finding = result.findings.get(i);
            if (finding != null && finding.startsWith(code)) {
                int detail = finding.indexOf("detail=");
                if (detail >= 0) {
                    return finding.substring(detail + 7);
                }
                return finding;
            }
        }
        return "";
    }

    private static String firstFinding(TakyaIntegrityResult result, String token) {
        if (result.findings == null) {
            return "";
        }
        for (int i = 0; i < result.findings.size(); i++) {
            String finding = result.findings.get(i);
            if (finding != null && finding.toLowerCase().contains(token.toLowerCase())) {
                return finding;
            }
        }
        return "";
    }

    private static String joinFindings(TakyaIntegrityResult result) {
        if (result.findings == null || result.findings.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < result.findings.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(result.findings.get(i));
        }
        return sb.toString();
    }

    private static String nz(String value) {
        return value == null ? "" : value;
    }
}
