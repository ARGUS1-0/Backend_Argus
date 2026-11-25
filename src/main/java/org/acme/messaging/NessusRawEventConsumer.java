package org.acme.messaging;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.smallrye.common.annotation.Blocking;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.domain.event.IngestedFinding;
import org.acme.domain.event.VulnerabilityIngestEvent;
import org.acme.service.NessusFinding;
import org.acme.service.VulnerabilityStorageService;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.header.Headers;
import org.eclipse.microprofile.reactive.messaging.Incoming;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;

import static org.acme.messaging.KafkaTopics.*;

/**
 * Consume {@code nessus-raw-events} (consumer group {@code argus-storage}) y guarda cada hallazgo en MySQL.
 *
 * <ul>
 *   <li>Firma HMAC inválida, versión de esquema no soportada o JSON incompleto: {@link InvalidEventException},
 *       el mensaje va a {@code nessus-raw-events-dlq} sin reintentos.</li>
 *   <li>Errores de base de datos: se reintenta con backoff; si se agotan los intentos, también va a la DLQ
 *       (se puede re-publicar desde ahí cuando MySQL vuelva).</li>
 * </ul>
 */
@ApplicationScoped
public class NessusRawEventConsumer {
    private static final Logger LOG = Logger.getLogger(NessusRawEventConsumer.class);
    public static final String CHANNEL = "nessus-raw-events-in";
    static final int MAX_ATTEMPTS = 5;
    static final long INITIAL_BACKOFF_MS = 500;

    @Inject
    EventSigner signer;

    @Inject
    ObjectMapper objectMapper;

    @Inject
    VulnerabilityStorageService storage;

    /** Milisegundos de espera entre reintentos; reemplazable en pruebas. */
    long initialBackoffMs = INITIAL_BACKOFF_MS;

    @Incoming(CHANNEL)
    @Blocking
    public void consume(ConsumerRecord<String, byte[]> record) {
        IngestedFinding finding = decode(record);
        VulnerabilityStorageService.Outcome outcome = storeWithRetry(finding);
        LOG.debugf("%s %s (event %s, partition %d, offset %d)", outcome, finding.findingKey(),
                finding.eventId(), record.partition(), record.offset());
    }

    /** Verifica firma y contrato, y extrae lo que se persiste. */
    IngestedFinding decode(ConsumerRecord<String, byte[]> record) {
        byte[] payload = record.value();
        if (payload == null || payload.length == 0) throw new InvalidEventException("Empty payload");

        Headers headers = record.headers();
        String algorithm = header(headers, HEADER_SIGNATURE_ALG);
        if (!EventSigner.ALGORITHM.equals(algorithm)) {
            throw new InvalidEventException("Unsupported or missing signature algorithm: " + algorithm);
        }
        if (!signer.verify(payload, header(headers, HEADER_SIGNATURE))) {
            throw new InvalidEventException("Invalid HMAC-SHA3-256 signature");
        }

        JsonNode root;
        try {
            root = objectMapper.readTree(payload);
        } catch (IOException ex) {
            throw new InvalidEventException("Payload is not valid JSON", ex);
        }
        if (root == null || !root.isObject()) throw new InvalidEventException("Payload is not a JSON object");

        String schemaVersion = text(root, "schema_version");
        if (schemaVersion == null || !schemaVersion.startsWith("1.")) {
            throw new InvalidEventException("Unsupported schema_version: " + schemaVersion);
        }
        if (!VulnerabilityIngestEvent.EVENT_TYPE.equals(text(root, "event_type"))) {
            throw new InvalidEventException("Unexpected event_type: " + text(root, "event_type"));
        }
        String eventId = require(root, "event_id");
        Instant ingestedAt;
        try {
            ingestedAt = Instant.parse(require(root, "ingested_at"));
        } catch (DateTimeParseException ex) {
            throw new InvalidEventException("ingested_at is not an RFC 3339 timestamp", ex);
        }

        JsonNode stix = root.path("stix");
        if (!"bundle".equals(text(stix, "type")) || !stix.path("objects").isArray()) {
            throw new InvalidEventException("stix is not a STIX 2.1 bundle");
        }
        JsonNode vulnerability = null;
        for (JsonNode object : stix.get("objects")) {
            if ("vulnerability".equals(text(object, "type"))) {
                vulnerability = object;
                break;
            }
        }
        if (vulnerability == null) throw new InvalidEventException("STIX bundle has no vulnerability object");

        JsonNode finding = root.path("finding");
        String findingKey = record.key();
        if (findingKey == null || findingKey.isBlank()) {
            findingKey = "nessus:" + nullToEmpty(text(root.path("source"), "plugin_id")) + ":"
                    + nullToEmpty(text(finding, "host_ip")) + ":" + nullToEmpty(text(finding, "port"));
        }
        if (findingKey.length() > 255) throw new InvalidEventException("Record key longer than 255 characters");

        String title = text(vulnerability, "name");
        if (title == null) title = "Nessus plugin " + text(root.path("source"), "plugin_id");
        if (title.length() > 255) title = title.substring(0, 255);

        JsonNode asset = finding.path("asset");
        Integer assetId = "MATCHED".equals(text(asset, "resolution")) && asset.path("id").canConvertToInt()
                ? asset.get("id").asInt() : null;

        Integer port = finding.path("port").canConvertToInt() ? finding.get("port").asInt() : null;

        return new IngestedFinding(findingKey, eventId, text(root, "scan_id"), ingestedAt,
                text(finding, "cve_id"), title, cvss(finding),
                NessusFinding.scannerSeverity(NessusFinding.Risk.parse(text(finding, "risk"))),
                text(finding, "solution"), port, assetId, stix);
    }

    VulnerabilityStorageService.Outcome storeWithRetry(IngestedFinding finding) {
        long backoff = initialBackoffMs;
        for (int attempt = 1; ; attempt++) {
            try {
                return storage.store(finding);
            } catch (InvalidEventException ex) {
                throw ex;
            } catch (RuntimeException ex) {
                if (attempt >= MAX_ATTEMPTS) {
                    LOG.errorf(ex, "Could not store %s after %d attempts; sending to DLQ", finding.findingKey(), attempt);
                    throw ex;
                }
                LOG.warnf("Storing %s failed (attempt %d/%d), retrying in %d ms: %s",
                        finding.findingKey(), attempt, MAX_ATTEMPTS, backoff, ex.getMessage());
                sleep(backoff);
                backoff = Math.min(backoff * 2, 10_000);
            }
        }
    }

    private static BigDecimal cvss(JsonNode finding) {
        JsonNode score = finding.path("cvss_score");
        if (!score.isNumber()) return null;
        BigDecimal value = score.decimalValue();
        if (value.signum() < 0 || value.compareTo(BigDecimal.TEN) > 0) {
            throw new InvalidEventException("cvss_score out of range: " + value);
        }
        return value;
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting to retry", ex);
        }
    }

    private static String header(Headers headers, String name) {
        Header header = headers == null ? null : headers.lastHeader(name);
        return header == null || header.value() == null ? null : new String(header.value(), StandardCharsets.UTF_8);
    }

    private static String require(JsonNode node, String field) {
        String value = text(node, field);
        if (value == null) throw new InvalidEventException("Missing field: " + field);
        return value;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        if (value == null || value.isNull() || value.isContainerNode()) return null;
        String text = value.asText();
        return text.isBlank() ? null : text;
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
