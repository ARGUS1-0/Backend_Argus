package org.acme.messaging;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.acme.domain.entity.Asset;
import org.acme.domain.event.IngestedFinding;
import org.acme.domain.event.VulnerabilityIngestEvent;
import org.acme.service.NessusFinding;
import org.acme.service.NessusParserService;
import org.acme.service.VulnerabilityEventFactory;
import org.acme.service.VulnerabilityStorageService;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.record.TimestampType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class NessusRawEventConsumerTest {
    private static final String KEY = "nessus:112134:10.128.0.5:8080";

    private final ObjectMapper mapper = new ObjectMapper();
    private final EventSigner signer = new EventSigner(NessusKafkaProducerTest.KEY);
    private NessusRawEventConsumer consumer;
    private VulnerabilityStorageService storage;
    private List<NessusFinding> findings;
    private VulnerabilityIngestEvent event;

    @BeforeEach
    void setUp() throws Exception {
        storage = mock(VulnerabilityStorageService.class);
        when(storage.store(any())).thenReturn(VulnerabilityStorageService.Outcome.CREATED);
        consumer = new NessusRawEventConsumer();
        consumer.signer = signer;
        consumer.objectMapper = mapper;
        consumer.storage = storage;
        consumer.initialBackoffMs = 0;

        findings = new NessusParserService().parse(Path.of("src/test/java/org/acme/resources/nessus_sample.csv"));
        event = new VulnerabilityEventFactory().create(findings.get(0), "scan-7", "nessus_sample.csv");
    }

    @Test
    void storesValidSignedEvent() throws Exception {
        consumer.consume(signed(KEY, mapper.writeValueAsBytes(event)));

        ArgumentCaptor<IngestedFinding> captor = ArgumentCaptor.forClass(IngestedFinding.class);
        verify(storage).store(captor.capture());
        IngestedFinding stored = captor.getValue();
        assertEquals(KEY, stored.findingKey());
        assertEquals(event.event_id, stored.eventId());
        assertEquals("scan-7", stored.scanId());
        assertEquals(Instant.parse(event.ingested_at), stored.ingestedAt());
        assertEquals(findings.get(0).cveId, stored.cveId());
        assertEquals(findings.get(0).stix.name, stored.title());
        assertEquals(0, findings.get(0).cvssScore.compareTo(stored.cvssScore()));
        assertEquals(findings.get(0).riskLevel.name(), stored.scannerRisk().name());
        assertEquals(findings.get(0).solution, stored.solution());
        assertEquals(8080, stored.port());
        assertNull(stored.assetId(), "NOT_CHECKED no enlaza activo");
        assertEquals("bundle", stored.stixBundle().get("type").asText());
        assertEquals(event.stix.objects.size(), stored.stixBundle().get("objects").size());
    }

    @Test
    void linksAssetOnlyWhenMatched() throws Exception {
        NessusFinding finding = findings.get(0);
        finding.asset = new Asset();
        finding.asset.id = 3;
        finding.asset.name = "Redis Sesiones – Transporte";
        finding.assetResolution = NessusFinding.AssetResolution.MATCHED;
        event = new VulnerabilityEventFactory().create(finding, "scan-7", "f.csv");

        assertEquals(3, consumer.decode(signed(KEY, mapper.writeValueAsBytes(event))).assetId());
    }

    @Test
    void derivesKeyWhenRecordHasNone() throws Exception {
        IngestedFinding decoded = consumer.decode(signed(null, mapper.writeValueAsBytes(event)));
        assertEquals("nessus:112134:10.128.0.5:8080", decoded.findingKey());
    }

    @Test
    void rejectsTamperedPayload() throws Exception {
        byte[] original = mapper.writeValueAsBytes(event);
        ConsumerRecord<String, byte[]> record = signed(KEY, original);
        ObjectNode tampered = (ObjectNode) mapper.readTree(original);
        tampered.with("finding").put("cvss_score", 0.0);
        ConsumerRecord<String, byte[]> forged = record(KEY, mapper.writeValueAsBytes(tampered), record.headers());

        assertInvalid(forged, "signature");
    }

    @Test
    void rejectsMissingSignatureAndUnknownAlgorithm() throws Exception {
        byte[] payload = mapper.writeValueAsBytes(event);
        assertInvalid(record(KEY, payload, new RecordHeaders()), "algorithm");

        RecordHeaders sha256 = new RecordHeaders();
        sha256.add(KafkaTopics.HEADER_SIGNATURE_ALG, "hmac-sha256".getBytes(StandardCharsets.UTF_8));
        sha256.add(KafkaTopics.HEADER_SIGNATURE, signer.sign(payload).getBytes(StandardCharsets.UTF_8));
        assertInvalid(record(KEY, payload, sha256), "algorithm");
    }

    @Test
    void rejectsUnsupportedSchemaVersion() throws Exception {
        ObjectNode json = mapper.valueToTree(event);
        json.put("schema_version", "2.0");
        assertInvalid(signed(KEY, mapper.writeValueAsBytes(json)), "schema_version");
    }

    @Test
    void rejectsBundleWithoutVulnerability() throws Exception {
        ObjectNode json = mapper.valueToTree(event);
        ArrayNode objects = (ArrayNode) json.at("/stix/objects");
        for (int i = objects.size() - 1; i >= 0; i--) {
            if ("vulnerability".equals(objects.get(i).get("type").asText())) objects.remove(i);
        }
        assertInvalid(signed(KEY, mapper.writeValueAsBytes(json)), "vulnerability");
    }

    @Test
    void rejectsNonJsonAndOutOfRangeCvss() throws Exception {
        assertInvalid(signed(KEY, "not json".getBytes(StandardCharsets.UTF_8)), "JSON");

        ObjectNode json = mapper.valueToTree(event);
        json.with("finding").put("cvss_score", new BigDecimal("42.0"));
        assertInvalid(signed(KEY, mapper.writeValueAsBytes(json)), "cvss_score");
    }

    @Test
    void retriesTransientStorageFailures() throws Exception {
        when(storage.store(any()))
                .thenThrow(new IllegalStateException("db down"))
                .thenThrow(new IllegalStateException("db down"))
                .thenReturn(VulnerabilityStorageService.Outcome.UPDATED);

        consumer.consume(signed(KEY, mapper.writeValueAsBytes(event)));
        verify(storage, times(3)).store(any());
    }

    @Test
    void givesUpAfterMaxAttemptsSoMessageGoesToDlq() throws Exception {
        when(storage.store(any())).thenThrow(new IllegalStateException("db down"));
        ConsumerRecord<String, byte[]> record = signed(KEY, mapper.writeValueAsBytes(event));

        assertThrows(IllegalStateException.class, () -> consumer.consume(record));
        verify(storage, times(NessusRawEventConsumer.MAX_ATTEMPTS)).store(any());
    }

    private void assertInvalid(ConsumerRecord<String, byte[]> record, String reason) {
        InvalidEventException ex = assertThrows(InvalidEventException.class, () -> consumer.consume(record));
        assertTrue(ex.getMessage().contains(reason), ex.getMessage());
        verifyNoInteractions(storage);
    }

    private ConsumerRecord<String, byte[]> signed(String key, byte[] payload) {
        RecordHeaders headers = new RecordHeaders();
        headers.add(KafkaTopics.HEADER_SIGNATURE_ALG, EventSigner.ALGORITHM.getBytes(StandardCharsets.UTF_8));
        headers.add(KafkaTopics.HEADER_SIGNATURE, signer.sign(payload).getBytes(StandardCharsets.UTF_8));
        return record(key, payload, headers);
    }

    private static ConsumerRecord<String, byte[]> record(String key, byte[] payload,
                                                         org.apache.kafka.common.header.Headers headers) {
        return new ConsumerRecord<>(KafkaTopics.NESSUS_RAW_EVENTS, 0, 0L, 0L, TimestampType.CREATE_TIME,
                -1, payload.length, key, payload, headers, Optional.empty());
    }
}
