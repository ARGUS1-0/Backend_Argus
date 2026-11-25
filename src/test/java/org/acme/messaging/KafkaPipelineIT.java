package org.acme.messaging;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.acme.domain.entity.Vulnerability;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Validación de punta a punta contra la infraestructura local real (no usa mocks ni Dev Services):
 * CSV Nessus -> REST -> parser STIX -> Kafka (nessus-raw-events, firmado) -> consumidor -> MySQL.
 *
 * <pre>
 * docker compose -f docker-compose.messaging.yml up -d kafka kafka-init mysql
 * ./mvnw verify -DskipITs=false
 * </pre>
 */
@QuarkusTest
class KafkaPipelineIT {
    private static final Duration TIMEOUT = Duration.ofSeconds(60);

    @ConfigProperty(name = "kafka.bootstrap.servers")
    String bootstrapServers;

    @Inject
    EntityManager entityManager;

    @Test
    void pipelineTopicsExistWithExpectedLayout() throws Exception {
        try (Admin admin = Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, bootstrapServers))) {
            Set<String> topics = admin.listTopics().names().get();
            for (String topic : List.of(KafkaTopics.NESSUS_RAW_EVENTS, KafkaTopics.NESSUS_RAW_EVENTS_DLQ,
                    KafkaTopics.ENRICHED_VULNS, KafkaTopics.ANALYZED_RISKS, KafkaTopics.NOTIFICATIONS)) {
                assertTrue(topics.contains(topic), "Falta el tópico " + topic + " (¿corrió kafka-init?)");
            }
            var raw = admin.describeTopics(List.of(KafkaTopics.NESSUS_RAW_EVENTS)).allTopicNames().get()
                    .get(KafkaTopics.NESSUS_RAW_EVENTS);
            assertEquals(3, raw.partitions().size());
        }
    }

    @Test
    void nessusCsvFlowsThroughKafkaIntoMysql() {
        Response response = given()
                .multiPart("file", new File("src/test/java/org/acme/resources/nessus_sample.csv"))
                .when().post("/api/v1/ingest/nessus")
                .then().statusCode(202).extract().response();
        String scanId = response.path("scan_id");
        int published = response.path("published");
        assertEquals(KafkaTopics.NESSUS_RAW_EVENTS, response.path("topic"));
        assertTrue(published > 0, "el CSV de prueba debe producir hallazgos Medium+");

        List<Vulnerability> stored = await(() -> inTx(() -> entityManager.createQuery(
                        "select v from Vulnerability v where v.lastScanId = :scan", Vulnerability.class)
                .setParameter("scan", scanId).getResultList()), rows -> rows.size() == published);

        for (Vulnerability vulnerability : stored) {
            assertTrue(vulnerability.findingKey.startsWith("nessus:"), vulnerability.findingKey);
            assertNotNull(vulnerability.title);
            JsonNode bundle = vulnerability.stixPayload;
            assertEquals("bundle", bundle.get("type").asText());
            boolean hasVulnerability = false;
            for (JsonNode object : bundle.get("objects")) {
                assertEquals("2.1", object.get("spec_version").asText());
                hasVulnerability |= "vulnerability".equals(object.get("type").asText());
            }
            assertTrue(hasVulnerability, "stix_payload debe contener el SDO vulnerability");
            assertNotNull(vulnerability.createdAt, "created_at lo asigna la aplicación");
            assertNotNull(vulnerability.scannerRisk);
            assertNotNull(vulnerability.technology);
        }

        // Lo que ve el dashboard: mismo contrato que Vulnerability del frontend.
        List<Map<String, Object>> dashboard = given().when().get("/api/v1/vulnerabilities")
                .then().statusCode(200).extract().jsonPath().getList("$");
        for (Vulnerability vulnerability : stored) {
            Map<String, Object> item = dashboard.stream()
                    .filter(row -> vulnerability.id.equals(row.get("id"))).findFirst()
                    .orElseThrow(() -> new AssertionError("GET no devuelve " + vulnerability.id));
            assertEquals("nessus", item.get("source"));
            assertTrue(Set.of("critical", "high", "medium", "low").contains(item.get("severity")), item.toString());
            assertTrue(Set.of("open", "in_progress", "resolved", "false_positive").contains(item.get("status")));
            assertTrue(((String) item.get("detectedAt")).matches("\\d{4}-\\d{2}-\\d{2}"));
            assertTrue(item.get("recommendations") instanceof List<?>);
            assertNotNull(item.get("technology"));
            assertNotNull(item.get("description"));
        }
        String id = stored.get(0).id;
        given().when().get("/api/v1/vulnerabilities/" + id).then().statusCode(200);
        given().when().get("/api/v1/vulnerabilities/does-not-exist").then().statusCode(404);
    }

    @Test
    void corsAllowsTheDashboardOrigin() {
        given().header("Origin", "http://localhost:3000")
                .header("Access-Control-Request-Method", "GET")
                .header("Access-Control-Request-Headers", "authorization")
                .when().options("/api/v1/vulnerabilities")
                .then().statusCode(200)
                .header("Access-Control-Allow-Origin", "http://localhost:3000");
    }

    @Test
    void forgedEventGoesToDlqAndIsNotStored() throws Exception {
        String key = "nessus:it-forged:" + UUID.randomUUID() + ":0";
        String payload = """
                {"schema_version":"1.0","event_type":"argus.vulnerability.ingested","event_id":"%s",
                 "ingested_at":"%s","finding":{"cvss_score":10.0},
                 "stix":{"type":"bundle","id":"bundle--%s","objects":[{"type":"vulnerability","name":"forged"}]}}
                """.formatted(UUID.randomUUID(), Instant.now(), UUID.randomUUID());

        ProducerRecord<String, byte[]> forged = new ProducerRecord<>(KafkaTopics.NESSUS_RAW_EVENTS, key,
                payload.getBytes(StandardCharsets.UTF_8));
        forged.headers().add(KafkaTopics.HEADER_SIGNATURE_ALG, EventSigner.ALGORITHM.getBytes(StandardCharsets.UTF_8));
        forged.headers().add(KafkaTopics.HEADER_SIGNATURE, "00".repeat(32).getBytes(StandardCharsets.UTF_8));
        try (KafkaProducer<String, byte[]> producer = new KafkaProducer<>(Map.of(
                ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, bootstrapServers,
                ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName(),
                ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, ByteArraySerializer.class.getName()))) {
            producer.send(forged).get();
        }

        try (KafkaConsumer<String, byte[]> dlq = new KafkaConsumer<>(Map.of(
                ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, bootstrapServers,
                ConsumerConfig.GROUP_ID_CONFIG, "argus-it-" + UUID.randomUUID(),
                ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest",
                ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName(),
                ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, ByteArrayDeserializer.class.getName()))) {
            dlq.subscribe(List.of(KafkaTopics.NESSUS_RAW_EVENTS_DLQ));
            ConsumerRecord<String, byte[]> dead = null;
            Instant deadline = Instant.now().plus(TIMEOUT);
            while (dead == null && Instant.now().isBefore(deadline)) {
                for (ConsumerRecord<String, byte[]> record : dlq.poll(Duration.ofMillis(500))) {
                    if (key.equals(record.key())) dead = record;
                }
            }
            assertNotNull(dead, "el evento con firma falsa debe terminar en " + KafkaTopics.NESSUS_RAW_EVENTS_DLQ);
            String reason = new String(dead.headers().lastHeader("dead-letter-reason").value(), StandardCharsets.UTF_8);
            assertTrue(reason.contains("signature"), reason);
        }

        long rows = inTx(() -> entityManager.createQuery(
                        "select count(v) from Vulnerability v where v.findingKey = :key", Long.class)
                .setParameter("key", key).getSingleResult());
        assertEquals(0, rows);
    }

    private static <T> T inTx(Supplier<T> query) {
        return QuarkusTransaction.requiringNew().call(query::get);
    }

    private static <T> T await(Supplier<T> supplier, java.util.function.Predicate<T> done) {
        Instant deadline = Instant.now().plus(TIMEOUT);
        T value = supplier.get();
        while (!done.test(value)) {
            if (Instant.now().isAfter(deadline)) fail("Timeout esperando el pipeline. Último valor: " + value);
            try {
                Thread.sleep(500);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                fail(ex);
            }
            value = supplier.get();
        }
        return value;
    }
}
