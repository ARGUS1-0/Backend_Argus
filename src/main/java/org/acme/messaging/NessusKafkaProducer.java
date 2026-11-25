package org.acme.messaging;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.smallrye.reactive.messaging.MutinyEmitter;
import io.smallrye.reactive.messaging.annotations.OnOverflow;
import io.smallrye.reactive.messaging.kafka.api.OutgoingKafkaRecordMetadata;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.domain.event.VulnerabilityIngestEvent;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.eclipse.microprofile.reactive.messaging.Channel;
import org.eclipse.microprofile.reactive.messaging.Message;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;

import static org.acme.messaging.KafkaTopics.*;

/**
 * Publica los eventos de vulnerabilidad (bundle STIX 2.1 + contexto del escaneo) en {@code nessus-raw-events}.
 *
 * <p>El JSON se serializa aquí, no en Kafka, para firmar con HMAC-SHA3-256 exactamente los bytes que viajan.
 * Los metadatos de ruteo se repiten en headers para que los consumidores filtren sin deserializar.
 */
@ApplicationScoped
public class NessusKafkaProducer {
    public static final String CHANNEL = "nessus-raw-events-out";

    @Inject
    @Channel(CHANNEL)
    @OnOverflow(value = OnOverflow.Strategy.BUFFER, bufferSize = 256)
    MutinyEmitter<byte[]> emitter;

    @Inject
    ObjectMapper objectMapper;

    @Inject
    EventSigner signer;

    /** Completa cuando el broker confirma el registro (acks=all); falla si el envío es rechazado. */
    public CompletionStage<Void> publish(String key, VulnerabilityIngestEvent event) {
        if (event == null || event.stix == null) {
            throw new IllegalArgumentException("Event with a STIX bundle must not be null");
        }
        byte[] payload;
        try {
            payload = objectMapper.writeValueAsBytes(event);
        } catch (JsonProcessingException ex) {
            return CompletableFuture.failedFuture(ex);
        }
        String messageKey = (key == null || key.isBlank()) ? event.event_id : key;

        RecordHeaders headers = new RecordHeaders();
        header(headers, HEADER_CONTENT_TYPE, "application/json");
        header(headers, HEADER_SCHEMA_VERSION, event.schema_version);
        header(headers, HEADER_EVENT_TYPE, event.event_type);
        header(headers, HEADER_STIX_VERSION, "2.1");
        header(headers, HEADER_SOURCE, event.source == null ? null : event.source.scanner);
        header(headers, HEADER_SCAN_ID, event.scan_id);
        header(headers, HEADER_SIGNATURE_ALG, EventSigner.ALGORITHM);
        header(headers, HEADER_SIGNATURE, signer.sign(payload));

        OutgoingKafkaRecordMetadata<String> metadata = OutgoingKafkaRecordMetadata.<String>builder()
                .withKey(messageKey)
                .withHeaders(headers)
                .build();

        return emitter.sendMessage(Message.of(payload).addMetadata(metadata)).subscribeAsCompletionStage();
    }

    private static void header(RecordHeaders headers, String name, String value) {
        if (value != null) headers.add(name, value.getBytes(StandardCharsets.UTF_8));
    }
}
