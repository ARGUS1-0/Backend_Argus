package org.acme.messaging;

/**
 * Nombres de los tópicos y headers del pipeline (ver contexto.md y docs/kafka-stix-contract.md).
 *
 * <pre>
 * nessus-raw-events -> enriched-vulns -> analyzed-risks -> notifications
 * </pre>
 *
 * Los tópicos se crean en {@code kafka-init} (docker-compose.messaging.yml); el broker no los autocrea.
 */
public final class KafkaTopics {
    /** Eventos STIX 2.1 del parser Nessus, firmados con HMAC-SHA3-256. */
    public static final String NESSUS_RAW_EVENTS = "nessus-raw-events";
    /** Mensajes de {@link #NESSUS_RAW_EVENTS} que no se pudieron procesar (firma inválida, JSON corrupto...). */
    public static final String NESSUS_RAW_EVENTS_DLQ = "nessus-raw-events-dlq";
    /** Hallazgos enriquecidos con CMDB iTop y EPSS. */
    public static final String ENRICHED_VULNS = "enriched-vulns";
    /** Salida del RiskEvaluator + agente Claude (prioridad, acción, justificación). */
    public static final String ANALYZED_RISKS = "analyzed-risks";
    /** Avisos para el custodio por Slack. */
    public static final String NOTIFICATIONS = "notifications";

    public static final String HEADER_CONTENT_TYPE = "content-type";
    public static final String HEADER_SCHEMA_VERSION = "argus-schema-version";
    public static final String HEADER_EVENT_TYPE = "argus-event-type";
    public static final String HEADER_STIX_VERSION = "stix-spec-version";
    public static final String HEADER_SOURCE = "argus-source";
    public static final String HEADER_SCAN_ID = "argus-scan-id";
    /** HMAC-SHA3-256 en hexadecimal (minúsculas) sobre los bytes exactos del value. */
    public static final String HEADER_SIGNATURE = "argus-signature";
    public static final String HEADER_SIGNATURE_ALG = "argus-signature-alg";

    private KafkaTopics() {
    }
}
