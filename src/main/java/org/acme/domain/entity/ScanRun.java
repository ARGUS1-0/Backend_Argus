package org.acme.domain.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * Una ejecución de escaneo de Nessus lanzada por Argus (botón del dashboard o cron).
 *
 * <pre>
 * QUEUED ─launch─► RUNNING ─completed─► EXPORTING ─CSV listo─► COMPLETED (hallazgos publicados en Kafka)
 *    └──────────────────┴──────────────────┴─ error / cancelado / timeout ─► FAILED
 * </pre>
 * Se guarda en MySQL para que un reinicio del backend no pierda escaneos en curso.
 */
@Entity
@Table(name = "scan_runs", indexes = @Index(name = "ix_scan_runs_status", columnList = "status"))
public class ScanRun {
    public enum Trigger { MANUAL, SCHEDULED }
    public enum Status { QUEUED, RUNNING, EXPORTING, COMPLETED, FAILED }

    @Id
    @Column(length = 36, nullable = false)
    public String id;

    /** "trigger" es palabra reservada en MySQL. */
    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_type", nullable = false, length = 16)
    public Trigger trigger;

    /** Email del analista (botón) o "scheduler". */
    @Column(name = "requested_by", length = 255)
    public String requestedBy;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    public Status status = Status.QUEUED;

    @Column(name = "nessus_scan_id", nullable = false)
    public Long nessusScanId;

    /** UUID de la ejecución en Nessus (respuesta de /launch); identifica su history_id. */
    @Column(name = "nessus_scan_uuid", length = 64)
    public String nessusScanUuid;

    @Column(name = "nessus_history_id")
    public Long nessusHistoryId;

    @Column(name = "export_file_id", length = 64)
    public String exportFileId;

    /** Objetivos enviados como alt_targets (separados por coma) y de dónde salieron. */
    @Column(columnDefinition = "text")
    public String targets;

    @Column(name = "targets_source", length = 16)
    public String targetsSource;

    /** Hallazgos Medium+ publicados en Kafka al terminar. */
    public Integer published;

    /** scan_id de la ingesta (mismo valor que vulnerabilities.last_scan_id). */
    @Column(name = "ingest_scan_id", length = 36)
    public String ingestScanId;

    @Column(columnDefinition = "text")
    public String message;

    @Column(name = "created_at", nullable = false, updatable = false)
    public Instant createdAt;

    @Column(name = "finished_at")
    public Instant finishedAt;

    @PrePersist
    void assignDefaults() {
        if (id == null) id = UUID.randomUUID().toString();
        if (createdAt == null) createdAt = Instant.now();
    }

    public boolean isActive() {
        return status == Status.QUEUED || status == Status.RUNNING || status == Status.EXPORTING;
    }
}
