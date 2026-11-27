package org.acme.domain.entity;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

/**
 * Una descarga de la API de inteligencia de amenazas de Lyft. Solo se registra cuando {@code feed_built_at} cambió
 * (las revisiones de /health sin cambios no dejan fila). Si una descarga falla, la última copia buena sigue en
 * {@code ti_decisions} y {@code ti_components}.
 *
 * <p>{@code feed_built_at} es cuándo se construyeron los archivos, no qué tan recientes son los CVE: eso lo dicen
 * {@link #newestPublished} y {@link #epssScoreDate}.</p>
 */
@Entity
@Table(name = "ti_sync_runs", indexes = @Index(name = "ix_ti_sync_runs_started", columnList = "started_at"))
public class TiSyncRun {
    public enum Status { SUCCESS, FAILED }

    @Id
    @Column(length = 36, nullable = false)
    public String id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    public Status status;

    /** "scheduler" o el email de quien pidió la sincronización. */
    @Column(name = "requested_by", length = 255)
    public String requestedBy;

    @Column(name = "started_at", nullable = false)
    public Instant startedAt;

    @Column(name = "finished_at")
    public Instant finishedAt;

    @Column(name = "feed_built_at", length = 40)
    public String feedBuiltAt;

    @Column(name = "epss_score_date", length = 16)
    public String epssScoreDate;

    /** Fecha del CVE publicado más reciente (summary.published_range[1]). */
    @Column(name = "newest_published", length = 16)
    public String newestPublished;

    public Integer decisions;

    @Column(name = "distinct_cves")
    public Integer distinctCves;

    public Integer components;

    public Integer articles;

    @Column(length = 1000)
    public String error;

    /** Respuesta de /summary (solo en SUCCESS). */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "summary_json", columnDefinition = "json")
    public JsonNode summaryJson;

    /** Todos los artículos de /articles (solo en SUCCESS). */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "articles_json", columnDefinition = "json")
    public JsonNode articlesJson;

    @PrePersist
    void assignDefaults() {
        if (id == null) id = UUID.randomUUID().toString();
        if (startedAt == null) startedAt = Instant.now();
    }
}
