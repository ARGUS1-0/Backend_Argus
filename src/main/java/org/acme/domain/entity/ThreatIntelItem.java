package org.acme.domain.entity;

import jakarta.persistence.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

/**
 * Aviso leído de un feed de inteligencia de amenazas (RSS). No es un hallazgo: no tiene host ni puerto, así que
 * vive aparte de {@link Vulnerability} y no entra al pipeline de Kafka ni al agente.
 *
 * <p>La severidad se calcula solo con el CVSS y la marca KEV del aviso. El texto del feed no la puede cambiar.</p>
 */
@Entity
@Table(name = "threat_intel_items",
        uniqueConstraints = @UniqueConstraint(name = "ux_threat_intel_guid", columnNames = "guid"),
        indexes = @Index(name = "ix_threat_intel_cve", columnList = "cve_id"))
public class ThreatIntelItem {
    @Id
    @Column(length = 36, nullable = false)
    public String id;

    /** guid del item (o su link si no trae guid). Llave para no duplicar entre lecturas. */
    @Column(nullable = false, length = 512)
    public String guid;

    @Column(name = "cve_id", length = 32)
    public String cveId;

    @Column(nullable = false, length = 255)
    public String title;

    @Column(length = 1024)
    public String link;

    @Column(length = 64)
    public String category;

    @Column(name = "published_at")
    public Instant publishedAt;

    /** Texto del aviso, sin HTML. Es dato no confiable: se muestra, nunca se usa como recomendación. */
    @Column(columnDefinition = "text")
    public String description;

    @Column(name = "cvss_score", precision = 3, scale = 1)
    public BigDecimal cvssScore;

    /** Calculada con el CVSS y el piso KEV; null si el aviso no trae CVSS ni KEV. */
    @Enumerated(EnumType.STRING)
    @Column(length = 16)
    public Vulnerability.Severity severity;

    @Column(name = "known_exploited", nullable = false)
    public boolean knownExploited;

    @Column(nullable = false)
    public boolean suspicious;

    /** Motivos de la marca de sospechoso, uno por línea. */
    @Column(name = "suspicious_reasons", columnDefinition = "text")
    public String suspiciousReasons;

    @Column(name = "feed_url", nullable = false, length = 1024)
    public String feedUrl;

    @Column(name = "feed_title", length = 255)
    public String feedTitle;

    @Column(name = "first_seen_at", nullable = false, updatable = false)
    public Instant firstSeenAt;

    @Column(name = "last_seen_at", nullable = false)
    public Instant lastSeenAt;

    @PrePersist
    void assignDefaults() {
        if (id == null) id = UUID.randomUUID().toString();
        Instant now = Instant.now();
        if (firstSeenAt == null) firstSeenAt = now;
        if (lastSeenAt == null) lastSeenAt = now;
    }
}
