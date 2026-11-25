package org.acme.domain.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

/** Bitácora de las decisiones del SOC sobre un hallazgo (cambios de estado, falsos positivos...). */
@Entity
@Table(name = "alert_audits")
public class AlertAudit {
    /**
     * STATUS_CHANGED se agregó después: en bases existentes hay que correr
     * docs/migrations/2026-11-17_alert_audits_status_changed.sql (Hibernate no modifica columnas ENUM).
     */
    public enum ActionTaken { MARKED_AS_FALSE_POSITIVE, ESCALATED_TO_JIRA, SEVERITY_CHANGED, STATUS_CHANGED }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Integer id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "vulnerability_id", nullable = false)
    public Vulnerability vulnerability;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_uid", referencedColumnName = "firebase_uid", nullable = false)
    public User user;

    @Enumerated(EnumType.STRING)
    @Column(name = "action_taken", nullable = false, length = 32)
    public ActionTaken actionTaken;

    @Column(nullable = false, columnDefinition = "text")
    public String justification;

    /** Valor anterior y nuevo (p. ej. "open" → "false_positive"). */
    @Column(name = "previous_value", length = 32)
    public String previousValue;

    @Column(name = "new_value", length = 32)
    public String newValue;

    /** UTC. Lo asigna la aplicación: la tabla que crea Hibernate no tiene DEFAULT. */
    @Column(name = "reviewed_at", updatable = false)
    public LocalDateTime reviewedAt;

    @PrePersist
    void assignTimestamp() {
        if (reviewedAt == null) reviewedAt = LocalDateTime.now(ZoneOffset.UTC);
    }
}
