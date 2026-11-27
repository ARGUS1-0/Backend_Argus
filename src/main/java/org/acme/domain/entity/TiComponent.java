package org.acme.domain.entity;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;

/**
 * Componente del inventario de Lyft según la API de inteligencia de amenazas (106 piezas). El inventario es
 * inferido, no confirmado, y no tiene versiones. No se relaciona con los activos de iTop: por ahora el único vínculo
 * con Argus es el id del CVE.
 */
@Entity
@Table(name = "ti_components")
public class TiComponent {
    @Id
    @Column(length = 128, nullable = false)
    public String id;

    @Column(length = 255)
    public String name;

    @Column(length = 255)
    public String vendor;

    @Column(length = 255)
    public String product;

    @Column(length = 64)
    public String layer;

    @Column(length = 32)
    public String criticality;

    @Column(length = 32)
    public String exposure;

    /** Quién parcha (lyft, proveedor…). */
    @Column(name = "patch_responsibility", length = 32)
    public String patchResponsibility;

    /** Qué tan seguro es el inventario: first-party, secondary, aggregator, assumed. */
    @Column(length = 32)
    public String evidence;

    @Column(length = 32)
    public String status;

    /** Decisiones del feed sobre este componente. */
    @Column(name = "decisions_total", nullable = false)
    public int decisionsTotal;

    @Column(name = "needs_review", nullable = false)
    public int needsReview;

    /** Entrada completa de /components. */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "json")
    public JsonNode payload;

    @Column(name = "feed_built_at", nullable = false, length = 40)
    public String feedBuiltAt;

    @Column(name = "synced_at", nullable = false)
    public Instant syncedAt;
}
