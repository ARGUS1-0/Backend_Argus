package org.acme.domain.entity;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.time.LocalDate;

/**
 * Copia local de una decisión de la API de inteligencia de amenazas de Lyft: una fila por (CVE, componente del
 * inventario inferido). Se reemplaza completa en cada sincronización ({@code LyftTiSyncService}).
 *
 * <p>El tier es la decisión de Lyft y se muestra junto a la prioridad de Argus, nunca en su lugar. Las columnas
 * sueltas existen para filtrar y ordenar; {@link #payload} guarda la fila completa tal como llegó. Todo el texto
 * (descripción, rationale, rationale_llm) es dato externo no confiable.</p>
 */
@Entity
@Table(name = "ti_decisions",
        uniqueConstraints = @UniqueConstraint(name = "ux_ti_decisions_item_component",
                columnNames = {"item_id", "component_id"}),
        indexes = {
                @Index(name = "ix_ti_decisions_rank", columnList = "tier_rank, score"),
                @Index(name = "ix_ti_decisions_item", columnList = "item_id"),
                @Index(name = "ix_ti_decisions_component", columnList = "component_id")
        })
public class TiDecision {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    /** Id del CVE (CVE-AAAA-NNNN). */
    @Column(name = "item_id", nullable = false, length = 32)
    public String itemId;

    @Column(name = "component_id", nullable = false, length = 128)
    public String componentId;

    /** patch (Lyft parcha: tiene tier y score) o informational (parcha un proveedor; tier null). */
    @Column(name = "result_type", length = 16)
    public String resultType;

    /** immediate | out-of-cycle | scheduled | defer, o null en informational. */
    @Column(length = 16)
    public String tier;

    @Column(name = "tier_label", length = 64)
    public String tierLabel;

    /** 0 immediate … 3 defer, 4 informational, 5 desconocido. Solo para ordenar: el tier manda sobre el score. */
    @Column(name = "tier_rank", nullable = false)
    public int tierRank;

    /** 0-100, ordena solo dentro de un tier. No es una probabilidad. */
    public Double score;

    @Column(nullable = false)
    public boolean kev;

    @Column(name = "needs_review", nullable = false)
    public boolean needsReview;

    /** Fecha de publicación en NVD (los filtros from/to usan esta fecha). */
    @Column(name = "published_date")
    public LocalDate publishedDate;

    @Column(name = "cvss_v31")
    public Double cvssV31;

    @Column(name = "epss_percentile")
    public Double epssPercentile;

    @Column(name = "component_name", length = 255)
    public String componentName;

    @Column(name = "component_vendor", length = 255)
    public String componentVendor;

    @Column(name = "component_product", length = 255)
    public String componentProduct;

    /** CWE de NVD entre comas (",CWE-79,CWE-80,") para buscar por igualdad exacta con LIKE. */
    @Column(name = "cwe_ids", length = 1024)
    public String cweIds;

    /** CWE sugerido por el clasificador (pista, no el valor de NVD). */
    @Column(name = "predicted_cwe", length = 32)
    public String predictedCwe;

    /** Descripción del CVE en el idioma pedido (es = traducción automática). Solo para el filtro de texto. */
    @Column(columnDefinition = "text")
    public String description;

    /** Fila completa de /search. */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "json")
    public JsonNode payload;

    /** feed_built_at de los datos de donde salió esta fila. */
    @Column(name = "feed_built_at", nullable = false, length = 40)
    public String feedBuiltAt;

    @Column(name = "synced_at", nullable = false)
    public Instant syncedAt;
}
