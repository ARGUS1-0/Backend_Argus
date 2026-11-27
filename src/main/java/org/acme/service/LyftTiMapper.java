package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import org.acme.domain.entity.TiComponent;
import org.acme.domain.entity.TiDecision;

import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;

/** Convierte filas de la API de Lyft en entidades. Sin estado, para probarlo sin red ni base de datos. */
public final class LyftTiMapper {
    /** Orden de urgencia de los tiers. El score solo ordena dentro de un tier. */
    public static final List<String> TIERS = List.of("immediate", "out-of-cycle", "scheduled", "defer", "informational");
    private static final Map<String, Integer> TIER_RANK = Map.of(
            "immediate", 0, "out-of-cycle", 1, "scheduled", 2, "defer", 3, "informational", 4);

    private LyftTiMapper() {
    }

    public static int tierRank(String tier, String resultType) {
        if (tier == null && "informational".equals(resultType)) return 4;
        return tier == null ? 5 : TIER_RANK.getOrDefault(tier, 5);
    }

    public static TiDecision decision(JsonNode row, String feedBuiltAt, Instant now) {
        TiDecision d = new TiDecision();
        d.itemId = cut(text(row, "item_id"), 32);
        d.componentId = cut(text(row, "component_id"), 128);
        if (d.itemId == null || d.componentId == null) {
            throw new IllegalArgumentException("decision without item_id or component_id");
        }
        d.itemId = d.itemId.toUpperCase(Locale.ROOT);
        d.resultType = cut(text(row, "result_type"), 16);
        d.tier = cut(text(row, "tier"), 16);
        d.tierLabel = cut(text(row, "tier_label"), 64);
        d.tierRank = tierRank(d.tier, d.resultType);
        d.score = number(row, "score");
        d.kev = row.path("kev").asBoolean(false);
        d.needsReview = row.path("needs_review").asBoolean(false);
        d.publishedDate = date(text(row, "published"));
        d.cvssV31 = number(row, "cvss_v31");
        d.epssPercentile = number(row, "epss_percentile");
        JsonNode component = row.path("component");
        d.componentName = cut(text(component, "name"), 255);
        d.componentVendor = cut(text(component, "vendor"), 255);
        d.componentProduct = cut(text(component, "product"), 255);
        d.cweIds = cut(cweList(row.path("cwe_ids")), 1024);
        d.predictedCwe = cut(predictedCwe(row.path("predicted_cwe")), 32);
        d.description = text(row, "description");
        d.payload = row;
        d.feedBuiltAt = feedBuiltAt;
        d.syncedAt = now;
        return d;
    }

    public static TiComponent component(JsonNode node, String feedBuiltAt, Instant now) {
        TiComponent c = new TiComponent();
        c.id = cut(text(node, "id"), 128);
        if (c.id == null) throw new IllegalArgumentException("component without id");
        c.name = cut(text(node, "name"), 255);
        c.vendor = cut(text(node, "vendor"), 255);
        c.product = cut(text(node, "product"), 255);
        c.layer = cut(text(node, "layer"), 64);
        c.criticality = cut(text(node, "criticality"), 32);
        c.exposure = cut(text(node, "exposure"), 32);
        c.patchResponsibility = cut(text(node, "patch_responsibility"), 32);
        c.evidence = cut(text(node, "evidence"), 32);
        c.status = cut(text(node, "status"), 32);
        c.decisionsTotal = node.path("decisions").path("decisions").asInt(0);
        c.needsReview = node.path("decisions").path("needs_review").asInt(0);
        c.payload = node;
        c.feedBuiltAt = feedBuiltAt;
        c.syncedAt = now;
        return c;
    }

    /** ",CWE-79,CWE-80," (vacío si no hay). */
    static String cweList(JsonNode ids) {
        if (!ids.isArray() || ids.isEmpty()) return null;
        StringJoiner joiner = new StringJoiner(",", ",", ",");
        ids.forEach(id -> {
            if (id.isTextual() && !id.asText().isBlank()) joiner.add(id.asText().trim().toUpperCase(Locale.ROOT));
        });
        String value = joiner.toString();
        return value.equals(",,") ? null : value;
    }

    /** El CWE sugerido puede venir como texto o como objeto ({cwe_id|id|cwe, probability…}). */
    static String predictedCwe(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) return null;
        if (node.isTextual()) return node.asText();
        for (String field : List.of("cwe_id", "id", "cwe", "top")) {
            JsonNode value = node.path(field);
            if (value.isTextual()) return value.asText();
        }
        return null;
    }

    static LocalDate date(String value) {
        if (value == null || value.length() < 10) return null;
        try {
            return LocalDate.parse(value.substring(0, 10));
        } catch (DateTimeParseException ex) {
            return null;
        }
    }

    static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        if (value.isNull() || value.isMissingNode()) return null;
        String text = value.asText();
        return text.isBlank() ? null : text;
    }

    static Double number(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isNumber() ? value.asDouble() : null;
    }

    static String cut(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
