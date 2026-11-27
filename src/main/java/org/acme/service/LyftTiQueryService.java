package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import org.acme.domain.entity.TiDecision;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Consultas sobre la copia local de la API de Lyft. Los filtros imitan a {@code /search} de la guía: una decisión
 * debe cumplir todos los que se den. El orden es siempre tier primero y score solo dentro del tier.
 */
@ApplicationScoped
public class LyftTiQueryService {
    static final int MAX_LIMIT = 200;
    static final int MAX_WORDS = 8;
    private static final Pattern CWE = Pattern.compile("^CWE-\\d{1,5}$");
    private static final Pattern COMPONENT_ID = Pattern.compile("^[A-Za-z0-9._:-]{1,128}$");

    /** Filtros de la tabla de decisiones. Todos opcionales. */
    public record Filters(String product, String text, String cve, String tier, String from, String to, Boolean kev,
                          Boolean review, String cwe, String component) {
    }

    /** Fila de la tabla: solo los campos que se muestran. El detalle completo sale de {@link #decision}. */
    public record DecisionRow(String itemId, String componentId, String componentName, String resultType, String tier,
                              String tierLabel, Double score, boolean kev, boolean needsReview, LocalDate published,
                              Double cvssV31, Double epssPercentile, String rationale) {
        static DecisionRow of(TiDecision d) {
            JsonNode rationale = d.payload == null ? null : d.payload.path("rationale");
            return new DecisionRow(d.itemId, d.componentId, d.componentName, d.resultType, d.tier, d.tierLabel, d.score,
                    d.kev, d.needsReview, d.publishedDate, d.cvssV31, d.epssPercentile,
                    rationale == null || !rationale.isTextual() ? null : rationale.asText());
        }
    }

    public record DecisionPage(long total, long distinctCves, int returned, int offset, List<DecisionRow> results) {
    }

    @Inject
    EntityManager entityManager;

    public DecisionPage search(Filters filters, Integer limit, Integer offset) {
        int size = limit == null ? 50 : limit;
        int start = offset == null ? 0 : offset;
        if (size < 1 || size > MAX_LIMIT) throw new InvalidRequestException("limit debe estar entre 1 y " + MAX_LIMIT + ".");
        if (start < 0) throw new InvalidRequestException("offset no puede ser negativo.");

        Map<String, Object> params = new HashMap<>();
        String where = where(filters == null ? new Filters(null, null, null, null, null, null, null, null, null, null)
                : filters, params);

        TypedQuery<Object[]> countQuery = entityManager.createQuery(
                "select count(d), count(distinct d.itemId) from TiDecision d" + where, Object[].class);
        params.forEach(countQuery::setParameter);
        Object[] counts = countQuery.getSingleResult();

        TypedQuery<TiDecision> query = entityManager.createQuery("select d from TiDecision d" + where
                + " order by d.tierRank asc, d.score desc nulls last, d.itemId asc, d.componentId asc", TiDecision.class);
        params.forEach(query::setParameter);
        List<DecisionRow> rows = query.setFirstResult(start).setMaxResults(size).getResultStream()
                .map(DecisionRow::of).toList();

        return new DecisionPage(((Number) counts[0]).longValue(), ((Number) counts[1]).longValue(), rows.size(), start,
                rows);
    }

    /** Fila completa (payload de la API) de una decisión. */
    public Optional<JsonNode> decision(String itemId, String componentId) {
        String id = org.acme.client.LyftTiClient.normalizeCveId(itemId);
        if (componentId == null || !COMPONENT_ID.matcher(componentId).matches()) {
            throw new InvalidRequestException("component_id no es válido.");
        }
        return entityManager.createQuery("select d from TiDecision d where d.itemId = :i and d.componentId = :c",
                        TiDecision.class)
                .setParameter("i", id).setParameter("c", componentId)
                .getResultStream().findFirst().map(d -> d.payload);
    }

    /** Todas las decisiones guardadas para un CVE, en orden de urgencia. */
    public List<TiDecision> byCve(String cveId) {
        return entityManager.createQuery("select d from TiDecision d where d.itemId = :i"
                        + " order by d.tierRank asc, d.score desc nulls last, d.componentId asc", TiDecision.class)
                .setParameter("i", cveId)
                .getResultList();
    }

    // ------------------------------------------------------------------ filtros

    static String where(Filters f, Map<String, Object> params) {
        List<String> clauses = new ArrayList<>();

        List<String> productWords = words(f.product(), "product");
        for (int i = 0; i < productWords.size(); i++) {
            String p = "p" + i;
            clauses.add("(lower(d.componentId) like :" + p + " escape '!' or lower(d.componentName) like :" + p
                    + " escape '!' or lower(d.componentVendor) like :" + p + " escape '!' or lower(d.componentProduct) like :"
                    + p + " escape '!')");
            params.put(p, contains(productWords.get(i)));
        }

        List<String> textWords = words(f.text(), "text");
        for (int i = 0; i < textWords.size(); i++) {
            String p = "t" + i;
            clauses.add("lower(d.description) like :" + p + " escape '!'");
            params.put(p, contains(textWords.get(i)));
        }

        if (notBlank(f.cve())) {
            clauses.add("d.itemId = :cve");
            params.put("cve", org.acme.client.LyftTiClient.normalizeCveId(f.cve()));
        }

        if (notBlank(f.tier())) {
            String tier = f.tier().trim().toLowerCase(Locale.ROOT);
            if (!LyftTiMapper.TIERS.contains(tier)) {
                throw new InvalidRequestException("tier debe ser uno de " + String.join(", ", LyftTiMapper.TIERS) + ".");
            }
            if (tier.equals("informational")) {
                clauses.add("d.resultType = 'informational'");
            } else {
                clauses.add("d.tier = :tier");
                params.put("tier", tier);
            }
        }

        LocalDate from = date(f.from(), "from");
        LocalDate to = date(f.to(), "to");
        if (from != null && to != null && from.isAfter(to)) {
            throw new InvalidRequestException("from no puede ser posterior a to.");
        }
        if (from != null) {
            clauses.add("d.publishedDate >= :from");
            params.put("from", from);
        }
        if (to != null) {
            clauses.add("d.publishedDate <= :to");
            params.put("to", to);
        }

        if (f.kev() != null) {
            clauses.add("d.kev = :kev");
            params.put("kev", f.kev());
        }
        if (f.review() != null) {
            clauses.add("d.needsReview = :review");
            params.put("review", f.review());
        }

        if (notBlank(f.cwe())) {
            String cwe = f.cwe().trim().toUpperCase(Locale.ROOT);
            if (!CWE.matcher(cwe).matches()) throw new InvalidRequestException("cwe debe tener la forma CWE-79.");
            clauses.add("(d.cweIds like :cweList or d.predictedCwe = :cwe)");
            params.put("cweList", "%," + cwe + ",%");
            params.put("cwe", cwe);
        }

        if (notBlank(f.component())) {
            String component = f.component().trim();
            if (!COMPONENT_ID.matcher(component).matches()) throw new InvalidRequestException("component no es válido.");
            clauses.add("d.componentId = :component");
            params.put("component", component);
        }

        return clauses.isEmpty() ? "" : " where " + String.join(" and ", clauses);
    }

    static List<String> words(String value, String name) {
        if (!notBlank(value)) return List.of();
        if (value.length() > 200) throw new InvalidRequestException(name + " es demasiado largo.");
        List<String> words = List.of(value.trim().toLowerCase(Locale.ROOT).split("\\s+"));
        if (words.size() > MAX_WORDS) throw new InvalidRequestException(name + " admite hasta " + MAX_WORDS + " palabras.");
        return words;
    }

    /** {@code %palabra%} con los comodines de LIKE escapados ({@code !} es el carácter de escape). */
    static String contains(String word) {
        return "%" + word.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
    }

    static LocalDate date(String value, String name) {
        if (!notBlank(value)) return null;
        try {
            return LocalDate.parse(value.trim());
        } catch (DateTimeParseException ex) {
            throw new InvalidRequestException(name + " debe tener la forma AAAA-MM-DD.");
        }
    }

    private static boolean notBlank(String value) {
        return value != null && !value.isBlank();
    }
}
