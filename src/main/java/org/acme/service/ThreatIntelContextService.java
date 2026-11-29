package org.acme.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import org.acme.domain.entity.TiComponent;
import org.acme.domain.entity.TiDecision;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Contexto de "Inteligencia de amenazas" (copia local del feed de Lyft) para un hallazgo de Nessus.
 *
 * <p>Los CVE de los contenedores de argus1 casi nunca están en el feed, así que el cruce es por tecnología: el
 * hallazgo se asocia al componente del inventario de Lyft que cumple el mismo papel (Redis → redis, nginx → Envoy de
 * borde…). De ese componente salen su criticidad y exposición, y del feed cuántas decisiones tiene, cuántas son KEV
 * y el tier más urgente. Todo el texto del feed es dato externo: aquí solo se usan campos estructurados.</p>
 */
@ApplicationScoped
public class ThreatIntelContextService {

    /**
     * Palabra clave (en título o tecnología del hallazgo, en minúsculas) → id del componente en ti_components.
     * El orden importa: gana la primera coincidencia.
     */
    static final Map<String, String> COMPONENT_BY_KEYWORD = new LinkedHashMap<>();

    static {
        COMPONENT_BY_KEYWORD.put("redis", "redis");
        COMPONENT_BY_KEYWORD.put("mongo", "mongodb");
        COMPONENT_BY_KEYWORD.put("mysql", "amazon-rds-mysql");
        COMPONENT_BY_KEYWORD.put("postgres", "amazon-aurora-postgresql");
        COMPONENT_BY_KEYWORD.put("jenkins", "jenkins");
        // nginx cumple en argus1 el papel del proxy de borde de Lyft (Envoy expuesto a internet).
        COMPONENT_BY_KEYWORD.put("nginx", "envoy-edge-proxy");
        COMPONENT_BY_KEYWORD.put("envoy", "envoy-edge-proxy");
        COMPONENT_BY_KEYWORD.put("tomcat", "java-jvm");
        COMPONENT_BY_KEYWORD.put("ghostcat", "java-jvm");
        COMPONENT_BY_KEYWORD.put("kafka", "apache-kafka");
        COMPONENT_BY_KEYWORD.put("spark", "apache-spark");
        COMPONENT_BY_KEYWORD.put("node.js", "express-node");
        COMPONENT_BY_KEYWORD.put("express", "express-node");
    }

    /**
     * @param tierMasUrgente immediate | out-of-cycle | scheduled | defer, o null si el feed no tiene decisiones
     * @param epssMaximo     percentil EPSS más alto (0-1) entre las decisiones, o null
     */
    public record ComponentContext(String id, String name, String criticality, String exposure, String layer,
                                   int decisiones, int kev, String tierMasUrgente, Double epssMaximo) {
    }

    @Inject
    EntityManager entityManager;

    /** Id del componente de Lyft que corresponde al hallazgo, si hay uno. */
    public static Optional<String> componentIdFor(String title, String technology) {
        String text = ((title == null ? "" : title) + " " + (technology == null ? "" : technology))
                .toLowerCase(Locale.ROOT);
        return COMPONENT_BY_KEYWORD.entrySet().stream()
                .filter(entry -> text.contains(entry.getKey()))
                .map(Map.Entry::getValue)
                .findFirst();
    }

    @Transactional
    public Optional<ComponentContext> forFinding(String title, String technology) {
        Optional<String> componentId = componentIdFor(title, technology);
        if (componentId.isEmpty()) return Optional.empty();

        TiComponent component = entityManager.find(TiComponent.class, componentId.get());
        if (component == null) return Optional.empty();

        List<TiDecision> decisions = entityManager.createQuery(
                        "select d from TiDecision d where d.componentId = :id", TiDecision.class)
                .setParameter("id", component.id)
                .getResultList();
        return Optional.of(summarize(component, decisions));
    }

    static ComponentContext summarize(TiComponent component, List<TiDecision> decisions) {
        int kev = 0;
        TiDecision mostUrgent = null;
        Double epss = null;
        for (TiDecision d : decisions) {
            if (d.kev) kev++;
            if (d.tier != null && (mostUrgent == null || d.tierRank < mostUrgent.tierRank)) mostUrgent = d;
            if (d.epssPercentile != null && (epss == null || d.epssPercentile > epss)) epss = d.epssPercentile;
        }
        return new ComponentContext(component.id, component.name, component.criticality, component.exposure,
                component.layer, decisions.size(), kev, mostUrgent == null ? null : mostUrgent.tier, epss);
    }
}
