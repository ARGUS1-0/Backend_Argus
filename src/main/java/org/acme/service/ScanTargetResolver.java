package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.acme.client.ItopClient;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Qué IPs escanea Nessus: las de los activos registrados en iTop (la fuente de verdad del inventario de Lyft).
 * Si iTop no está configurado, las de {@code asset_ips}; si tampoco hay, Nessus usa los objetivos del escaneo.
 */
@ApplicationScoped
public class ScanTargetResolver {
    private static final Logger LOG = Logger.getLogger(ScanTargetResolver.class);
    private static final Pattern IPV4 = Pattern.compile(
            "\\b((?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3})\\b");

    public record Targets(String source, List<String> ips) {
    }

    @Inject
    ItopClient itop;

    @Inject
    EntityManager entityManager;

    /** auto | itop | inventory | scan */
    @ConfigProperty(name = "argus.nessus.targets-source", defaultValue = "auto")
    String source;

    @ConfigProperty(name = "argus.itop.scan-targets-oql")
    String targetsOql;

    /** Campo del CI con la IP (p. ej. managementip). Vacío = se buscan IPs en todos los campos de texto. */
    @ConfigProperty(name = "argus.itop.scan-target-field")
    Optional<String> targetField;

    /** Nessus Essentials escanea como máximo 16 IPs. */
    @ConfigProperty(name = "argus.nessus.max-targets", defaultValue = "16")
    int maxTargets;

    public Targets resolve() {
        String mode = source.trim().toLowerCase(Locale.ROOT);
        if (mode.equals("scan")) return new Targets("scan", List.of());
        if (mode.equals("itop") || (mode.equals("auto") && itop.configured())) {
            List<String> ips = limit(extractIps(itop.query(targetsOql), targetField.orElse("")));
            if (!ips.isEmpty() || mode.equals("itop")) return new Targets("itop", ips);
            LOG.warn("iTop returned no IPs for ITOP_SCAN_TARGETS_OQL; falling back to the local inventory");
        }
        if (mode.equals("itop") || mode.equals("auto") || mode.equals("inventory")) {
            List<String> ips = limit(entityManager.createQuery(
                            "select distinct ai.ipAddress from AssetIp ai order by ai.ipAddress", String.class)
                    .getResultList());
            if (!ips.isEmpty()) return new Targets("inventory", ips);
        }
        return new Targets("scan", List.of());
    }

    /** IPs de los objetos de iTop: del campo indicado o, si no hay, de cualquier campo de texto (p. ej. "10.0.0.5:6379"). */
    static List<String> extractIps(JsonNode itopResult, String field) {
        Set<String> ips = new LinkedHashSet<>();
        for (JsonNode object : itopResult.path("objects")) {
            JsonNode fields = object.path("fields");
            if (field != null && !field.isBlank()) {
                collect(fields.path(field.trim()).asText(""), ips);
                continue;
            }
            for (Iterator<JsonNode> values = fields.elements(); values.hasNext(); ) {
                JsonNode value = values.next();
                if (value.isTextual()) collect(value.asText(), ips);
            }
        }
        return List.copyOf(ips);
    }

    private static void collect(String text, Set<String> ips) {
        Matcher matcher = IPV4.matcher(text);
        while (matcher.find()) ips.add(matcher.group(1));
    }

    private List<String> limit(List<String> ips) {
        if (ips.size() > maxTargets) {
            LOG.warnf("%d scan targets, Nessus limit is %d: extra targets are dropped", ips.size(), maxTargets);
            return ips.subList(0, maxTargets);
        }
        return ips;
    }
}
