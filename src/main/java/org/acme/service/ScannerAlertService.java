package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.acme.agent.AgentOrchestratorService;
import org.acme.client.ItopClient;
import org.acme.domain.entity.Vulnerability;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Respaldo sin IA: si el agente de Claude no está disponible (sin ANTHROPIC_API_KEY), avisa por Slack de los
 * hallazgos que Nessus marcó como High o Critical, con la severidad del escáner.
 *
 * <pre>
 * vulnerabilities (PENDING, scanner_risk HIGH/CRITICAL, sin notificación previa)
 *   ─► iTop (CI por IP:puerto: nombre, criticidad y "Custodio Slack: U…" en sus campos)
 *   ─► SlackNotifierService (mismo Block Kit y notification_logs que el agente)
 * </pre>
 * Cada hallazgo se avisa una sola vez: el registro en {@code notification_logs} evita repetirlo en el siguiente escaneo.
 */
@ApplicationScoped
public class ScannerAlertService {
    private static final Logger LOG = Logger.getLogger(ScannerAlertService.class);
    /** "Custodio Slack: U0123ABCD", "slack=U0123ABCD", "Slack ID U0123ABCD"... */
    private static final Pattern SLACK_ID = Pattern.compile("(?i)slack[^A-Za-z0-9]{0,20}(?:id[^A-Za-z0-9]{0,5})?([UW][A-Z0-9]{6,})\\b");

    @Inject
    EntityManager entityManager;

    @Inject
    AgentGatewayService gateway;

    @Inject
    SlackNotifierService notifier;

    @Inject
    ItopClient itop;

    @Inject
    AgentOrchestratorService agent;

    @Inject
    SimulatedAgentService simulated;

    /** auto: solo si el agente está apagado | on: siempre | off: nunca */
    @ConfigProperty(name = "argus.slack.scanner-fallback", defaultValue = "auto")
    String mode = "auto";

    @ConfigProperty(name = "argus.slack.scanner-fallback-batch", defaultValue = "10")
    int batch = 10;

    @Scheduled(every = "${argus.slack.scanner-fallback-every:30s}", delayed = "20s",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void notifyPending() {
        if (!active()) return;
        for (String id : candidates()) {
            try {
                notifyOne(id);
            } catch (RuntimeException ex) {
                LOG.warnf("Scanner-severity Slack alert for %s failed: %s", id, ex.getMessage());
            }
        }
    }

    boolean active() {
        String value = mode == null ? "auto" : mode.trim().toLowerCase(Locale.ROOT);
        return switch (value) {
            case "on", "true", "always" -> true;
            case "off", "false", "disabled" -> false;
            // Con el agente simulado activo, él analiza y avisa: el respaldo se apaga para no avisar dos veces.
            default -> !agent.available() && (simulated == null || !simulated.active());
        };
    }

    /** true si el hallazgo ya tiene un aviso de Slack desde su última reapertura (misma regla que candidates()). */
    public boolean alreadyNotified(String id) {
        return QuarkusTransaction.requiringNew().call(() -> entityManager.createQuery("""
                        select count(n) from NotificationLog n join n.vulnerability v
                        where v.id = :id and (v.reopenedAt is null or n.dispatchedAt >= v.reopenedAt)""", Long.class)
                .setParameter("id", id)
                .getSingleResult() > 0);
    }

    /**
     * Hallazgos High/Critical de Nessus sin análisis de IA ni notificación previa, del mayor CVSS al menor. Si el
     * hallazgo se reabrió (volvió a aparecer tras quedar resuelto), solo cuentan los avisos posteriores a la reapertura.
     */
    List<String> candidates() {
        return QuarkusTransaction.requiringNew().call(() -> entityManager.createQuery("""
                        select v.id from Vulnerability v
                        where v.iaSeverityLabel = :pending
                          and v.scannerRisk in :risks
                          and v.status in :open
                          and not exists (select n.id from NotificationLog n where n.vulnerability = v
                                          and (v.reopenedAt is null or n.dispatchedAt >= v.reopenedAt))
                        order by v.cvssScore desc""", String.class)
                .setParameter("pending", Vulnerability.Severity.PENDING)
                .setParameter("risks", List.of(Vulnerability.Severity.HIGH, Vulnerability.Severity.CRITICAL))
                .setParameter("open", List.of(Vulnerability.Status.OPEN, Vulnerability.Status.IN_PROGRESS))
                .setMaxResults(Math.max(1, batch))
                .getResultList());
    }

    /**
     * Resultado del envío manual (botón "Enviar notificación").
     *
     * @param outcome      SENT | SKIPPED_BELOW_THRESHOLD | NOT_CONFIGURED | FAILED
     * @param destinations a quién se mandó (o se intentó): Slack IDs o canales, con su resultado
     */
    public record ManualNotification(String outcome, String priority, String asset, String custodian,
                                     List<Delivery> destinations, String message) {
    }

    public record Delivery(String destination, String status, String detail) {
    }

    /**
     * Avisa ahora al custodio del hallazgo, aunque ya se haya avisado antes (demo y reenvío desde el dashboard).
     * Usa el análisis del agente si existe; si no, la severidad de Nessus. El custodio sale de iTop (IP:puerto).
     *
     * @return vacío si el hallazgo no existe
     */
    public java.util.Optional<ManualNotification> notifyNow(String id) {
        AgentFindingContext context = gateway.context(id).orElse(null);
        if (context == null) return java.util.Optional.empty();

        ItopAsset asset = lookupAsset(context.findingKey());
        AgentFindingContext target = context.analysis() == null
                ? withScannerAnalysis(context, asset)
                : withCustodianFallback(context, asset);

        long before = lastLogId(id);
        SlackNotifierService.Outcome outcome = notifier.notifyIfNeeded(target);
        List<Delivery> deliveries = deliveriesAfter(id, before);
        String priority = target.analysis().prioridad();
        LOG.infof("Manual Slack alert for %s (%s, %s): %s", id, priority,
                asset == null ? "asset not found in iTop" : asset.name(), outcome);

        return java.util.Optional.of(new ManualNotification(outcome.name(), priority,
                asset == null ? null : asset.name(), target.analysis().slackTargetUser(), deliveries,
                manualMessage(outcome, priority, deliveries)));
    }

    static String manualMessage(SlackNotifierService.Outcome outcome, String priority, List<Delivery> deliveries) {
        return switch (outcome) {
            case SENT -> "Notificación enviada a " + String.join(", ",
                    deliveries.stream().map(Delivery::destination).toList()) + ".";
            case SKIPPED_BELOW_THRESHOLD -> "No se envió: la prioridad " + priority
                    + " está por debajo del umbral de Slack (SLACK_MIN_PRIORITY).";
            case NOT_CONFIGURED -> "No se envió: falta SLACK_BOT_TOKEN en el backend.";
            case FAILED -> "Slack rechazó el envío: " + deliveries.stream()
                    .filter(d -> !"DELIVERED".equals(d.status()))
                    .map(d -> d.destination() + " (" + d.detail() + ")")
                    .findFirst().orElse("sin detalle") + ".";
        };
    }

    /** Si el agente no encontró el Slack ID del custodio, se usa el de iTop. */
    static AgentFindingContext withCustodianFallback(AgentFindingContext c, ItopAsset asset) {
        AgentFindingContext.Analysis a = c.analysis();
        if (asset == null || asset.slackId() == null
                || (a.slackTargetUser() != null && !a.slackTargetUser().isBlank())) return c;
        AgentFindingContext.Analysis analysis = new AgentFindingContext.Analysis(a.prioridad(), a.accion(),
                a.justificacionTecnica(), a.recomendacionMitigacion(), asset.slackId(), a.rolResponsable(),
                a.analyzedAt());
        return new AgentFindingContext(c.id(), c.findingKey(), c.title(), c.technology(), c.status(), c.scannerRisk(),
                c.iaSeverity(), c.cveId(), c.cvssScore(), c.epssScore(), c.nessusSolution(), c.firstSeenAt(),
                c.lastSeenAt(), c.lastScanId(), c.assets(), analysis, c.stix());
    }

    private long lastLogId(String id) {
        return QuarkusTransaction.requiringNew().call(() -> {
            Integer max = entityManager.createQuery(
                            "select max(n.id) from NotificationLog n where n.vulnerability.id = :id", Integer.class)
                    .setParameter("id", id)
                    .getSingleResult();
            return max == null ? 0L : max.longValue();
        });
    }

    private List<Delivery> deliveriesAfter(String id, long afterLogId) {
        return QuarkusTransaction.requiringNew().call(() -> entityManager.createQuery("""
                        select n from NotificationLog n
                        where n.vulnerability.id = :id and n.id > :after order by n.id""",
                        org.acme.domain.entity.NotificationLog.class)
                .setParameter("id", id)
                .setParameter("after", (int) afterLogId)
                .getResultStream()
                .map(n -> new Delivery(n.destination, n.deliveryStatus.name(), n.providerResponse))
                .toList());
    }

    void notifyOne(String id) {
        AgentFindingContext context = gateway.context(id).orElse(null);
        if (context == null) return;
        ItopAsset asset = lookupAsset(context.findingKey());
        SlackNotifierService.Outcome outcome = notifier.notifyIfNeeded(withScannerAnalysis(context, asset));
        LOG.infof("Scanner-severity Slack alert for %s (%s, %s): %s", id, context.scannerRisk(),
                asset == null ? "asset not found in iTop" : asset.name(), outcome);
    }

    /** CI de iTop dueño del IP:puerto del hallazgo, o null si iTop no responde o no lo tiene. */
    ItopAsset lookupAsset(String findingKey) {
        String[] endpoint = endpoint(findingKey);
        if (endpoint == null || !itop.configured()) return null;
        try {
            Integer port = endpoint[1].isEmpty() ? null : Integer.valueOf(endpoint[1]);
            return firstAsset(itop.findAsset(endpoint[0], port), endpoint[0] + (port == null ? "" : ":" + port));
        } catch (RuntimeException ex) {
            LOG.debugf("iTop lookup for %s failed: %s", findingKey, ex.getMessage());
            return null;
        }
    }

    record ItopAsset(String name, String criticality, String slackId, String endpoint) {
    }

    static ItopAsset firstAsset(JsonNode itopResult, String endpoint) {
        for (JsonNode object : itopResult.path("objects")) {
            JsonNode fields = object.path("fields");
            String name = fields.path("name").asText(fields.path("friendlyname").asText("Activo de iTop"));
            String criticality = fields.path("business_criticity").asText(null);
            return new ItopAsset(name, criticality, slackId(fields), endpoint);
        }
        return null;
    }

    /** Primer Slack ID (U…/W…) escrito junto a la palabra "Slack" en cualquier campo de texto del CI. */
    static String slackId(JsonNode fields) {
        for (Iterator<JsonNode> values = fields.elements(); values.hasNext(); ) {
            JsonNode value = values.next();
            if (!value.isTextual()) continue;
            Matcher matcher = SLACK_ID.matcher(value.asText());
            if (matcher.find()) return matcher.group(1);
        }
        return null;
    }

    /** {@code nessus:{plugin}:{ip}:{puerto}} → [ip, puerto] (puerto vacío si no hay). */
    static String[] endpoint(String findingKey) {
        if (findingKey == null) return null;
        String[] parts = findingKey.split(":", -1);
        if (parts.length < 4 || parts[2].isBlank()) return null;
        String port = parts[3].equals("0") ? "" : parts[3];
        return new String[]{parts[2], port};
    }

    /** El contexto del hallazgo con un "análisis" armado solo con datos de Nessus e iTop. */
    static AgentFindingContext withScannerAnalysis(AgentFindingContext c, ItopAsset asset) {
        String risk = c.scannerRisk() == null ? "high" : c.scannerRisk().toLowerCase(Locale.ROOT);
        String priority = switch (risk) {
            case "critical" -> "CRITICA";
            case "medium" -> "MEDIA";
            case "low" -> "BAJA";
            default -> "ALTA";
        };
        String riskLabel = switch (priority) {
            case "CRITICA" -> "Critical";
            case "MEDIA" -> "Medium";
            case "BAJA" -> "Low";
            default -> "High";
        };
        String cvss = c.cvssScore() == null ? "N/D" : c.cvssScore().toPlainString();
        String justification = "Severidad preliminar de Nessus: " + riskLabel + " (CVSS " + cvss
                + "). El agente de IA no está activo, así que esta prioridad todavía no considera el contexto de negocio"
                + (asset != null && asset.criticality() != null
                ? "; criticidad del activo en iTop: " + asset.criticality() + "." : ".");
        String recommendation = c.nessusSolution() == null || c.nessusSolution().isBlank()
                ? "Revisar el hallazgo en el dashboard de Argus y aplicar el parche del fabricante."
                : c.nessusSolution();
        AgentFindingContext.Analysis analysis = new AgentFindingContext.Analysis(
                priority, "Parchear", justification, recommendation,
                asset == null ? null : asset.slackId(), "Custodio del activo", null);
        List<AgentFindingContext.Asset> assets = asset == null ? c.assets()
                : List.of(new AgentFindingContext.Asset(null, asset.name(),
                asset.criticality() == null ? null : asset.criticality().toUpperCase(Locale.ROOT), null,
                List.of(asset.endpoint())));
        return new AgentFindingContext(c.id(), c.findingKey(), c.title(), c.technology(), c.status(), c.scannerRisk(),
                c.iaSeverity(), c.cveId(), c.cvssScore(), c.epssScore(), c.nessusSolution(), c.firstSeenAt(),
                c.lastSeenAt(), c.lastScanId(), assets, analysis, c.stix());
    }
}
