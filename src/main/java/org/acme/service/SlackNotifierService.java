package org.acme.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import org.acme.client.SlackClient;
import org.acme.domain.entity.NotificationLog;
import org.acme.domain.entity.Vulnerability;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Avisa por Slack (Block Kit) cuando la prioridad del agente supera el umbral. Las CRÍTICAS llevan un mensaje propio
 * (vulnerabilidad, CVSS, mitigación y rol) para SLACK_CRITICAL_USER y el custodio; las demás, el aviso al custodio.
 * El SOC no recibe alertas individuales: las ve en el dashboard. Cada intento queda en {@code notification_logs}.
 */
@ApplicationScoped
public class SlackNotifierService {
    private static final Logger LOG = Logger.getLogger(SlackNotifierService.class);
    /** IDs de usuario de Slack (U…/W…): chat.postMessage los acepta como canal y abre un DM. */
    private static final Pattern SLACK_USER_ID = Pattern.compile("^[UW][A-Z0-9]{6,}$");

    public enum Outcome { SENT, SKIPPED_BELOW_THRESHOLD, NOT_CONFIGURED, FAILED }

    @Inject
    SlackClient slack;

    @Inject
    EntityManager entityManager;

    @Inject
    ObjectMapper objectMapper;

    @ConfigProperty(name = "argus.slack.default-channel")
    Optional<String> defaultChannel;

    @ConfigProperty(name = "argus.slack.min-priority", defaultValue = "HIGH")
    String minPriority;

    @ConfigProperty(name = "argus.dashboard.url")
    String dashboardUrl;

    /**
     * Persona fija que recibe todas las CRÍTICAS (Slack ID U…/W… o canal C…/#nombre), además del custodio.
     * Vacío = solo el custodio (o SLACK_DEFAULT_CHANNEL).
     */
    @ConfigProperty(name = "argus.slack.critical-user")
    Optional<String> criticalUser;

    /**
     * CRÍTICA: mensaje con el esqueleto (vulnerabilidad, CVSS, mitigación, rol) a la persona fija y al custodio.
     * ALTA (o lo que diga SLACK_MIN_PRIORITY): el aviso de siempre al custodio.
     */
    @Transactional
    public Outcome notifyIfNeeded(AgentFindingContext finding) {
        AgentFindingContext.Analysis analysis = finding.analysis();
        if (analysis == null) return Outcome.SKIPPED_BELOW_THRESHOLD;
        Vulnerability.Severity severity = AgentGatewayService.parsePriority(analysis.prioridad());
        if (severity == Vulnerability.Severity.CRITICAL) return notifyCritical(finding);
        if (!meetsThreshold(severity, minPriority)) return Outcome.SKIPPED_BELOW_THRESHOLD;

        String channel = channelFor(analysis.slackTargetUser(), defaultChannel.orElse(""));
        return deliver(finding, channel, message(finding, channel));
    }

    private Outcome notifyCritical(AgentFindingContext finding) {
        List<String> destinations = criticalDestinations(criticalUser.orElse(""),
                finding.analysis().slackTargetUser(), defaultChannel.orElse(""));
        if (destinations.isEmpty()) {
            return deliver(finding, "", criticalMessage(finding, ""));
        }
        Outcome overall = null;
        for (String destination : destinations) {
            Outcome outcome = deliver(finding, destination, criticalMessage(finding, destination));
            // Basta un envío fallido para reportar FAILED; si nada se pudo mandar por falta de token, NOT_CONFIGURED.
            if (overall == null || outcome == Outcome.FAILED) overall = outcome;
        }
        return overall;
    }

    /** Envía un mensaje (o lo simula sin token) y deja el intento en notification_logs. */
    private Outcome deliver(AgentFindingContext finding, String channel, ObjectNode message) {
        Outcome outcome;
        String detail;
        if (!slack.configured()) {
            outcome = Outcome.NOT_CONFIGURED;
            detail = "SLACK_BOT_TOKEN not configured; message not sent";
            LOG.infof("[slack:dry-run] %s %s -> %s", finding.analysis().prioridad(), finding.title(), channel);
        } else if (channel.isBlank()) {
            outcome = Outcome.FAILED;
            detail = "No Slack user ID from the agent, SLACK_CRITICAL_USER and SLACK_DEFAULT_CHANNEL are empty";
        } else {
            SlackClient.Result result = slack.postMessage(message);
            outcome = result.ok() ? Outcome.SENT : Outcome.FAILED;
            detail = result.detail();
        }
        if (outcome == Outcome.FAILED) LOG.warnf("Slack notification for %s failed: %s", finding.id(), detail);

        record(finding.id(), channel.isBlank() ? "(none)" : channel, outcome, detail);
        return outcome;
    }

    private void record(String vulnerabilityId, String destination, Outcome outcome, String detail) {
        NotificationLog log = new NotificationLog();
        log.vulnerability = entityManager.getReference(Vulnerability.class, vulnerabilityId);
        log.destination = destination.length() > 100 ? destination.substring(0, 100) : destination;
        log.deliveryStatus = switch (outcome) {
            case SENT -> NotificationLog.DeliveryStatus.DELIVERED;
            case NOT_CONFIGURED -> NotificationLog.DeliveryStatus.PENDING_RETRY;
            default -> NotificationLog.DeliveryStatus.FAILED;
        };
        log.providerResponse = detail;
        entityManager.persist(log);
    }

    // ------------------------------------------------------------------ reglas (probadas sin red)

    static boolean meetsThreshold(Vulnerability.Severity severity, String minimum) {
        Vulnerability.Severity min;
        try {
            min = Vulnerability.Severity.valueOf(minimum.trim().toUpperCase(Locale.ROOT));
        } catch (RuntimeException ex) {
            min = Vulnerability.Severity.HIGH;
        }
        return rank(severity) >= rank(min);
    }

    private static int rank(Vulnerability.Severity severity) {
        return switch (severity) {
            case CRITICAL -> 4;
            case HIGH -> 3;
            case MEDIUM -> 2;
            case LOW -> 1;
            case PENDING -> 0;
        };
    }

    /** DM al custodio si el agente devolvió un Slack ID; si no, el canal por defecto. */
    static String channelFor(String target, String fallback) {
        if (target != null) {
            String id = target.trim().replaceFirst("^@", "").replaceAll("^<@|>$", "");
            if (SLACK_USER_ID.matcher(id).matches()) return id;
        }
        return fallback == null ? "" : fallback.trim();
    }

    /**
     * Destinos de una CRÍTICA, sin repetir: la persona fija (SLACK_CRITICAL_USER) y el custodio que encontró el
     * agente. Si el agente no encontró custodio, el canal por defecto solo se usa cuando tampoco hay persona fija.
     */
    static List<String> criticalDestinations(String fixed, String custodian, String fallback) {
        Set<String> destinations = new LinkedHashSet<>();
        String fixedId = fixed == null ? "" : fixed.trim().replaceFirst("^<@(.*)>$", "$1");
        if (!fixedId.isEmpty()) destinations.add(fixedId);
        String custodianId = channelFor(custodian, "");
        if (!custodianId.isEmpty()) destinations.add(custodianId);
        if (destinations.isEmpty() && fallback != null && !fallback.isBlank()) destinations.add(fallback.trim());
        return List.copyOf(destinations);
    }

    /**
     * Mensaje de las CRÍTICAS con el esqueleto pedido: nombre de la vulnerabilidad, CVSS, recomendación de
     * mitigación y rol que debe mitigarla.
     */
    ObjectNode criticalMessage(AgentFindingContext finding, String channel) {
        AgentFindingContext.Analysis analysis = finding.analysis();
        String cvss = finding.cvssScore() == null ? "N/D" : finding.cvssScore().toPlainString();
        String role = analysis.rolResponsable() == null || analysis.rolResponsable().isBlank()
                ? "_Sin rol asignado por el agente: el SOC debe definirlo._"
                : escape(analysis.rolResponsable());
        String asset = finding.assets() == null || finding.assets().isEmpty()
                ? "Activo no inventariado" : finding.assets().get(0).name();

        ObjectNode root = objectMapper.createObjectNode();
        root.put("channel", channel);
        root.put("text", ":rotating_light: Argus: vulnerabilidad CRÍTICA – " + finding.title() + " (CVSS " + cvss + ")");
        ArrayNode blocks = root.putArray("blocks");

        blocks.addObject().put("type", "header").putObject("text").put("type", "plain_text")
                .put("text", ":rotating_light: Vulnerabilidad CRÍTICA");

        section(blocks, "*Nombre de la vulnerabilidad*\n" + escape(truncate(finding.title(), 500))
                + (finding.cveId() == null ? "" : " (" + escape(finding.cveId()) + ")"));

        ObjectNode fields = blocks.addObject().put("type", "section");
        ArrayNode list = fields.putArray("fields");
        field(list, "*CVSS*\n" + cvss);
        field(list, "*Rol que debe mitigarla*\n" + role);

        section(blocks, "*Recomendación de mitigación*\n" + escape(truncate(analysis.recomendacionMitigacion(), 2800)));

        ObjectNode context = blocks.addObject().put("type", "context");
        context.putArray("elements").addObject().put("type", "mrkdwn")
                .put("text", "Activo: " + escape(asset) + " · Plazo: " + sla(Vulnerability.Severity.CRITICAL)
                        + " · Hallazgo `" + finding.id() + "` · <" + dashboardUrl + "|Abrir en Argus>");
        return root;
    }

    /** Escapa &, < y > (Slack los usa para menciones y enlaces): el texto del agente o de Nessus no puede pingear a nadie. */
    static String escape(String value) {
        if (value == null) return "";
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    static String sla(Vulnerability.Severity severity) {
        return switch (severity) {
            case CRITICAL -> "24–48 h";
            case HIGH -> "7 días";
            default -> "15–30 días o monitoreo";
        };
    }

    ObjectNode message(AgentFindingContext finding, String channel) {
        AgentFindingContext.Analysis analysis = finding.analysis();
        Vulnerability.Severity severity = AgentGatewayService.parsePriority(analysis.prioridad());
        String asset = finding.assets() == null || finding.assets().isEmpty()
                ? "Activo no inventariado" : finding.assets().get(0).name();
        String emoji = severity == Vulnerability.Severity.CRITICAL ? ":rotating_light:" : ":warning:";
        String mention = analysis.slackTargetUser() != null && !analysis.slackTargetUser().isBlank()
                && !channelFor(analysis.slackTargetUser(), "").isEmpty()
                ? "<@" + channelFor(analysis.slackTargetUser(), "") + "> " : "";

        ObjectNode root = objectMapper.createObjectNode();
        root.put("channel", channel);
        root.put("text", emoji + " Argus: " + analysis.prioridad() + " – " + finding.title() + " (" + asset + ")");
        ArrayNode blocks = root.putArray("blocks");

        ObjectNode header = blocks.addObject().put("type", "header");
        header.putObject("text").put("type", "plain_text").put("text",
                truncate(emoji + " Prioridad " + analysis.prioridad() + ": " + finding.title(), 150));

        ObjectNode fields = blocks.addObject().put("type", "section");
        ArrayNode list = fields.putArray("fields");
        field(list, "*Activo*\n" + asset);
        field(list, "*Acción*\n" + analysis.accion());
        field(list, "*Plazo (SLA)*\n" + sla(severity));
        field(list, "*CVE / CVSS*\n" + (finding.cveId() == null ? "Sin CVE" : finding.cveId())
                + " / " + (finding.cvssScore() == null ? "N/D" : finding.cvssScore()));

        section(blocks, mention + "*Justificación*\n" + truncate(analysis.justificacionTecnica(), 2800));
        section(blocks, "*Mitigación recomendada*\n" + truncate(analysis.recomendacionMitigacion(), 2800));

        ObjectNode context = blocks.addObject().put("type", "context");
        context.putArray("elements").addObject().put("type", "mrkdwn")
                .put("text", "Hallazgo `" + finding.id() + "` · <" + dashboardUrl + "|Abrir en el dashboard de Argus>");
        return root;
    }

    private static void field(ArrayNode fields, String text) {
        fields.addObject().put("type", "mrkdwn").put("text", truncate(text, 1900));
    }

    private static void section(ArrayNode blocks, String text) {
        blocks.addObject().put("type", "section").putObject("text").put("type", "mrkdwn").put("text", text);
    }

    private static String truncate(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max - 1) + "…";
    }
}
