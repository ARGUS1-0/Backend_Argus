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

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Avisa al custodio del activo por Slack (Block Kit) cuando la prioridad del agente supera el umbral.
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

    @Transactional
    public Outcome notifyIfNeeded(AgentFindingContext finding) {
        AgentFindingContext.Analysis analysis = finding.analysis();
        if (analysis == null) return Outcome.SKIPPED_BELOW_THRESHOLD;
        Vulnerability.Severity severity = AgentGatewayService.parsePriority(analysis.prioridad());
        if (!meetsThreshold(severity, minPriority)) return Outcome.SKIPPED_BELOW_THRESHOLD;

        String channel = channelFor(analysis.slackTargetUser(), defaultChannel.orElse(""));
        ObjectNode message = message(finding, channel);

        Outcome outcome;
        String detail;
        if (!slack.configured()) {
            outcome = Outcome.NOT_CONFIGURED;
            detail = "SLACK_BOT_TOKEN not configured; message not sent";
            LOG.infof("[slack:dry-run] %s %s -> %s", analysis.prioridad(), finding.title(), channel);
        } else if (channel.isBlank()) {
            outcome = Outcome.FAILED;
            detail = "No Slack user ID from the agent and SLACK_DEFAULT_CHANNEL is empty";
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
