package org.acme.service;

import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.NotFoundException;
import org.acme.agent.AgentOrchestratorService;
import org.acme.rest.dto.agent.AgentAnalysisRequest;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.util.Locale;

/**
 * Agente simulado: hace el mismo trabajo que {@link AgentOrchestratorService} (contexto → prioridad → guardar →
 * Slack) pero decide con {@link SimulatedRiskEvaluator} en lugar de llamar a Claude. Sirve para la demo sin
 * ANTHROPIC_API_KEY y como el RiskEvaluator determinista que pide contexto.md.
 *
 * <pre>
 * hallazgo PENDING ─► iTop (activo y custodio) ─► Inteligencia de amenazas (componente de Lyft, KEV, tier)
 *   ─► SimulatedRiskEvaluator ─► AgentGatewayService.recordAnalysis (dashboard) ─► Slack al custodio
 * </pre>
 *
 * {@code ARGUS_AGENT_SIMULATED}: off (por defecto) | on | auto (solo si Claude no está configurado).
 * Mientras está activo, el respaldo de alertas sin IA ({@link ScannerAlertService}) se apaga para no avisar dos veces.
 */
@ApplicationScoped
public class SimulatedAgentService {
    private static final Logger LOG = Logger.getLogger(SimulatedAgentService.class);

    @Inject
    AgentGatewayService gateway;

    @Inject
    ThreatIntelContextService threatIntel;

    @Inject
    ScannerAlertService alerts;

    @Inject
    SlackNotifierService notifier;

    @Inject
    AgentOrchestratorService claude;

    @ConfigProperty(name = "argus.agent.simulated", defaultValue = "off")
    String mode = "off";

    @ConfigProperty(name = "argus.agent.simulated-batch", defaultValue = "10")
    int batch = 10;

    public boolean active() {
        String value = mode == null ? "off" : mode.trim().toLowerCase(Locale.ROOT);
        return switch (value) {
            case "on", "true", "always" -> true;
            case "auto" -> claude == null || !claude.available();
            default -> false;
        };
    }

    @Scheduled(every = "${argus.agent.auto.every:30s}", delayed = "20s",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void analyzePending() {
        if (!active()) return;
        for (AgentFindingContext finding : gateway.pending(batch)) {
            try {
                analyze(finding.id());
            } catch (RuntimeException ex) {
                LOG.warnf("Simulated agent failed on %s: %s", finding.id(), ex.getMessage());
            }
        }
    }

    /**
     * Analiza un hallazgo y guarda la decisión. Avisa por Slack solo si el hallazgo no tiene ya un aviso
     * (desde su última reapertura): el botón "Enviar notificación" sirve para reenviar a propósito.
     */
    public AgentFindingContext analyze(String id) {
        AgentFindingContext context = gateway.context(id)
                .orElseThrow(() -> new NotFoundException("Vulnerability " + id + " not found"));

        ScannerAlertService.ItopAsset asset = alerts.lookupAsset(context.findingKey());
        ThreatIntelContextService.ComponentContext ti =
                threatIntel.forFinding(context.title(), context.technology()).orElse(null);
        SimulatedRiskEvaluator.Decision decision = SimulatedRiskEvaluator.evaluate(
                context.cvssScore(), context.scannerRisk(), ti, asset == null ? null : asset.name());

        String recommendation = (context.nessusSolution() == null || context.nessusSolution().isBlank()
                ? "Aplicar el parche o la configuración segura que indique el fabricante."
                : context.nessusSolution().trim())
                + "\nPlazo según el SLA de Argus: " + decision.sla() + ".";

        AgentFindingContext submitted = gateway.recordAnalysis(id, new AgentAnalysisRequest(
                        decision.prioridad(), decision.accion(), decision.justificacion(), recommendation,
                        asset == null ? null : asset.slackId(), decision.rolResponsable()))
                .orElseThrow(() -> new NotFoundException("Vulnerability " + id + " not found"));

        SlackNotifierService.Outcome outcome = null;
        if (!alerts.alreadyNotified(id)) {
            try {
                outcome = notifier.notifyIfNeeded(submitted);
            } catch (RuntimeException ex) {
                LOG.errorf(ex, "Slack notification failed for %s", id);
            }
        }
        LOG.infof("Simulated agent analyzed %s: %s / %s (component=%s, slack=%s)", id, decision.prioridad(),
                decision.accion(), ti == null ? "none" : ti.id(), outcome == null ? "already notified" : outcome);
        return submitted;
    }
}
