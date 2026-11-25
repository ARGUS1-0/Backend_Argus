package org.acme.agent;

import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.acme.service.AgentGatewayService;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Disparador automático: después de cada ingesta, los hallazgos quedan en PENDING y este job los manda al
 * agente en lotes pequeños. Se apoya en MySQL (no en Kafka) para no competir con el consumidor que los guarda.
 */
@ApplicationScoped
public class AgentScheduler {
    private static final Logger LOG = Logger.getLogger(AgentScheduler.class);

    @Inject
    AgentOrchestratorService agent;

    @Inject
    AgentGatewayService gateway;

    @ConfigProperty(name = "argus.agent.auto.enabled", defaultValue = "true")
    boolean enabled;

    @ConfigProperty(name = "argus.agent.auto.batch-size", defaultValue = "3")
    int batchSize;

    @ConfigProperty(name = "argus.agent.auto.max-attempts", defaultValue = "3")
    int maxAttempts;

    /** Intentos fallidos por hallazgo (en memoria: se reinician con la app). */
    final Map<String, Integer> failures = new ConcurrentHashMap<>();

    @Scheduled(every = "${argus.agent.auto.every:30s}", delayed = "20s",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void analyzePending() {
        if (!enabled || !agent.available()) return;

        // Se piden de más para saltar los que ya agotaron sus intentos.
        List<AgentFindingContext> candidates = gateway.pending(batchSize + failures.size()).stream()
                .filter(f -> failures.getOrDefault(f.id(), 0) < maxAttempts)
                .filter(f -> !agent.isRunning(f.id()))
                .limit(batchSize)
                .toList();

        for (AgentFindingContext finding : candidates) {
            try {
                agent.analyze(finding.id());
                failures.remove(finding.id());
            } catch (AgentException ex) {
                if (ex.kind() == AgentException.Kind.BUSY) continue;
                int attempts = failures.merge(finding.id(), 1, Integer::sum);
                LOG.warnf("Agent failed on %s (attempt %d/%d): %s", finding.id(), attempts, maxAttempts, ex.getMessage());
                if (ex.kind() == AgentException.Kind.UNAVAILABLE) return;
            } catch (RuntimeException ex) {
                int attempts = failures.merge(finding.id(), 1, Integer::sum);
                LOG.errorf(ex, "Unexpected agent error on %s (attempt %d/%d)", finding.id(), attempts, maxAttempts);
            }
        }
    }
}
