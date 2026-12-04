package org.acme.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import org.acme.domain.entity.Asset;
import org.acme.domain.entity.AssetIp;
import org.acme.domain.entity.Vulnerability;
import org.acme.rest.dto.agent.AgentAnalysisRequest;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.acme.rest.dto.agent.AssetLookupResponse;
import org.acme.security.AnalysisSigner;

import java.text.Normalizer;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Puerta de entrada del agente de IA al resto de Argus (MySQL, inventario de activos, STIX).
 *
 * <p>La usan los endpoints {@code /api/v1/agent/*} (agente externo) y la usará {@code AgentOrchestratorService}
 * cuando el backend llame a la API de Claude: las mismas operaciones se exponen como herramientas (tool use).
 *
 * <p>Regla de diseño (contexto.md): la prioridad la calcula código determinista ({@code RiskEvaluator}); el agente
 * valida, justifica y redacta. Aquí solo se valida el formato y se persiste.
 */
@ApplicationScoped
public class AgentGatewayService {
    static final int DEFAULT_LIMIT = 20;
    static final int MAX_LIMIT = 100;

    @Inject
    EntityManager entityManager;

    @Inject
    AnalysisSigner analysisSigner;

    public record AnalysisIntegrity(boolean signed, boolean verified, String signature) {}

    /** Hallazgos sin análisis de la IA (PENDING) y aún activos para el SOC; primero los de mayor CVSS. */
    @Transactional
    public List<AgentFindingContext> pending(Integer limit) {
        int size = limit == null ? DEFAULT_LIMIT : Math.max(1, Math.min(MAX_LIMIT, limit));
        return entityManager.createQuery(
                        "select v from Vulnerability v where v.iaSeverityLabel = :pending and v.status in :active "
                                + "order by v.cvssScore desc nulls last, v.createdAt asc", Vulnerability.class)
                .setParameter("pending", Vulnerability.Severity.PENDING)
                .setParameter("active", List.of(Vulnerability.Status.OPEN, Vulnerability.Status.IN_PROGRESS))
                .setMaxResults(size)
                .getResultStream()
                .map(AgentGatewayService::toContext)
                .toList();
    }

    @Transactional
    public Optional<AgentFindingContext> context(String id) {
        return Optional.ofNullable(entityManager.find(Vulnerability.class, id)).map(AgentGatewayService::toContext);
    }

    /**
     * Guarda la decisión del agente. La severidad del dashboard deja de ser provisional y su recomendación
     * reemplaza a la de Nessus. El estado del SOC no se toca (aunque la acción sea "Ignorar": lo decide el SOC).
     */
    @Transactional
    public Optional<AgentFindingContext> recordAnalysis(String id, AgentAnalysisRequest analysis) {
        Vulnerability.Severity severity = parsePriority(analysis.prioridad());
        Vulnerability.AgentAction action = parseAction(analysis.accion());

        Vulnerability vulnerability = entityManager.find(Vulnerability.class, id);
        if (vulnerability == null) return Optional.empty();

        vulnerability.iaSeverityLabel = severity;
        vulnerability.iaAction = action;
        vulnerability.iaJustification = analysis.justificacionTecnica().trim();
        vulnerability.iaRecommendation = analysis.recomendacionMitigacion().trim();
        String target = analysis.slackTargetUser();
        vulnerability.iaSlackTarget = target == null || target.isBlank() ? null : target.trim();
        vulnerability.iaAnalyzedAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        vulnerability.iaEvidenceSignature = analysisSigner.sign(vulnerability);
        // TODO: publicar en analyzed-risks para que SlackNotifierClient avise al custodio si supera el umbral.
        return Optional.of(toContext(vulnerability));
    }

    @Transactional
    public Optional<AnalysisIntegrity> analysisIntegrity(String id) {
        return Optional.ofNullable(entityManager.find(Vulnerability.class, id))
                .map(v -> new AnalysisIntegrity(v.iaEvidenceSignature != null, analysisSigner.verify(v),
                        v.iaEvidenceSignature));
    }

    /** Resuelve el activo dueño de un IP:puerto con las mismas reglas que el ingest de Nessus. */
    @Transactional
    public AssetLookupResponse lookupAsset(String ip, Integer port) {
        if (ip == null || ip.isBlank()) throw new InvalidRequestException("ip is required");
        if (port != null && (port < 0 || port > 65535)) throw new InvalidRequestException("port must be 0-65535");
        String address = ip.trim();
        List<AssetIp> rows = entityManager.createQuery(
                        "select ai from AssetIp ai join fetch ai.asset where ai.ipAddress = :ip", AssetIp.class)
                .setParameter("ip", address)
                .getResultList();
        AssetMatcher.Match match = AssetMatcher.match(rows, port);
        return new AssetLookupResponse(address, port, match.resolution().name(),
                match.asset() == null ? null : toAsset(match.asset()));
    }

    // ------------------------------------------------------------------ mapeo

    static AgentFindingContext toContext(Vulnerability v) {
        return new AgentFindingContext(
                v.id,
                v.findingKey,
                v.title,
                v.technology,
                VulnerabilityMapper.status(v.status),
                lower(v.scannerRisk),
                lower(v.iaSeverityLabel == null ? Vulnerability.Severity.PENDING : v.iaSeverityLabel),
                v.cveId,
                v.cvssScore,
                v.epssScore,
                v.solution,
                v.createdAt == null ? null : v.createdAt.toInstant(ZoneOffset.UTC),
                v.lastSeenAt,
                v.lastScanId,
                v.assets.stream().sorted(Comparator.comparing(a -> a.id)).map(AgentGatewayService::toAsset).toList(),
                analysis(v),
                v.stixPayload);
    }

    static AgentFindingContext.Asset toAsset(Asset asset) {
        List<String> endpoints = asset.ipAddresses.stream()
                .map(ip -> ip.port == null ? ip.ipAddress : ip.ipAddress + ":" + ip.port)
                .sorted()
                .toList();
        return new AgentFindingContext.Asset(asset.id, asset.name,
                asset.criticality == null ? null : asset.criticality.name(), asset.responsibleTeam, endpoints);
    }

    private static AgentFindingContext.Analysis analysis(Vulnerability v) {
        if (v.iaAnalyzedAt == null) return null;
        return new AgentFindingContext.Analysis(
                priorityLabel(v.iaSeverityLabel),
                actionLabel(v.iaAction),
                v.iaJustification,
                v.iaRecommendation,
                v.iaSlackTarget,
                v.iaAnalyzedAt);
    }

    // ------------------------------------------------------------------ vocabulario del agente

    static Vulnerability.Severity parsePriority(String raw) {
        return switch (normalize(raw)) {
            case "CRITICA", "CRITICAL" -> Vulnerability.Severity.CRITICAL;
            case "ALTA", "HIGH" -> Vulnerability.Severity.HIGH;
            case "MEDIA", "MEDIUM" -> Vulnerability.Severity.MEDIUM;
            case "BAJA", "LOW" -> Vulnerability.Severity.LOW;
            default -> throw new InvalidRequestException(
                    "Unknown prioridad '" + raw + "'. Expected CRITICA, ALTA, MEDIA or BAJA");
        };
    }

    static Vulnerability.AgentAction parseAction(String raw) {
        return switch (normalize(raw)) {
            case "PARCHEAR", "PATCH" -> Vulnerability.AgentAction.PATCH;
            case "MONITOREAR", "MONITOR" -> Vulnerability.AgentAction.MONITOR;
            case "IGNORAR", "IGNORE" -> Vulnerability.AgentAction.IGNORE;
            default -> throw new InvalidRequestException(
                    "Unknown accion '" + raw + "'. Expected Parchear, Monitorear or Ignorar");
        };
    }

    static String priorityLabel(Vulnerability.Severity severity) {
        if (severity == null) return null;
        return switch (severity) {
            case CRITICAL -> "CRITICA";
            case HIGH -> "ALTA";
            case MEDIUM -> "MEDIA";
            case LOW -> "BAJA";
            case PENDING -> null;
        };
    }

    static String actionLabel(Vulnerability.AgentAction action) {
        if (action == null) return null;
        return switch (action) {
            case PATCH -> "Parchear";
            case MONITOR -> "Monitorear";
            case IGNORE -> "Ignorar";
        };
    }

    private static String normalize(String raw) {
        if (raw == null) return "";
        return Normalizer.normalize(raw.trim(), Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .toUpperCase(Locale.ROOT);
    }

    private static String lower(Enum<?> value) {
        return value == null ? null : value.name().toLowerCase(Locale.ROOT);
    }
}
