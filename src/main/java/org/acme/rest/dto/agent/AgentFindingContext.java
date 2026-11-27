package org.acme.rest.dto.agent;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

/**
 * Todo lo que el agente necesita para priorizar un hallazgo: datos del escaneo, activos de Lyft afectados,
 * el análisis previo (si existe) y el bundle STIX 2.1 crudo tal como llegó por {@code nessus-raw-events}.
 *
 * <p>JSON en snake_case, igual que los eventos de Kafka (docs/kafka-stix-contract.md).
 *
 * @param scannerRisk riesgo de Nessus: "low" | "medium" | "high" | "critical" (null si no hay)
 * @param iaSeverity  severidad vigente de la IA: "pending" mientras el agente no la defina
 * @param status      estado del SOC: "open" | "in_progress" | "resolved" | "false_positive"
 * @param analysis    último análisis guardado, o null
 * @param stix        bundle STIX 2.1 (identity, vulnerability, infrastructure, ipv4-addr, relationships)
 */
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AgentFindingContext(
        String id,
        String findingKey,
        String title,
        String technology,
        String status,
        String scannerRisk,
        String iaSeverity,
        String cveId,
        BigDecimal cvssScore,
        BigDecimal epssScore,
        String nessusSolution,
        Instant firstSeenAt,
        Instant lastSeenAt,
        String lastScanId,
        List<Asset> assets,
        Analysis analysis,
        JsonNode stix) {

    /**
     * Activo de Lyft (tabla lyft_assets) ligado al hallazgo por IP + puerto.
     *
     * @param criticality "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
     * @param endpoints   "IP:puerto" o solo "IP" si el activo abarca todo el host
     */
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Asset(Integer id, String name, String criticality, String responsibleTeam, List<String> endpoints) {
    }

    /** Mismo formato que {@link AgentAnalysisRequest}, más la fecha en que se guardó. */
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Analysis(String prioridad, String accion, String justificacionTecnica,
                           String recomendacionMitigacion, String slackTargetUser, String rolResponsable,
                           Instant analyzedAt) {
    }
}
