package org.acme.rest.dto.agent;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;

/**
 * Respuesta de {@code GET /api/v1/agent/assets/lookup?ip=&port=}.
 *
 * @param resolution "MATCHED" | "NOT_FOUND" | "AMBIGUOUS" (misma semántica que finding.asset.resolution en Kafka)
 * @param asset      solo cuando resolution = MATCHED
 */
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AssetLookupResponse(String ip, Integer port, String resolution, AgentFindingContext.Asset asset) {
}
