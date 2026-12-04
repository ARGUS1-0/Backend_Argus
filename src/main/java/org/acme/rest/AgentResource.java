package org.acme.rest;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.inject.Inject;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import org.acme.agent.AgentOrchestratorService;
import org.acme.client.ItopClient;
import org.acme.client.SlackClient;
import org.acme.rest.dto.agent.AgentAnalysisRequest;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.acme.rest.dto.agent.AssetLookupResponse;
import org.acme.service.AgentGatewayService;
import org.eclipse.microprofile.openapi.annotations.Operation;

import java.util.List;

/**
 * Endpoints intermedios del agente de IA. Autenticación: {@code X-Argus-Agent-Key: <ARGUS_AGENT_API_KEY>}
 * (servicio) o un ID token de Firebase (para probar desde Swagger). JSON en snake_case, como Kafka.
 *
 * <pre>
 * GET  /api/v1/agent/findings/pending?limit=20  hallazgos por analizar, con STIX crudo
 * GET  /api/v1/agent/findings/{id}              contexto completo de un hallazgo
 * GET  /api/v1/agent/findings/{id}/stix         solo el bundle STIX 2.1
 * POST /api/v1/agent/findings/{id}/analysis     guarda la salida del agente (prioridad, acción...)
 * GET  /api/v1/agent/assets/lookup?ip=&port=    activo de Lyft dueño de un IP:puerto
 * </pre>
 */
@Path("/api/v1/agent")
@Produces(MediaType.APPLICATION_JSON)
public class AgentResource {

    @Inject
    AgentGatewayService gateway;

    @Inject
    AgentOrchestratorService orchestrator;

    @Inject
    ItopClient itop;

    @Inject
    SlackClient slack;

    @ConfigProperty(name = "argus.claude.model")
    String model;

    @ConfigProperty(name = "argus.agent.auto.enabled", defaultValue = "true")
    boolean autoEnabled;

    /** Qué partes del flujo están configuradas (sin exponer secretos). */
    public record Status(boolean claudeEnabled, String model, boolean autoAnalysis, boolean itopConfigured,
                         boolean slackConfigured) {
    }

    @GET
    @Path("/status")
    @Operation(summary = "Which parts of the agent flow are configured (Claude, auto-analysis, iTop, Slack)")
    public Status status() {
        return new Status(orchestrator.available(), model, autoEnabled && orchestrator.available(),
                itop.configured(), slack.configured());
    }

    @GET
    @Path("/findings/pending")
    @Operation(summary = "Findings still waiting for the agent (ia severity PENDING, status open/in_progress), highest CVSS first")
    public List<AgentFindingContext> pending(@QueryParam("limit") Integer limit) {
        return gateway.pending(limit);
    }

    @GET
    @Path("/findings/{id}")
    @Operation(summary = "Full context of a finding for the agent: scan data, affected assets, last analysis and raw STIX 2.1 bundle")
    public AgentFindingContext context(@PathParam("id") String id) {
        return gateway.context(id).orElseThrow(() -> notFound(id));
    }

    @GET
    @Path("/findings/{id}/stix")
    @Operation(summary = "Raw STIX 2.1 bundle of a finding")
    public JsonNode stix(@PathParam("id") String id) {
        return gateway.context(id).map(AgentFindingContext::stix).orElseThrow(() -> notFound(id));
    }

    @GET
    @Path("/findings/{id}/analysis/integrity")
    @Operation(summary = "Verify the backend signature on the stored analysis receipt")
    public AgentGatewayService.AnalysisIntegrity analysisIntegrity(@PathParam("id") String id) {
        return gateway.analysisIntegrity(id).orElseThrow(() -> notFound(id));
    }

    @POST
    @Path("/findings/{id}/analysis")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(summary = "Store the agent decision (prioridad, accion, justificacion_tecnica, recomendacion_mitigacion, slack_target_user)")
    public AgentFindingContext analysis(@PathParam("id") String id, @Valid @NotNull AgentAnalysisRequest body) {
        return gateway.recordAnalysis(id, body).orElseThrow(() -> notFound(id));
    }

    @GET
    @Path("/assets/lookup")
    @Operation(summary = "Resolve the Lyft asset that owns an IP:port (same rules as the Nessus ingest)")
    public AssetLookupResponse lookupAsset(@QueryParam("ip") String ip, @QueryParam("port") Integer port) {
        return gateway.lookupAsset(ip, port);
    }

    private static NotFoundException notFound(String id) {
        return new NotFoundException("Vulnerability " + id + " not found");
    }
}
