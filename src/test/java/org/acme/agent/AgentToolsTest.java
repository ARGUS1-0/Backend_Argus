package org.acme.agent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.acme.client.ItopClient;
import org.acme.rest.dto.agent.AgentAnalysisRequest;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.acme.rest.dto.agent.AssetLookupResponse;
import org.acme.service.AgentGatewayService;
import org.acme.service.InvalidRequestException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AgentToolsTest {
    private final ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());
    private AgentTools tools;
    private ItopClient itop;
    private AgentGatewayService gateway;

    @BeforeEach
    void setUp() {
        itop = mock(ItopClient.class);
        gateway = mock(AgentGatewayService.class);
        when(gateway.lookupAsset("10.128.0.10", 6379))
                .thenReturn(new AssetLookupResponse("10.128.0.10", 6379, "NOT_FOUND", null));
        tools = new AgentTools();
        tools.itop = itop;
        tools.gateway = gateway;
        tools.objectMapper = mapper;
    }

    @Test
    void definitionsAreStrictAndStable() {
        assertEquals(List.of("itop_find_asset", "itop_query", "submit_analysis"),
                AgentTools.definitions().stream().map(t -> t.name()).toList());
        assertTrue(AgentTools.definitions().stream().allMatch(t -> t.strict().orElse(false)));
    }

    @Test
    void findAssetFallsBackToLocalInventoryWithoutItop() throws Exception {
        when(itop.configured()).thenReturn(false);

        AgentTools.Outcome outcome = tools.execute("v-1", "itop_find_asset", json("{\"ip\":\"10.128.0.10\",\"port\":6379}"));

        assertFalse(outcome.error());
        JsonNode result = mapper.readTree(outcome.content());
        assertTrue(result.has("itop_error"));
        assertEquals("NOT_FOUND", result.path("local_inventory").path("resolution").asText());
        verify(itop, never()).findAsset(any(), any());
    }

    @Test
    void itopErrorsGoBackToClaudeAsToolErrors() throws Exception {
        when(itop.query(anyString())).thenThrow(new ItopClient.ItopException("Class User is not allowed"));

        AgentTools.Outcome outcome = tools.execute("v-1", "itop_query", json("{\"oql\":\"SELECT User\"}"));

        assertTrue(outcome.error());
        assertTrue(outcome.content().contains("not allowed"));
    }

    @Test
    void submitAlwaysWritesTheFindingChosenByTheOrchestrator() throws Exception {
        AgentFindingContext saved = new AgentFindingContext("v-1", null, "t", null, "open", null, "critical", null,
                null, null, null, null, null, null, List.of(),
                new AgentFindingContext.Analysis("CRITICA", "Parchear", "x", "y", null, null, Instant.now()), null);
        when(gateway.recordAnalysis(eq("v-1"), any())).thenReturn(Optional.of(saved));

        AgentTools.Outcome outcome = tools.execute("v-1", "submit_analysis", json("""
                {"prioridad":"CRITICA","accion":"Parchear","justificacion_tecnica":"x",
                 "recomendacion_mitigacion":"y","slack_target_user":"U0123ABCD",
                 "rol_responsable":"Administrador de bases de datos"}"""));

        assertSame(saved, outcome.submitted());
        ArgumentCaptor<AgentAnalysisRequest> captor = ArgumentCaptor.forClass(AgentAnalysisRequest.class);
        verify(gateway).recordAnalysis(eq("v-1"), captor.capture());
        assertEquals("U0123ABCD", captor.getValue().slackTargetUser());
        assertEquals("Administrador de bases de datos", captor.getValue().rolResponsable());
    }

    @Test
    void invalidSubmitIsReturnedForCorrection() throws Exception {
        assertTrue(tools.execute("v-1", "submit_analysis", json("{\"prioridad\":\"CRITICA\"}")).error());

        when(gateway.recordAnalysis(eq("v-1"), any())).thenThrow(new InvalidRequestException("Unknown prioridad"));
        AgentTools.Outcome outcome = tools.execute("v-1", "submit_analysis", json("""
                {"prioridad":"URGENTE","accion":"Parchear","justificacion_tecnica":"x",
                 "recomendacion_mitigacion":"y","slack_target_user":null}"""));
        assertTrue(outcome.error());
        assertNull(outcome.submitted());
    }

    private JsonNode json(String raw) throws Exception {
        return mapper.readTree(raw);
    }
}
