package org.acme.agent;

import com.anthropic.client.AnthropicClient;
import com.anthropic.core.ObjectMappers;
import com.anthropic.models.messages.Message;
import com.anthropic.models.messages.MessageCreateParams;
import com.anthropic.services.blocking.MessageService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.acme.service.AgentGatewayService;
import org.acme.service.SlackNotifierService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Ciclo del agente con respuestas de Claude simuladas (sin red ni API key). */
class AgentOrchestratorServiceTest {
    private static final String STIX = """
            {"type":"bundle","id":"bundle--1","objects":[
              {"type":"infrastructure","spec_version":"2.1","id":"infrastructure--1","name":"10.128.0.10:6379/tcp"}]}""";

    private AgentOrchestratorService service;
    private MessageService messages;
    private AgentTools tools;
    private SlackNotifierService notifier;
    private final ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());

    @BeforeEach
    void setUp() throws Exception {
        AgentGatewayService gateway = mock(AgentGatewayService.class);
        when(gateway.context("v-1")).thenReturn(Optional.of(context(null)));
        tools = mock(AgentTools.class);
        notifier = mock(SlackNotifierService.class);
        when(notifier.notifyIfNeeded(any())).thenReturn(SlackNotifierService.Outcome.NOT_CONFIGURED);

        AnthropicClient client = mock(AnthropicClient.class);
        messages = mock(MessageService.class);
        when(client.messages()).thenReturn(messages);

        service = new AgentOrchestratorService();
        service.client = client;
        service.gateway = gateway;
        service.tools = tools;
        service.notifier = notifier;
        service.objectMapper = mapper;
        service.systemPrompt = "prompt";
        service.model = "claude-opus-5-5";
        service.effort = "medium";
        service.maxTurns = 4;
        service.fallbacks = "default";
    }

    @Test
    void sendsRawStixQueriesItopThenSubmitsAndNotifies() throws Exception {
        when(messages.create(any(MessageCreateParams.class))).thenReturn(
                toolUse("t1", "itop_find_asset", "{\"ip\":\"10.128.0.10\",\"port\":6379}"),
                toolUse("t2", "submit_analysis", "{\"prioridad\":\"CRITICA\",\"accion\":\"Parchear\","
                        + "\"justificacion_tecnica\":\"x\",\"recomendacion_mitigacion\":\"y\",\"slack_target_user\":null}"));
        when(tools.execute(eq("v-1"), eq("itop_find_asset"), any()))
                .thenReturn(new AgentTools.Outcome("{\"itop\":{\"count\":1}}", false, null));
        AgentFindingContext saved = context(new AgentFindingContext.Analysis(
                "CRITICA", "Parchear", "x", "y", null, null, Instant.now()));
        when(tools.execute(eq("v-1"), eq("submit_analysis"), any()))
                .thenReturn(new AgentTools.Outcome("{\"saved\":true}", false, saved));

        AgentOrchestratorService.Run run = service.analyze("v-1");

        assertEquals(2, run.turns());
        assertSame(saved, run.finding());
        verify(notifier).notifyIfNeeded(saved);

        ArgumentCaptor<MessageCreateParams> captor = ArgumentCaptor.forClass(MessageCreateParams.class);
        verify(messages, times(2)).create(captor.capture());
        MessageCreateParams first = captor.getAllValues().get(0);
        String userText = first.messages().get(0).content().string().orElseThrow();
        assertTrue(userText.contains("<finding_context>"));
        assertTrue(userText.contains("infrastructure--1"), "el bundle STIX va crudo al agente");
        assertEquals(3, first.tools().orElseThrow().size());
        // Segunda llamada: user, assistant(tool_use), user(tool_result)
        assertEquals(3, captor.getAllValues().get(1).messages().size());
        assertFalse(service.isRunning("v-1"));
    }

    @Test
    void remindsOnceAndFailsIfTheAgentNeverSubmits() throws Exception {
        when(messages.create(any(MessageCreateParams.class))).thenReturn(text("Lo pensaré."), text("Sigo pensando."));

        AgentException ex = assertThrows(AgentException.class, () -> service.analyze("v-1"));
        assertEquals(AgentException.Kind.FAILED, ex.kind());
        verify(messages, times(2)).create(any(MessageCreateParams.class));
        verifyNoInteractions(notifier);
    }

    @Test
    void refusalAndMissingKeyAreReported() throws Exception {
        when(messages.create(any(MessageCreateParams.class))).thenReturn(message(
                "[{\"type\":\"text\",\"text\":\"\"}]", "refusal"));
        assertEquals(AgentException.Kind.FAILED,
                assertThrows(AgentException.class, () -> service.analyze("v-1")).kind());

        service.client = null;
        assertEquals(AgentException.Kind.UNAVAILABLE,
                assertThrows(AgentException.class, () -> service.analyze("v-1")).kind());
    }

    private AgentFindingContext context(AgentFindingContext.Analysis analysis) throws Exception {
        JsonNode stix = mapper.readTree(STIX);
        return new AgentFindingContext("v-1", "nessus:100634:10.128.0.10:6379", "Redis sin contraseña", "Redis",
                "open", "critical", analysis == null ? "pending" : "critical", null, null, null, null, null, null,
                null, List.of(), analysis, stix);
    }

    private static Message toolUse(String id, String name, String inputJson) throws Exception {
        return message("[{\"type\":\"tool_use\",\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"input\":"
                + inputJson + "}]", "tool_use");
    }

    private static Message text(String text) throws Exception {
        return message("[{\"type\":\"text\",\"text\":\"" + text + "\"}]", "end_turn");
    }

    private static Message message(String content, String stopReason) throws Exception {
        return ObjectMappers.jsonMapper().readValue("{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\","
                + "\"model\":\"claude-opus-5-5\",\"content\":" + content + ",\"stop_reason\":\"" + stopReason + "\","
                + "\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}", Message.class);
    }
}
