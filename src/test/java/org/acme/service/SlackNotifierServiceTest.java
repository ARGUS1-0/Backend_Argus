package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import org.acme.client.SlackClient;
import org.acme.domain.entity.NotificationLog;
import org.acme.domain.entity.Vulnerability;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class SlackNotifierServiceTest {
    private SlackNotifierService service;
    private SlackClient slack;
    private EntityManager entityManager;

    @BeforeEach
    void setUp() {
        slack = mock(SlackClient.class);
        entityManager = mock(EntityManager.class);
        service = new SlackNotifierService();
        service.slack = slack;
        service.entityManager = entityManager;
        service.objectMapper = new ObjectMapper();
        service.defaultChannel = Optional.of("#argus-alertas");
        service.minPriority = "HIGH";
        service.dashboardUrl = "http://localhost:3000/dashboard";
    }

    @Test
    void thresholdAndChannelRules() {
        assertTrue(SlackNotifierService.meetsThreshold(Vulnerability.Severity.CRITICAL, "HIGH"));
        assertFalse(SlackNotifierService.meetsThreshold(Vulnerability.Severity.MEDIUM, "high"));
        assertEquals("U0123ABCD", SlackNotifierService.channelFor("@U0123ABCD", "#x"));
        assertEquals("U0123ABCD", SlackNotifierService.channelFor("<@U0123ABCD>", "#x"));
        assertEquals("#x", SlackNotifierService.channelFor("@custodio_transporte", "#x"));
        assertEquals("#x", SlackNotifierService.channelFor(null, "#x"));
    }

    @Test
    void criticalFindingIsSentAsBlockKitDmToTheCustodian() {
        when(slack.configured()).thenReturn(true);
        when(slack.postMessage(any())).thenReturn(new SlackClient.Result(true, "ts=1"));

        assertEquals(SlackNotifierService.Outcome.SENT, service.notifyIfNeeded(finding("CRITICA", "U0123ABCD")));

        ArgumentCaptor<JsonNode> message = ArgumentCaptor.forClass(JsonNode.class);
        verify(slack).postMessage(message.capture());
        assertEquals("U0123ABCD", message.getValue().get("channel").asText());
        assertEquals("header", message.getValue().get("blocks").get(0).get("type").asText());
        assertTrue(message.getValue().toString().contains("24–48 h"));
        assertEquals(NotificationLog.DeliveryStatus.DELIVERED, persistedLog().deliveryStatus);
    }

    @Test
    void withoutTokenItOnlyRecordsTheNotification() {
        when(slack.configured()).thenReturn(false);

        assertEquals(SlackNotifierService.Outcome.NOT_CONFIGURED, service.notifyIfNeeded(finding("ALTA", null)));
        verify(slack, never()).postMessage(any());
        NotificationLog log = persistedLog();
        assertEquals(NotificationLog.DeliveryStatus.PENDING_RETRY, log.deliveryStatus);
        assertEquals("#argus-alertas", log.destination);
    }

    @Test
    void belowThresholdIsNotNotified() {
        assertEquals(SlackNotifierService.Outcome.SKIPPED_BELOW_THRESHOLD, service.notifyIfNeeded(finding("MEDIA", null)));
        verifyNoInteractions(slack);
        verify(entityManager, never()).persist(any());
    }

    private NotificationLog persistedLog() {
        ArgumentCaptor<NotificationLog> captor = ArgumentCaptor.forClass(NotificationLog.class);
        verify(entityManager).persist(captor.capture());
        return captor.getValue();
    }

    private static AgentFindingContext finding(String priority, String slackTarget) {
        return new AgentFindingContext("v-1", "nessus:100634:10.128.0.10:6379",
                "Redis Server Unprotected by Password Authentication", "Redis", "open", "critical", "critical",
                null, new BigDecimal("9.8"), null, null, null, null, null,
                List.of(new AgentFindingContext.Asset(3, "Redis Sesiones – Transporte", "CRITICAL", "Transporte",
                        List.of("10.128.0.10:6379"))),
                new AgentFindingContext.Analysis(priority, "Parchear", "Sin autenticación.", "Habilitar requirepass.",
                        slackTarget, Instant.now()),
                null);
    }
}
