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
        service.criticalUser = Optional.empty();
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

    @Test
    void criticalGoesToTheFixedPersonAndTheCustodianWithTheSkeleton() {
        service.criticalUser = Optional.of("U0SOCLEAD1");
        when(slack.configured()).thenReturn(true);
        when(slack.postMessage(any())).thenReturn(new SlackClient.Result(true, "ts=1"));

        assertEquals(SlackNotifierService.Outcome.SENT,
                service.notifyIfNeeded(finding("CRITICA", "U0123ABCD", "Administrador de bases de datos")));

        ArgumentCaptor<JsonNode> messages = ArgumentCaptor.forClass(JsonNode.class);
        verify(slack, times(2)).postMessage(messages.capture());
        assertEquals(List.of("U0SOCLEAD1", "U0123ABCD"),
                messages.getAllValues().stream().map(m -> m.get("channel").asText()).toList());

        String body = messages.getValue().toString();
        assertTrue(body.contains("Nombre de la vulnerabilidad"));
        assertTrue(body.contains("Redis Server Unprotected by Password Authentication"));
        assertTrue(body.contains("*CVSS*\\n9.8"));
        assertTrue(body.contains("Recomendación de mitigación"));
        assertTrue(body.contains("Habilitar requirepass."));
        assertTrue(body.contains("Rol que debe mitigarla"));
        assertTrue(body.contains("Administrador de bases de datos"));
        verify(entityManager, times(2)).persist(any(NotificationLog.class));
    }

    @Test
    void criticalDestinationsRules() {
        // Persona fija y custodio, sin repetir.
        assertEquals(List.of("U0SOCLEAD1", "U0123ABCD"),
                SlackNotifierService.criticalDestinations("U0SOCLEAD1", "@U0123ABCD", "#argus-alertas"));
        assertEquals(List.of("U0123ABCD"),
                SlackNotifierService.criticalDestinations("<@U0123ABCD>", "U0123ABCD", "#argus-alertas"));
        // Sin custodio: solo la persona fija (no el canal por defecto).
        assertEquals(List.of("U0SOCLEAD1"),
                SlackNotifierService.criticalDestinations("U0SOCLEAD1", null, "#argus-alertas"));
        // Sin persona fija ni custodio: el canal por defecto.
        assertEquals(List.of("#argus-alertas"), SlackNotifierService.criticalDestinations("", "@nombre", "#argus-alertas"));
        assertEquals(List.of(), SlackNotifierService.criticalDestinations("", null, ""));
    }

    @Test
    void criticalMessageEscapesTextAndExplainsAMissingRole() {
        AgentFindingContext finding = finding("CRITICA", null, null);
        AgentFindingContext risky = new AgentFindingContext(finding.id(), finding.findingKey(), "<!channel> Redis",
                finding.technology(), finding.status(), finding.scannerRisk(), finding.iaSeverity(), finding.cveId(),
                finding.cvssScore(), finding.epssScore(), finding.nessusSolution(), finding.firstSeenAt(),
                finding.lastSeenAt(), finding.lastScanId(), finding.assets(),
                new AgentFindingContext.Analysis("CRITICA", "Parchear", "x", "Paso 1 <@U999> & listo", null, null,
                        Instant.now()), null);

        String body = service.criticalMessage(risky, "U0SOCLEAD1").get("blocks").toString();

        assertFalse(body.contains("<!channel>"));
        assertTrue(body.contains("&lt;!channel&gt; Redis"));
        assertTrue(body.contains("Paso 1 &lt;@U999&gt; &amp; listo"));
        assertTrue(body.contains("Sin rol asignado por el agente"));
    }

    @Test
    void highKeepsTheUsualCustodianMessage() {
        service.criticalUser = Optional.of("U0SOCLEAD1");
        when(slack.configured()).thenReturn(true);
        when(slack.postMessage(any())).thenReturn(new SlackClient.Result(true, "ts=1"));

        service.notifyIfNeeded(finding("ALTA", "U0123ABCD"));

        ArgumentCaptor<JsonNode> message = ArgumentCaptor.forClass(JsonNode.class);
        verify(slack).postMessage(message.capture());
        assertEquals("U0123ABCD", message.getValue().get("channel").asText());
        assertTrue(message.getValue().toString().contains("Prioridad ALTA"));
    }

    private NotificationLog persistedLog() {
        ArgumentCaptor<NotificationLog> captor = ArgumentCaptor.forClass(NotificationLog.class);
        verify(entityManager).persist(captor.capture());
        return captor.getValue();
    }

    private static AgentFindingContext finding(String priority, String slackTarget) {
        return finding(priority, slackTarget, null);
    }

    private static AgentFindingContext finding(String priority, String slackTarget, String role) {
        return new AgentFindingContext("v-1", "nessus:100634:10.128.0.10:6379",
                "Redis Server Unprotected by Password Authentication", "Redis", "open", "critical", "critical",
                null, new BigDecimal("9.8"), null, null, null, null, null,
                List.of(new AgentFindingContext.Asset(3, "Redis Sesiones – Transporte", "CRITICAL", "Transporte",
                        List.of("10.128.0.10:6379"))),
                new AgentFindingContext.Analysis(priority, "Parchear", "Sin autenticación.", "Habilitar requirepass.",
                        slackTarget, role, Instant.now()),
                null);
    }
}
