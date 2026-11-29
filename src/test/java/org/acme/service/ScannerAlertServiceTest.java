package org.acme.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.acme.agent.AgentOrchestratorService;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class ScannerAlertServiceTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void slackIdComesFromAnyTextFieldOfTheCi() throws Exception {
        var fields = mapper.readTree("""
                {"name":"TRA-01 Redis","managementip":"172.30.0.11",
                 "description":"Cache de sesiones. 172.30.0.11:6379\\nCustodio Slack: U0CJ12345"}""");
        assertEquals("U0CJ12345", ScannerAlertService.slackId(fields));
        assertEquals("W0ABCDEF9", ScannerAlertService.slackId(mapper.readTree("{\"notes\":\"slack id=W0ABCDEF9\"}")));
        assertNull(ScannerAlertService.slackId(mapper.readTree("{\"description\":\"Usuario U0CJ12345 sin etiqueta\"}")),
                "solo acepta IDs etiquetados como Slack");
    }

    @Test
    void endpointComesFromTheFindingKey() {
        assertArrayEquals(new String[]{"172.30.0.11", "6379"}, ScannerAlertService.endpoint("nessus:42:172.30.0.11:6379"));
        assertArrayEquals(new String[]{"172.30.0.11", ""}, ScannerAlertService.endpoint("nessus:42:172.30.0.11:0"));
        assertNull(ScannerAlertService.endpoint("otro-formato"));
    }

    @Test
    void firstItopObjectBecomesTheAsset() throws Exception {
        var result = mapper.readTree("""
                {"objects":[{"class":"Server","fields":{"name":"TRA-01 Redis","business_criticity":"high",
                  "description":"Custodio Slack: U0CJ12345"}}]}""");
        var asset = ScannerAlertService.firstAsset(result, "172.30.0.11:6379");
        assertEquals("TRA-01 Redis", asset.name());
        assertEquals("high", asset.criticality());
        assertEquals("U0CJ12345", asset.slackId());
        assertNull(ScannerAlertService.firstAsset(mapper.readTree("{\"objects\":[]}"), "x"));
    }

    @Test
    void scannerSeverityBecomesThePriorityAndTheCustodianTheTarget() {
        var asset = new ScannerAlertService.ItopAsset("TRA-01 Redis", "high", "U0CJ12345", "172.30.0.11:6379");

        var critical = ScannerAlertService.withScannerAnalysis(finding("critical", "Upgrade Redis."), asset);
        assertEquals("CRITICA", critical.analysis().prioridad());
        assertEquals("U0CJ12345", critical.analysis().slackTargetUser());
        assertEquals("Upgrade Redis.", critical.analysis().recomendacionMitigacion());
        assertTrue(critical.analysis().justificacionTecnica().contains("Nessus"));
        assertEquals("TRA-01 Redis", critical.assets().get(0).name());
        assertEquals("HIGH", critical.assets().get(0).criticality());

        var high = ScannerAlertService.withScannerAnalysis(finding("high", null), null);
        assertEquals("ALTA", high.analysis().prioridad());
        assertNull(high.analysis().slackTargetUser(), "sin custodio va al canal por defecto");
        assertFalse(high.analysis().recomendacionMitigacion().isBlank());
    }

    @Test
    void autoModeOnlyRunsWhenTheAgentIsOff() {
        var service = new ScannerAlertService();
        service.agent = mock(AgentOrchestratorService.class);

        when(service.agent.available()).thenReturn(false);
        assertTrue(service.active());
        when(service.agent.available()).thenReturn(true);
        assertFalse(service.active());

        service.mode = "on";
        assertTrue(service.active());
        service.mode = "off";
        assertFalse(service.active());
    }

    @Test
    void mediumAndLowKeepTheirOwnPriorityForManualAlerts() {
        assertEquals("MEDIA", ScannerAlertService.withScannerAnalysis(finding("medium", null), null).analysis().prioridad());
        assertEquals("BAJA", ScannerAlertService.withScannerAnalysis(finding("low", null), null).analysis().prioridad());
        assertTrue(ScannerAlertService.withScannerAnalysis(finding("medium", null), null)
                .analysis().justificacionTecnica().contains("Medium"));
    }

    @Test
    void agentAnalysisWithoutCustodianTakesTheOneFromItop() {
        var analysis = new AgentFindingContext.Analysis("CRITICA", "Parchear", "j", "r", null, "DBA", null);
        var analyzed = withAnalysis(analysis);
        var asset = new ScannerAlertService.ItopAsset("ERP", "high", "U0CJ12345", "172.30.0.43:6379");

        assertEquals("U0CJ12345", ScannerAlertService.withCustodianFallback(analyzed, asset).analysis().slackTargetUser());
        assertEquals("DBA", ScannerAlertService.withCustodianFallback(analyzed, asset).analysis().rolResponsable());

        var withOwn = withAnalysis(new AgentFindingContext.Analysis("ALTA", "Parchear", "j", "r", "U0AGENT01", null, null));
        assertEquals("U0AGENT01", ScannerAlertService.withCustodianFallback(withOwn, asset).analysis().slackTargetUser(),
                "el custodio que encontró el agente manda");
        assertSame(analyzed, ScannerAlertService.withCustodianFallback(analyzed, null));
    }

    @Test
    void manualMessageExplainsEveryOutcome() {
        var sent = List.of(new ScannerAlertService.Delivery("U0CJ12345", "DELIVERED", "ts=1"),
                new ScannerAlertService.Delivery("U0CRIT001", "DELIVERED", "ts=2"));
        assertEquals("Notificación enviada a U0CJ12345, U0CRIT001.",
                ScannerAlertService.manualMessage(SlackNotifierService.Outcome.SENT, "CRITICA", sent));
        assertTrue(ScannerAlertService.manualMessage(SlackNotifierService.Outcome.SKIPPED_BELOW_THRESHOLD, "MEDIA", List.of())
                .contains("MEDIA"));
        assertTrue(ScannerAlertService.manualMessage(SlackNotifierService.Outcome.NOT_CONFIGURED, "ALTA", List.of())
                .contains("SLACK_BOT_TOKEN"));
        var failed = List.of(new ScannerAlertService.Delivery("U0BAD0001", "FAILED", "channel_not_found"));
        assertTrue(ScannerAlertService.manualMessage(SlackNotifierService.Outcome.FAILED, "ALTA", failed)
                .contains("U0BAD0001 (channel_not_found)"));
    }

    private static AgentFindingContext withAnalysis(AgentFindingContext.Analysis analysis) {
        var f = finding("critical", null);
        return new AgentFindingContext(f.id(), f.findingKey(), f.title(), f.technology(), f.status(), f.scannerRisk(),
                "critical", f.cveId(), f.cvssScore(), f.epssScore(), f.nessusSolution(), f.firstSeenAt(),
                f.lastSeenAt(), f.lastScanId(), f.assets(), analysis, f.stix());
    }

    private static AgentFindingContext finding(String risk, String solution) {
        return new AgentFindingContext("v-1", "nessus:42:172.30.0.11:6379", "Redis Server Unprotected", "Redis",
                "open", risk, "pending", null, new BigDecimal("9.8"), null, solution, null, null, null,
                List.of(), null, null);
    }
}
