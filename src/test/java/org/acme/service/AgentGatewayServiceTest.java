package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import jakarta.persistence.EntityManager;
import org.acme.domain.entity.Asset;
import org.acme.domain.entity.AssetIp;
import org.acme.domain.entity.Vulnerability;
import org.acme.rest.dto.VulnerabilityResponse;
import org.acme.rest.dto.agent.AgentAnalysisRequest;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AgentGatewayServiceTest {
    private final ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());
    private AgentGatewayService service;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() throws Exception {
        EntityManager entityManager = mock(EntityManager.class);
        vulnerability = redis();
        when(entityManager.find(Vulnerability.class, "v-1")).thenReturn(vulnerability);
        service = new AgentGatewayService();
        service.entityManager = entityManager;
    }

    @Test
    void acceptsTheAgentVocabularyWithOrWithoutAccents() {
        assertEquals(Vulnerability.Severity.CRITICAL, AgentGatewayService.parsePriority("CRÍTICA"));
        assertEquals(Vulnerability.Severity.CRITICAL, AgentGatewayService.parsePriority("critica"));
        assertEquals(Vulnerability.Severity.HIGH, AgentGatewayService.parsePriority(" Alta "));
        assertEquals(Vulnerability.Severity.MEDIUM, AgentGatewayService.parsePriority("MEDIUM"));
        assertEquals(Vulnerability.Severity.LOW, AgentGatewayService.parsePriority("BAJA"));
        assertEquals(Vulnerability.AgentAction.PATCH, AgentGatewayService.parseAction("Parchear"));
        assertEquals(Vulnerability.AgentAction.MONITOR, AgentGatewayService.parseAction("MONITOREAR"));
        assertEquals(Vulnerability.AgentAction.IGNORE, AgentGatewayService.parseAction("ignorar"));
        assertThrows(InvalidRequestException.class, () -> AgentGatewayService.parsePriority("URGENTE"));
        assertThrows(InvalidRequestException.class, () -> AgentGatewayService.parseAction("Escalar"));
    }

    @Test
    void storedAnalysisReplacesNessusSeverityAndRecommendationInTheDashboard() {
        AgentFindingContext context = service.recordAnalysis("v-1", new AgentAnalysisRequest(
                "CRITICA", "Parchear",
                "Redis expuesto sin contraseña en un activo de Transporte con datos de sesión.",
                "Habilitar requirepass.\nRestringir el puerto 6379 a la red interna.",
                "@custodio_transporte", "Administrador de bases de datos")).orElseThrow();

        assertEquals("critical", context.iaSeverity());
        assertEquals("CRITICA", context.analysis().prioridad());
        assertEquals("Parchear", context.analysis().accion());
        assertEquals("@custodio_transporte", context.analysis().slackTargetUser());
        assertEquals("Administrador de bases de datos", context.analysis().rolResponsable());
        assertNotNull(context.analysis().analyzedAt());
        assertEquals("open", context.status(), "el estado del SOC no lo cambia el agente");

        VulnerabilityResponse dashboard = VulnerabilityMapper.toResponse(vulnerability);
        assertFalse(dashboard.severityProvisional());
        assertEquals("critical", dashboard.severity());
        assertEquals(List.of("Habilitar requirepass.", "Restringir el puerto 6379 a la red interna."),
                dashboard.recommendations());
        assertEquals("patch", dashboard.aiAnalysis().action());
    }

    @Test
    void invalidAnalysisDoesNotTouchTheFinding() {
        assertThrows(InvalidRequestException.class, () -> service.recordAnalysis("v-1",
                new AgentAnalysisRequest("URGENTE", "Parchear", "x", "y", null, null)));
        assertEquals(Vulnerability.Severity.PENDING, vulnerability.iaSeverityLabel);
        assertTrue(service.recordAnalysis("missing",
                new AgentAnalysisRequest("ALTA", "Parchear", "x", "y", null, null)).isEmpty());
    }

    @Test
    void contextCarriesRawStixAndAssetsInSnakeCase() throws Exception {
        JsonNode json = mapper.valueToTree(service.context("v-1").orElseThrow());

        assertEquals("nessus:100634:10.128.0.10:6379", json.get("finding_key").asText());
        assertEquals("pending", json.get("ia_severity").asText());
        assertEquals("critical", json.get("scanner_risk").asText());
        assertEquals("bundle", json.get("stix").get("type").asText());
        assertEquals("Redis Sesiones – Transporte", json.get("assets").get(0).get("name").asText());
        assertEquals("10.128.0.10:6379", json.get("assets").get(0).get("endpoints").get(0).asText());
        assertFalse(json.has("analysis"), "sin análisis el campo se omite");
    }

    private Vulnerability redis() throws Exception {
        Asset asset = new Asset();
        asset.id = 3;
        asset.name = "Redis Sesiones – Transporte";
        asset.criticality = Asset.Criticality.CRITICAL;
        asset.responsibleTeam = "Transporte";
        AssetIp ip = new AssetIp();
        ip.asset = asset;
        ip.ipAddress = "10.128.0.10";
        ip.port = 6379;
        asset.ipAddresses.add(ip);

        Vulnerability v = new Vulnerability();
        v.id = "v-1";
        v.findingKey = "nessus:100634:10.128.0.10:6379";
        v.title = "Redis Server Unprotected by Password Authentication";
        v.cvssScore = new BigDecimal("9.8");
        v.scannerRisk = Vulnerability.Severity.CRITICAL;
        v.solution = "Enable the 'requirepass' directive.";
        v.createdAt = LocalDateTime.parse("2026-11-10T01:07:56");
        v.stixPayload = mapper.readTree("""
                {"type":"bundle","id":"bundle--1","objects":[
                  {"type":"vulnerability","spec_version":"2.1","id":"vulnerability--1",
                   "name":"Redis Server Unprotected by Password Authentication",
                   "description":"The remote Redis server does not require authentication."}]}
                """);
        v.assets.add(asset);
        return v;
    }
}
