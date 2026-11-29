package org.acme.service;

import org.acme.domain.entity.TiComponent;
import org.acme.domain.entity.TiDecision;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Agente simulado: prioridad = base por CVSS ± contexto de Inteligencia de amenazas (máximo un nivel). */
class SimulatedRiskEvaluatorTest {
    private static final ThreatIntelContextService.ComponentContext REDIS =
            new ThreatIntelContextService.ComponentContext("redis", "Redis", "high", "controlled", "data-store",
                    15, 1, "out-of-cycle", 0.97);
    private static final ThreatIntelContextService.ComponentContext EDGE =
            new ThreatIntelContextService.ComponentContext("envoy-edge-proxy", "Envoy (edge proxy)", "very-high",
                    "open", "edge", 44, 2, "immediate", null);
    private static final ThreatIntelContextService.ComponentContext MYSQL =
            new ThreatIntelContextService.ComponentContext("amazon-rds-mysql", "Amazon RDS (MySQL)", "medium",
                    "controlled", "data-store", 32, 0, "defer", null);

    @Test
    void findingsMapToTheLyftComponentWithTheSameRole() {
        assertEquals("redis", ThreatIntelContextService.componentIdFor("Redis Server Unprotected by Password", "Redis").orElseThrow());
        assertEquals("envoy-edge-proxy", ThreatIntelContextService.componentIdFor("nginx 1.9.5 < 1.30.7", "Nginx").orElseThrow());
        assertEquals("java-jvm", ThreatIntelContextService.componentIdFor("Apache Tomcat AJP Connector (Ghostcat)", "Tomcat").orElseThrow());
        assertEquals("amazon-rds-mysql", ThreatIntelContextService.componentIdFor("MySQL 5.5.x < 5.5.44", "MySQL").orElseThrow());
        assertTrue(ThreatIntelContextService.componentIdFor("ICMP Timestamp Request Remote Date Disclosure", "Otro").isEmpty());
    }

    @Test
    void contextRaisesAHighOnTheInternetFacingEdgeByOneLevelOnly() {
        // nginx High 7.5 en el proxy de borde: +1 expuesto, +1 muy alta, +1 KEV → se limita a +1.
        var decision = SimulatedRiskEvaluator.evaluate(new BigDecimal("7.5"), "high", EDGE, "Argus | Arquitectura de Transporte");
        assertEquals("CRITICA", decision.prioridad());
        assertEquals("Parchear", decision.accion());
        assertEquals("Equipo de plataforma de red (edge)", decision.rolResponsable());
        assertTrue(decision.justificacion().contains("expuesto a internet"));
        assertTrue(decision.justificacion().contains("se limitan a un nivel"));
        assertTrue(decision.justificacion().contains("Arquitectura de Transporte"));
    }

    @Test
    void aMediumInAControlledLowContextComponentStaysMedium() {
        var decision = SimulatedRiskEvaluator.evaluate(new BigDecimal("5.5"), "medium", MYSQL, null);
        assertEquals("MEDIA", decision.prioridad());
        assertEquals("Monitorear", decision.accion(), "nunca Ignorar: eso lo decide el SOC");
        assertTrue(decision.justificacion().contains("Sin ajustes"));
        assertEquals("Administrador de bases de datos", decision.rolResponsable());
    }

    @Test
    void internalNetworkNoiseIsLoweredAndExplained() {
        var decision = SimulatedRiskEvaluator.evaluate(new BigDecimal("4.0"), "medium", null, null);
        assertEquals("BAJA", decision.prioridad());
        assertTrue(decision.justificacion().contains("ruido de red interna"));
        assertTrue(decision.justificacion().contains("no hay un componente equivalente"));
    }

    @Test
    void criticalStaysCriticalAndCitesTheFeed() {
        var decision = SimulatedRiskEvaluator.evaluate(new BigDecimal("9.8"), "critical", REDIS, null);
        assertEquals("CRITICA", decision.prioridad());
        assertEquals("24–48 h", decision.sla());
        assertTrue(decision.justificacion().contains("1 KEV"));
        assertTrue(decision.justificacion().contains("percentil 97"));
    }

    @Test
    void withoutCvssTheNessusRiskIsTheBase() {
        assertEquals("ALTA", SimulatedRiskEvaluator.evaluate(null, "high", null, null).prioridad());
        assertEquals("BAJA", SimulatedRiskEvaluator.evaluate(null, "low", null, null).prioridad());
    }

    @Test
    void feedSummaryCountsKevAndKeepsTheMostUrgentTier() {
        TiComponent component = new TiComponent();
        component.id = "redis";
        component.name = "Redis";
        component.criticality = "high";
        component.exposure = "controlled";
        component.layer = "data-store";
        var summary = ThreatIntelContextService.summarize(component, List.of(
                decision("scheduled", 2, false, 0.40),
                decision("out-of-cycle", 1, true, 0.97),
                decision(null, 4, false, null)));
        assertEquals(3, summary.decisiones());
        assertEquals(1, summary.kev());
        assertEquals("out-of-cycle", summary.tierMasUrgente());
        assertEquals(0.97, summary.epssMaximo());
    }

    private static TiDecision decision(String tier, int rank, boolean kev, Double epss) {
        TiDecision d = new TiDecision();
        d.tier = tier;
        d.tierRank = rank;
        d.kev = kev;
        d.epssPercentile = epss;
        return d;
    }
}
