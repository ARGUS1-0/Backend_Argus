package org.acme.service;

import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import org.acme.domain.entity.AlertAudit;
import org.acme.domain.entity.User;
import org.acme.domain.entity.Vulnerability;
import org.acme.domain.event.IngestedFinding;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Re-escaneo: cierre automático de lo corregido y reapertura (con reaviso) de lo que regresa. */
class ScanReconciliationServiceTest {
    private EntityManager entityManager;
    private UserDirectory users;
    private User system;
    private ScanReconciliationService service;

    @BeforeEach
    void setUp() {
        entityManager = mock(EntityManager.class);
        users = mock(UserDirectory.class);
        system = new User();
        system.firebaseUid = "argus-system";
        when(users.system()).thenReturn(system);
        service = new ScanReconciliationService();
        service.entityManager = entityManager;
        service.users = users;
    }

    @Test
    void hostComesFromTheFindingKey() {
        assertEquals("172.30.0.11", ScanReconciliationService.host("nessus:100634:172.30.0.11:6379"));
        assertEquals("172.30.0.11", ScanReconciliationService.host("nessus:100634:172.30.0.11:"));
        assertEquals("fe80::1", ScanReconciliationService.host("nessus:100634:fe80::1:443"));
        assertNull(ScanReconciliationService.host("otro:1:2:3"));
        assertNull(ScanReconciliationService.host("nessus:100634"));
    }

    @Test
    void onlyMissingFindingsOfScannedHostsAreFixed() {
        Set<String> hosts = Set.of("172.30.0.11");
        Set<String> current = Set.of("nessus:150105:172.30.0.11:6379");
        assertTrue(ScanReconciliationService.isFixed("nessus:100634:172.30.0.11:6379", hosts, current),
                "el host se escaneó y el hallazgo ya no sale");
        assertFalse(ScanReconciliationService.isFixed("nessus:150105:172.30.0.11:6379", hosts, current),
                "sigue apareciendo");
        assertFalse(ScanReconciliationService.isFixed("nessus:100634:172.30.0.43:6379", hosts, current),
                "un host que no se escaneó no resuelve nada");
    }

    @Test
    void fixedFindingsAreResolvedAndAuditedAsTheSystemUser() {
        Vulnerability fixed = vulnerability("v-1", "nessus:100634:172.30.0.11:6379", Vulnerability.Status.OPEN);
        Vulnerability still = vulnerability("v-2", "nessus:150105:172.30.0.11:6379", Vulnerability.Status.IN_PROGRESS);
        Vulnerability otherHost = vulnerability("v-3", "nessus:100634:172.30.0.43:6379", Vulnerability.Status.OPEN);
        openFindings(List.of(fixed, still, otherHost));

        int resolved = service.resolveMissing(Set.of("172.30.0.11", "172.30.0.12"),
                Set.of("nessus:150105:172.30.0.11:6379"), "nessus-scan-16.csv");

        assertEquals(1, resolved);
        assertEquals(Vulnerability.Status.RESOLVED, fixed.status);
        assertNotNull(fixed.resolvedAt, "el dashboard muestra cuándo se resolvió");
        assertEquals(fixed.resolvedAt.toInstant(java.time.ZoneOffset.UTC).toString(),
                VulnerabilityMapper.toResponse(fixed).resolvedAt());
        assertNull(still.resolvedAt);
        assertEquals(Vulnerability.Status.IN_PROGRESS, still.status);
        assertEquals(Vulnerability.Status.OPEN, otherHost.status);

        ArgumentCaptor<AlertAudit> audit = ArgumentCaptor.forClass(AlertAudit.class);
        verify(entityManager).persist(audit.capture());
        assertSame(system, audit.getValue().user);
        assertSame(fixed, audit.getValue().vulnerability);
        assertEquals(AlertAudit.ActionTaken.STATUS_CHANGED, audit.getValue().actionTaken);
        assertEquals("open", audit.getValue().previousValue);
        assertEquals("resolved", audit.getValue().newValue);
        assertTrue(audit.getValue().justification.contains("nessus-scan-16.csv"));
    }

    @Test
    void anEmptyReportResolvesNothing() {
        assertEquals(0, service.resolveMissing(Set.of(), Set.of(), "vacio.csv"));
        verifyNoInteractions(entityManager);
    }

    @Test
    void parserReportsHostsEvenWhenTheyOnlyHaveLowFindings() throws Exception {
        String csv = """
                Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name
                100634,,9.8,Critical,172.30.0.11,tcp,6379,Redis Server Unprotected by Password Authentication
                70658,,2.6,Low,172.30.0.12,tcp,22,SSH Server CBC Mode Ciphers Enabled
                10107,,,None,172.30.0.13,tcp,80,HTTP Server Type and Version
                """;
        NessusParserService parser = new NessusParserService();
        parser.minRisk = NessusFinding.Risk.MEDIUM;
        var report = parser.parseReport(new ByteArrayInputStream(csv.getBytes(StandardCharsets.UTF_8)));

        assertEquals(List.of("100634"), report.findings().stream().map(f -> f.pluginId).toList());
        assertEquals(Set.of("172.30.0.11", "172.30.0.12", "172.30.0.13"), report.scannedHosts());
    }

    @Test
    void realArgus1ExportListsItsHost() throws Exception {
        NessusParserService parser = new NessusParserService();
        parser.minRisk = NessusFinding.Risk.MEDIUM;
        var report = parser.parseReport(Files.newInputStream(Path.of("src/test/resources/nessus/argus1_scan.csv")));
        assertEquals(Set.of("10.128.0.10"), report.scannedHosts());
        assertEquals(parser.parse(Path.of("src/test/resources/nessus/argus1_scan.csv")).size(), report.findings().size(),
                "parse y parseReport aceptan los mismos hallazgos");
    }

    @Test
    void apiReportMarksScannedHostsWithoutMediumFindings() throws Exception {
        String csv = NessusApiReportBuilder.toCsv(List.of(NessusApiReportBuilder.scannedHostRow("172.30.0.11")));
        NessusParserService parser = new NessusParserService();
        parser.minRisk = NessusFinding.Risk.MEDIUM;
        var report = parser.parseReport(new ByteArrayInputStream(csv.getBytes(StandardCharsets.UTF_8)));

        assertTrue(report.findings().isEmpty(), "el marcador no es un hallazgo");
        assertEquals(Set.of("172.30.0.11"), report.scannedHosts(), "pero el host cuenta como escaneado");
    }

    @Test
    void aResolvedFindingThatComesBackIsReopenedForANewAlert() {
        Vulnerability v = vulnerability("v-1", "nessus:100634:172.30.0.11:6379", Vulnerability.Status.RESOLVED);
        v.lastEventId = "old-event";
        v.lastSeenAt = Instant.parse("2026-11-28T10:00:00Z");
        v.resolvedAt = java.time.LocalDateTime.parse("2026-11-28T11:00:00");
        @SuppressWarnings("unchecked")
        TypedQuery<Vulnerability> query = mock(TypedQuery.class);
        when(entityManager.createQuery(anyString(), eq(Vulnerability.class))).thenReturn(query);
        when(query.setParameter(anyString(), any())).thenReturn(query);
        when(query.getResultStream()).thenReturn(Stream.of(v));

        VulnerabilityStorageService storage = new VulnerabilityStorageService();
        storage.entityManager = entityManager;
        storage.users = users;
        var outcome = storage.store(new IngestedFinding(v.findingKey, "new-event", "scan-2",
                Instant.parse("2026-11-28T12:00:00Z"), null, "Redis Server Unprotected by Password Authentication",
                null, Vulnerability.Severity.CRITICAL, "Enable requirepass.", 6379, null,
                new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode()));

        assertEquals(VulnerabilityStorageService.Outcome.UPDATED, outcome);
        assertEquals(Vulnerability.Status.OPEN, v.status);
        assertNotNull(v.reopenedAt, "los avisos anteriores a esta fecha ya no cuentan");
        assertNull(v.resolvedAt, "al reabrirse deja de tener fecha de resolución");
        ArgumentCaptor<AlertAudit> audit = ArgumentCaptor.forClass(AlertAudit.class);
        verify(entityManager).persist(audit.capture());
        assertEquals("resolved", audit.getValue().previousValue);
        assertEquals("open", audit.getValue().newValue);
        assertSame(system, audit.getValue().user);
    }

    @Test
    void anOpenFindingSeenAgainIsNotReopenedNorAudited() {
        Vulnerability v = vulnerability("v-1", "nessus:100634:172.30.0.11:6379", Vulnerability.Status.OPEN);
        v.lastEventId = "old-event";
        @SuppressWarnings("unchecked")
        TypedQuery<Vulnerability> query = mock(TypedQuery.class);
        when(entityManager.createQuery(anyString(), eq(Vulnerability.class))).thenReturn(query);
        when(query.setParameter(anyString(), any())).thenReturn(query);
        when(query.getResultStream()).thenReturn(Stream.of(v));

        VulnerabilityStorageService storage = new VulnerabilityStorageService();
        storage.entityManager = entityManager;
        storage.users = users;
        storage.store(new IngestedFinding(v.findingKey, "new-event", "scan-2", Instant.now(), null, "Redis",
                null, Vulnerability.Severity.CRITICAL, null, 6379, null,
                new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode()));

        assertEquals(Vulnerability.Status.OPEN, v.status);
        assertNull(v.reopenedAt);
        verify(entityManager, never()).persist(any(AlertAudit.class));
    }

    private void openFindings(List<Vulnerability> findings) {
        @SuppressWarnings("unchecked")
        TypedQuery<Vulnerability> query = mock(TypedQuery.class);
        when(entityManager.createQuery(anyString(), eq(Vulnerability.class))).thenReturn(query);
        when(query.setParameter(anyString(), any())).thenReturn(query);
        when(query.getResultList()).thenReturn(findings);
    }

    private static Vulnerability vulnerability(String id, String key, Vulnerability.Status status) {
        Vulnerability v = new Vulnerability();
        v.id = id;
        v.findingKey = key;
        v.status = status;
        v.title = "Redis";
        return v;
    }
}
