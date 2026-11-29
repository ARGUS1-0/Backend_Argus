package org.acme.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.acme.client.NessusClient;
import org.acme.domain.entity.ScanRun;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class NessusScanServiceTest {
    private NessusScanService service;
    private NessusClient nessus;
    private NessusIngestionService ingestion;
    private NessusApiReportBuilder apiReport;

    @BeforeEach
    void setUp() {
        nessus = mock(NessusClient.class);
        ingestion = mock(NessusIngestionService.class);
        service = new NessusScanService();
        service.nessus = nessus;
        service.ingestion = ingestion;
        apiReport = mock(NessusApiReportBuilder.class);
        service.apiReport = apiReport;
        service.maxDuration = Duration.ofHours(6);
    }

    @Test
    void completedScanIsExportedThenIngested() throws Exception {
        ScanRun run = running();
        when(nessus.state(7L, "uuid-1")).thenReturn(new NessusClient.ScanState("completed", 42L));
        when(nessus.requestCsvExport(7L, 42L)).thenReturn("file-9");

        service.advance(run);
        assertEquals(ScanRun.Status.EXPORTING, run.status);
        assertEquals(42L, run.nessusHistoryId);

        when(nessus.exportReady(7L, "file-9")).thenReturn(false);
        service.advance(run);
        assertEquals(ScanRun.Status.EXPORTING, run.status, "espera a que el CSV esté listo");

        when(nessus.exportReady(7L, "file-9")).thenReturn(true);
        when(nessus.download(7L, "file-9")).thenReturn("Plugin ID,Risk\n".getBytes());
        when(ingestion.ingest(any(InputStream.class), anyString())).thenReturn(
                CompletableFuture.completedFuture(new NessusIngestionService.IngestResult("scan-1", "nessus-raw-events", 4)));

        service.advance(run);
        assertEquals(ScanRun.Status.COMPLETED, run.status);
        assertEquals(4, run.published);
        assertEquals("scan-1", run.ingestScanId);
        assertNotNull(run.finishedAt);
    }

    @Test
    void runningScanStaysRunningAndCanceledFails() {
        ScanRun run = running();
        when(nessus.state(7L, "uuid-1")).thenReturn(new NessusClient.ScanState("running", null));
        service.advance(run);
        assertEquals(ScanRun.Status.RUNNING, run.status);

        when(nessus.state(7L, "uuid-1")).thenReturn(new NessusClient.ScanState("canceled", 42L));
        service.advance(run);
        assertEquals(ScanRun.Status.FAILED, run.status);
        assertTrue(run.message.contains("canceled"));
    }

    @Test
    void exportBlockedByTheEditionIsReadThroughTheApi() throws Exception {
        ScanRun run = running();
        when(nessus.state(7L, "uuid-1")).thenReturn(new NessusClient.ScanState("completed", 42L));
        when(nessus.requestCsvExport(7L, 42L)).thenThrow(new NessusClient.NessusException(
                "csv reports are not available for Essentials Plus", 400));
        when(apiReport.buildCsv(7L, 42L)).thenReturn("Plugin ID,Risk\n".getBytes());
        when(ingestion.ingest(any(InputStream.class), anyString())).thenReturn(
                CompletableFuture.completedFuture(new NessusIngestionService.IngestResult("scan-2", "nessus-raw-events", 3)));

        service.advance(run);

        assertEquals(ScanRun.Status.COMPLETED, run.status);
        assertEquals(3, run.published);
        assertTrue(run.message.contains("Nessus API"));
    }

    @Test
    void exportOnlyModeStillFailsWithAClearMessage() {
        service.exportMode = "export";
        ScanRun run = running();
        when(nessus.state(7L, "uuid-1")).thenReturn(new NessusClient.ScanState("completed", 42L));
        when(nessus.requestCsvExport(7L, 42L)).thenThrow(
                new NessusClient.NessusException(NessusClient.describe("export", 403), 403));

        service.advance(run);

        assertEquals(ScanRun.Status.FAILED, run.status);
        assertTrue(run.message.contains("Essentials"));
        verifyNoInteractions(apiReport);
    }

    @Test
    void launchBlockedByTheEditionImportsTheLatestNessusRun() throws Exception {
        service.targets = mock(ScanTargetResolver.class);
        when(service.targets.resolve()).thenReturn(new ScanTargetResolver.Targets("itop", List.of("172.30.0.11")));
        when(nessus.launch(eq(7L), anyList())).thenThrow(new NessusClient.NessusException(
                NessusClient.describe("launch", 412) + ": API is not available", 412));
        when(nessus.latestHistory(7L)).thenReturn(Optional.of(new NessusClient.HistoryEntry(40L, "uuid-40", "completed")));

        ScanRun run = queued();
        service.launch(run, ScanRun.Trigger.MANUAL, "soc@argus", "auto");

        assertEquals(ScanRun.Status.RUNNING, run.status);
        assertEquals("uuid-40", run.nessusScanUuid);
        assertEquals(40L, run.nessusHistoryId);
        assertEquals("nessus", run.targetsSource);

        // La máquina de estados de siempre la ingesta leyendo la API de resultados.
        when(nessus.state(7L, "uuid-40")).thenReturn(new NessusClient.ScanState("completed", 40L));
        when(nessus.requestCsvExport(7L, 40L)).thenThrow(new NessusClient.NessusException("API is not available", 412));
        when(apiReport.buildCsv(7L, 40L)).thenReturn("Plugin ID,Risk\n".getBytes());
        when(ingestion.ingest(any(InputStream.class), anyString())).thenReturn(
                CompletableFuture.completedFuture(new NessusIngestionService.IngestResult("scan-3", "nessus-raw-events", 12)));

        service.advance(run);

        assertEquals(ScanRun.Status.COMPLETED, run.status);
        assertEquals(12, run.published);
    }

    @Test
    void importWithoutAnyNessusRunExplainsWhatToDo() {
        when(nessus.latestHistory(7L)).thenReturn(Optional.empty());

        var ex = assertThrows(NessusClient.NessusException.class,
                () -> service.attachToLatestRun(queued(), "NESSUS_LAUNCH_MODE=import"));
        assertTrue(ex.getMessage().contains("Nessus web UI"));
    }

    @Test
    void launchOnlyModeDoesNotFallBack() {
        service.targets = mock(ScanTargetResolver.class);
        when(service.targets.resolve()).thenReturn(new ScanTargetResolver.Targets("scan", List.of()));
        when(nessus.launch(eq(7L), anyList())).thenThrow(new NessusClient.NessusException("blocked", 412));

        assertThrows(NessusClient.NessusException.class,
                () -> service.launch(queued(), ScanRun.Trigger.MANUAL, "soc@argus", "launch"));
        verify(nessus, never()).latestHistory(anyLong());
    }

    @Test
    void stuckScansTimeOut() {
        ScanRun run = running();
        run.createdAt = Instant.now().minus(Duration.ofHours(7));
        service.advance(run);
        assertEquals(ScanRun.Status.FAILED, run.status);
        verifyNoInteractions(nessus);
    }

    @Test
    void targetsComeFromTheItopFields() throws Exception {
        var itop = new ObjectMapper().readTree("""
                {"objects":[
                  {"fields":{"name":"Redis Sesiones","description":"Servicio en 10.128.0.10:6379","managementip":""}},
                  {"fields":{"name":"MySQL ERP","description":"10.128.0.10:3306","managementip":"10.128.0.11"}},
                  {"fields":{"name":"Sin IP","description":"pendiente"}}]}""");

        assertEquals(List.of("10.128.0.10", "10.128.0.11"), ScanTargetResolver.extractIps(itop, ""));
        assertEquals(List.of("10.128.0.11"), ScanTargetResolver.extractIps(itop, "managementip"));
    }

    private static ScanRun queued() {
        ScanRun run = new ScanRun();
        run.id = "run-2";
        run.trigger = ScanRun.Trigger.MANUAL;
        run.nessusScanId = 7L;
        run.createdAt = Instant.now();
        return run;
    }

    private static ScanRun running() {
        ScanRun run = new ScanRun();
        run.id = "run-1";
        run.trigger = ScanRun.Trigger.MANUAL;
        run.status = ScanRun.Status.RUNNING;
        run.nessusScanId = 7L;
        run.nessusScanUuid = "uuid-1";
        run.createdAt = Instant.now();
        return run;
    }
}
