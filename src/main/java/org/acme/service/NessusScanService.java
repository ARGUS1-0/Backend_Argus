package org.acme.service;

import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.acme.client.NessusClient;
import org.acme.domain.entity.ScanRun;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.io.ByteArrayInputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Escaneos de Nessus disparados por Argus: botón del dashboard o cron ({@code NESSUS_SCAN_CRON}).
 *
 * <pre>
 * iTop (IPs de los activos) ─► Nessus launch(alt_targets) ─► espera ─► export CSV ─► NessusIngestionService
 *   ─► Kafka ─► MySQL (PENDING) ─► AgentScheduler ─► Claude ─► Slack / dashboard
 * </pre>
 * El avance lo hace un job cada 20 s leyendo {@code scan_runs}, así que los escaneos sobreviven a reinicios.
 */
@ApplicationScoped
public class NessusScanService {
    private static final Logger LOG = Logger.getLogger(NessusScanService.class);
    public static final String SCHEDULE_IDENTITY = "nessus-scheduled-scan";
    static final Set<String> FAILED_STATES = Set.of("canceled", "cancelled", "aborted", "stopped", "empty");

    @Inject
    NessusClient nessus;

    @Inject
    ScanTargetResolver targets;

    @Inject
    NessusIngestionService ingestion;

    @Inject
    NessusApiReportBuilder apiReport;

    @Inject
    EntityManager entityManager;

    @ConfigProperty(name = "argus.nessus.scan-id")
    java.util.Optional<Long> scanId;

    @ConfigProperty(name = "argus.nessus.max-duration", defaultValue = "PT6H")
    Duration maxDuration;

    /** auto: exporta el CSV y, si la edición lo bloquea (Essentials), lo arma con la API de resultados | export | api */
    @ConfigProperty(name = "argus.nessus.export-mode", defaultValue = "auto")
    String exportMode = "auto";

    /**
     * auto: lanza por API y, si la edición lo bloquea (Essentials responde 412), importa la ejecución más reciente
     * lanzada desde Nessus | launch: solo lanza | import: nunca lanza, siempre importa la más reciente.
     */
    @ConfigProperty(name = "argus.nessus.launch-mode", defaultValue = "auto")
    String launchMode = "auto";

    public boolean configured() {
        return nessus.configured() && scanId.isPresent();
    }

    public java.util.Optional<Long> scanId() {
        return scanId;
    }

    /** Lanza un escaneo ahora. Si Nessus rechaza el lanzamiento, la ejecución queda en FAILED con el motivo. */
    public ScanRun start(ScanRun.Trigger trigger, String requestedBy) {
        if (!configured()) {
            throw new ScanException(503, "Nessus is not configured: set NESSUS_URL, NESSUS_ACCESS_KEY, NESSUS_SECRET_KEY and NESSUS_SCAN_ID");
        }
        return QuarkusTransaction.requiringNew().call(() -> {
            Long active = entityManager.createQuery(
                            "select count(r) from ScanRun r where r.status in :active", Long.class)
                    .setParameter("active", List.of(ScanRun.Status.QUEUED, ScanRun.Status.RUNNING, ScanRun.Status.EXPORTING))
                    .getSingleResult();
            if (active > 0) throw new ScanException(409, "A Nessus scan is already in progress");

            ScanRun run = new ScanRun();
            run.trigger = trigger;
            run.requestedBy = requestedBy;
            run.nessusScanId = scanId.get();
            String mode = launchMode == null ? "auto" : launchMode.trim().toLowerCase(Locale.ROOT);
            try {
                if (mode.equals("import")) {
                    attachToLatestRun(run, "NESSUS_LAUNCH_MODE=import");
                } else {
                    launch(run, trigger, requestedBy, mode);
                }
            } catch (ScanException ex) {
                throw ex;
            } catch (RuntimeException ex) {
                fail(run, ex.getMessage());
            }
            entityManager.persist(run);
            return run;
        });
    }

    void launch(ScanRun run, ScanRun.Trigger trigger, String requestedBy, String mode) {
        ScanTargetResolver.Targets resolved = targets.resolve();
        try {
            run.nessusScanUuid = nessus.launch(run.nessusScanId, resolved.ips());
        } catch (NessusClient.NessusException ex) {
            if (!mode.equals("auto") || !ex.blockedByEdition()) throw ex;
            LOG.infof("Nessus blocked the launch (%s); importing the latest run started in Nessus", ex.getMessage());
            attachToLatestRun(run, "this Nessus edition cannot launch scans through the API");
            return;
        }
        run.targets = String.join(",", resolved.ips());
        run.targetsSource = resolved.source();
        run.status = ScanRun.Status.RUNNING;
        run.message = resolved.ips().isEmpty()
                ? "Scanning the targets configured in the Nessus scan"
                : "Scanning " + resolved.ips().size() + " targets from " + resolved.source();
        LOG.infof("Nessus scan %d launched (%s, %s): %s", run.nessusScanId, trigger, requestedBy, run.targets);
    }

    /**
     * Sigue la ejecución más reciente del escaneo en lugar de lanzar una nueva. La máquina de estados de siempre
     * espera a que termine (si sigue corriendo en Nessus) y la ingesta. Los objetivos son los del escaneo en Nessus.
     * Con el horario de Argus, una ejecución ya importada no se vuelve a importar.
     */
    void attachToLatestRun(ScanRun run, String reason) {
        NessusClient.HistoryEntry latest = nessus.latestHistory(run.nessusScanId)
                .orElseThrow(() -> new NessusClient.NessusException("Nessus scan " + run.nessusScanId
                        + " has no runs yet. Launch it once in the Nessus web UI (or give it a schedule there), then try again"));
        if (run.trigger == ScanRun.Trigger.SCHEDULED && alreadyImported(latest.historyId())) {
            throw new ScanException(409, "No new Nessus run since the last import (history " + latest.historyId() + ")");
        }
        run.nessusScanUuid = latest.uuid();
        run.nessusHistoryId = latest.historyId();
        run.targetsSource = "nessus";
        run.status = ScanRun.Status.RUNNING;
        run.message = "Importing the latest Nessus run (history " + latest.historyId() + ", " + latest.status()
                + "): " + reason;
        LOG.infof("Nessus scan %d: importing history %d (%s)", run.nessusScanId, latest.historyId(), latest.status());
    }

    private boolean alreadyImported(long historyId) {
        return entityManager.createQuery("select count(r) from ScanRun r where r.nessusHistoryId = :history"
                        + " and r.status <> :failed", Long.class)
                .setParameter("history", historyId)
                .setParameter("failed", ScanRun.Status.FAILED)
                .getSingleResult() > 0;
    }

    public List<ScanRun> recent(int limit) {
        return entityManager.createQuery("select r from ScanRun r order by r.createdAt desc", ScanRun.class)
                .setMaxResults(Math.max(1, Math.min(50, limit)))
                .getResultList();
    }

    @Scheduled(identity = SCHEDULE_IDENTITY, cron = "${argus.nessus.scan-cron:off}",
            timeZone = "${argus.nessus.scan-timezone:America/Mexico_City}")
    void scheduledScan() {
        if (!configured()) {
            LOG.warn("Scheduled Nessus scan skipped: Nessus is not configured");
            return;
        }
        try {
            start(ScanRun.Trigger.SCHEDULED, "scheduler");
        } catch (ScanException ex) {
            LOG.warnf("Scheduled Nessus scan skipped: %s", ex.getMessage());
        }
    }

    @Scheduled(every = "${argus.nessus.poll-every:20s}", delayed = "15s",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void advanceActiveRuns() {
        if (!nessus.configured()) return;
        List<String> ids = QuarkusTransaction.requiringNew().call(() -> entityManager.createQuery(
                        "select r.id from ScanRun r where r.status in :active", String.class)
                .setParameter("active", List.of(ScanRun.Status.RUNNING, ScanRun.Status.EXPORTING))
                .getResultList());
        for (String id : ids) {
            QuarkusTransaction.requiringNew().run(() -> advance(entityManager.find(ScanRun.class, id)));
        }
    }

    /** Un paso de la máquina de estados. */
    void advance(ScanRun run) {
        if (run == null || !run.isActive()) return;
        try {
            if (Duration.between(run.createdAt, Instant.now()).compareTo(maxDuration) > 0) {
                fail(run, "Timed out after " + maxDuration.toHours() + " h");
                return;
            }
            switch (run.status) {
                case RUNNING -> checkScan(run);
                case EXPORTING -> checkExport(run);
                default -> { }
            }
        } catch (RuntimeException ex) {
            LOG.warnf("Nessus scan run %s failed: %s", run.id, ex.getMessage());
            fail(run, ex.getMessage());
        }
    }

    private void checkScan(ScanRun run) {
        NessusClient.ScanState state = nessus.state(run.nessusScanId, run.nessusScanUuid);
        String status = state.status().toLowerCase(Locale.ROOT);
        if (state.historyId() != null) run.nessusHistoryId = state.historyId();
        if (FAILED_STATES.contains(status)) {
            fail(run, "Nessus finished the scan as '" + status + "'");
        } else if (status.equals("completed")) {
            String mode = exportMode == null ? "auto" : exportMode.trim().toLowerCase(Locale.ROOT);
            if (mode.equals("api")) {
                ingestFromApi(run);
                return;
            }
            try {
                run.exportFileId = nessus.requestCsvExport(run.nessusScanId, run.nessusHistoryId);
            } catch (NessusClient.NessusException ex) {
                if (!mode.equals("auto") || !ex.blockedByEdition()) throw ex;
                LOG.infof("Nessus blocked the CSV export (%s); reading the results through the API", ex.getMessage());
                ingestFromApi(run);
                return;
            }
            run.status = ScanRun.Status.EXPORTING;
            run.message = "Scan completed, exporting CSV";
        } else {
            run.message = "Nessus status: " + status;
        }
    }

    private void checkExport(ScanRun run) throws ScanException {
        if (!nessus.exportReady(run.nessusScanId, run.exportFileId)) return;
        ingestCsv(run, nessus.download(run.nessusScanId, run.exportFileId), "");
    }

    /** Ediciones sin exportación por API (Essentials): el CSV se arma con los endpoints de resultados. */
    private void ingestFromApi(ScanRun run) {
        ingestCsv(run, apiReport.buildCsv(run.nessusScanId, run.nessusHistoryId), " (read through the Nessus API)");
    }

    private void ingestCsv(ScanRun run, byte[] csv, String note) {
        try {
            NessusIngestionService.IngestResult result = ingestion
                    .ingest(new ByteArrayInputStream(csv), "nessus-scan-" + run.nessusScanId + "-" + run.id + ".csv")
                    .toCompletableFuture()
                    .get(60, TimeUnit.SECONDS);
            run.status = ScanRun.Status.COMPLETED;
            run.published = result.published();
            run.ingestScanId = result.scanId();
            run.finishedAt = Instant.now();
            run.message = result.published() + " Medium+ findings sent for analysis" + note
                    + (result.resolved() > 0 ? "; " + result.resolved() + " no longer detected, marked as resolved" : "");
            LOG.infof("Nessus scan run %s ingested: %d findings, %d auto-resolved", run.id, result.published(),
                    result.resolved());
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while ingesting the scan", ex);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not ingest the exported CSV: " + ex.getMessage(), ex);
        }
    }

    private static void fail(ScanRun run, String message) {
        run.status = ScanRun.Status.FAILED;
        run.message = message == null || message.length() <= 2000 ? message : message.substring(0, 2000);
        run.finishedAt = Instant.now();
    }
}
