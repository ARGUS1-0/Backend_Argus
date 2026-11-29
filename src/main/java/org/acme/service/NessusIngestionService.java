package org.acme.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.domain.event.VulnerabilityIngestEvent;
import org.acme.messaging.KafkaTopics;
import org.acme.messaging.NessusKafkaProducer;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;

/** Coordinates CSV parsing, asset resolution and bounded asynchronous publication of STIX events. */
@ApplicationScoped
public class NessusIngestionService {
    private static final Logger LOG = Logger.getLogger(NessusIngestionService.class);
    private static final int MAX_IN_FLIGHT = 32;

    /** @param resolved hallazgos que el reporte ya no trae y se cerraron solos ({@link ScanReconciliationService}) */
    public record IngestResult(String scanId, String topic, int published, int resolved) {
        public IngestResult(String scanId, String topic, int published) {
            this(scanId, topic, published, 0);
        }
    }

    @Inject
    NessusParserService parser;

    @Inject
    ScanReconciliationService reconciliation;

    /** Cierra los hallazgos que el re-escaneo ya no detecta en los hosts escaneados. */
    @ConfigProperty(name = "argus.ingest.auto-resolve", defaultValue = "true")
    boolean autoResolve = true;

    @Inject
    VulnerabilityEventFactory eventFactory;

    @Inject
    NessusKafkaProducer producer;

    @ConfigProperty(name = "mp.messaging.outgoing." + NessusKafkaProducer.CHANNEL + ".topic",
            defaultValue = KafkaTopics.NESSUS_RAW_EVENTS)
    String topic;

    @ConfigProperty(name = "argus.ingest.resolve-assets", defaultValue = "true")
    boolean resolveAssets;

    public CompletionStage<IngestResult> ingest(Path csvPath) throws IOException {
        try (InputStream input = Files.newInputStream(csvPath)) {
            return ingest(input, csvPath.getFileName().toString());
        }
    }

    /**
     * Parses a Nessus export and publishes one event per accepted finding. Must run on a worker thread:
     * parsing and asset lookup are blocking. The returned stage completes once every record is acked.
     */
    public CompletionStage<IngestResult> ingest(InputStream csv, String fileName) throws IOException {
        NessusParserService.Report report = parser.parseReport(csv);
        List<NessusFinding> findings = report.findings();
        if (resolveAssets) resolveAssetsBestEffort(findings);

        String scanId = UUID.randomUUID().toString();
        int resolved = autoResolve ? resolveMissingBestEffort(report, fileName) : 0;
        List<VulnerabilityIngestEvent> events = findings.stream()
                .map(finding -> eventFactory.create(finding, scanId, fileName))
                .toList();

        CompletableFuture<Void> chain = CompletableFuture.completedFuture(null);
        for (int start = 0; start < findings.size(); start += MAX_IN_FLIGHT) {
            int from = start;
            int to = Math.min(start + MAX_IN_FLIGHT, findings.size());
            chain = chain.thenCompose(ignored -> {
                CompletableFuture<?>[] sends = new CompletableFuture<?>[to - from];
                for (int i = from; i < to; i++) {
                    sends[i - from] = producer.publish(eventFactory.kafkaKey(findings.get(i)), events.get(i))
                            .toCompletableFuture();
                }
                return CompletableFuture.allOf(sends);
            });
        }

        return chain.thenApply(ignored -> {
            LOG.infof("Published %d STIX events from '%s' to topic %s (scan_id=%s, auto-resolved=%d)",
                    findings.size(), fileName, topic, scanId, resolved);
            return new IngestResult(scanId, topic, findings.size(), resolved);
        });
    }

    /** El cierre automático no debe frenar la ingesta: si falla la BD, se publica igual y se registra. */
    private int resolveMissingBestEffort(NessusParserService.Report report, String fileName) {
        if (reconciliation == null) return 0;
        Set<String> currentKeys = new HashSet<>();
        for (NessusFinding finding : report.findings()) currentKeys.add(eventFactory.kafkaKey(finding));
        try {
            return reconciliation.resolveMissing(report.scannedHosts(), currentKeys, fileName);
        } catch (RuntimeException ex) {
            LOG.warnf("Auto-resolve skipped for '%s': %s", fileName, ex.getMessage());
            return 0;
        }
    }

    /** Inventory enrichment must not block the pipeline: on DB failure events go out as NOT_CHECKED. */
    private void resolveAssetsBestEffort(List<NessusFinding> findings) {
        try {
            parser.resolveAssets(findings);
        } catch (RuntimeException ex) {
            LOG.warnf("Asset resolution skipped, publishing without inventory context: %s", ex.getMessage());
            for (NessusFinding finding : findings) {
                finding.asset = null;
                finding.assetResolution = NessusFinding.AssetResolution.NOT_CHECKED;
            }
        }
    }
}
