package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.acme.client.LyftTiClient;
import org.acme.client.LyftTiClient.Mode;
import org.acme.client.LyftTiException;
import org.acme.domain.entity.TiDecision;
import org.acme.domain.entity.TiSyncRun;
import org.jboss.logging.Logger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Mantiene en MySQL una copia de la API de inteligencia de amenazas de Lyft.
 *
 * <p>Cada {@code argus.lyft-ti.sync-every} (15 min) revisa {@code /health}, que no usa la llave. Solo si
 * {@code feed_built_at} cambió descarga todo: /summary, /search en páginas de 500, /components y /articles. Al
 * terminar vuelve a revisar /health; si los datos cambiaron a media descarga, la descarta. Todo se guarda en una
 * transacción: si algo falla, la última copia buena se queda.</p>
 */
@ApplicationScoped
public class LyftTiSyncService {
    private static final Logger LOG = Logger.getLogger(LyftTiSyncService.class);
    static final int PAGE_SIZE = 500;
    static final int MAX_PAGES = 40;
    static final int KEEP_RUNS = 30;

    public enum Outcome { UPDATED, UNCHANGED, FAILED, BUSY, DISABLED }

    public record SyncResult(Outcome outcome, String feedBuiltAt, Integer decisions, String message) {
    }

    /** Datos descargados y validados, listos para guardar. */
    record Snapshot(String feedBuiltAt, JsonNode summary, List<JsonNode> decisions, List<JsonNode> components,
                    ArrayNode articles) {
    }

    @Inject
    LyftTiClient client;

    @Inject
    EntityManager entityManager;

    @Inject
    ObjectMapper objectMapper;

    private final AtomicBoolean running = new AtomicBoolean(false);

    /** Última revisión de /health (en memoria; se reinicia con la app). */
    volatile Instant lastCheckAt;
    volatile String lastCheckError;
    volatile String lastSeenFeedBuiltAt;

    @Scheduled(identity = "lyft-ti-sync", every = "${argus.lyft-ti.sync-every:15m}", delayed = "30s",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void scheduledSync() {
        if (!client.configured() || client.keyRejected()) return;
        SyncResult result = syncIfChanged("scheduler");
        if (result.outcome() == Outcome.FAILED) LOG.warnf("Lyft TI: sincronización fallida: %s", result.message());
    }

    public boolean isRunning() {
        return running.get();
    }

    public Instant lastCheckAt() {
        return lastCheckAt;
    }

    public String lastCheckError() {
        return lastCheckError;
    }

    public String lastSeenFeedBuiltAt() {
        return lastSeenFeedBuiltAt;
    }

    /** Revisa /health y descarga solo si hay datos nuevos (o si nunca se ha descargado nada). */
    public SyncResult syncIfChanged(String requestedBy) {
        if (!client.configured()) {
            return new SyncResult(Outcome.DISABLED, null, null, "Falta LYFT_TI_API_URL o LYFT_TI_API_KEY.");
        }
        if (!running.compareAndSet(false, true)) {
            return new SyncResult(Outcome.BUSY, null, null, "Ya hay una sincronización en curso.");
        }
        try {
            String builtAt;
            try {
                builtAt = feedBuiltAt(client.health(Mode.BACKGROUND));
                lastCheckAt = Instant.now();
                lastCheckError = null;
                lastSeenFeedBuiltAt = builtAt;
            } catch (LyftTiException ex) {
                lastCheckAt = Instant.now();
                lastCheckError = ex.getMessage();
                return new SyncResult(Outcome.FAILED, null, null, ex.getMessage());
            }

            Optional<TiSyncRun> last = latestSuccess();
            if (last.isPresent() && Objects.equals(last.get().feedBuiltAt, builtAt)) {
                return new SyncResult(Outcome.UNCHANGED, builtAt, last.get().decisions, "Sin datos nuevos.");
            }
            return pull(builtAt, requestedBy);
        } finally {
            running.set(false);
        }
    }

    public Optional<TiSyncRun> latestSuccess() {
        return entityManager.createQuery("select r from TiSyncRun r where r.status = :s order by r.startedAt desc",
                        TiSyncRun.class)
                .setParameter("s", TiSyncRun.Status.SUCCESS)
                .setMaxResults(1)
                .getResultStream().findFirst();
    }

    public Optional<TiSyncRun> latestRun() {
        return entityManager.createQuery("select r from TiSyncRun r order by r.startedAt desc", TiSyncRun.class)
                .setMaxResults(1)
                .getResultStream().findFirst();
    }

    // ------------------------------------------------------------------ descarga

    private SyncResult pull(String builtAt, String requestedBy) {
        Instant started = Instant.now();
        Snapshot snapshot;
        try {
            snapshot = download(builtAt);
        } catch (LyftTiException | IllegalStateException ex) {
            recordFailure(started, builtAt, requestedBy, ex.getMessage());
            return new SyncResult(Outcome.FAILED, builtAt, null, ex.getMessage());
        }

        try {
            TiSyncRun run = QuarkusTransaction.requiringNew().call(() -> store(snapshot, started, requestedBy));
            LOG.infof("Lyft TI: datos de %s guardados (%d decisiones, %d componentes, %d artículos) en %d ms",
                    builtAt, run.decisions, run.components, run.articles,
                    java.time.Duration.between(started, Instant.now()).toMillis());
            return new SyncResult(Outcome.UPDATED, builtAt, run.decisions, "Datos actualizados.");
        } catch (RuntimeException ex) {
            LOG.errorf(ex, "Lyft TI: no se pudo guardar la copia de %s", builtAt);
            String message = "No se pudo guardar la copia en MySQL: " + ex.getClass().getSimpleName();
            recordFailure(started, builtAt, requestedBy, message);
            return new SyncResult(Outcome.FAILED, builtAt, null, message);
        }
    }

    Snapshot download(String builtAt) {
        JsonNode summary = client.summary(Mode.BACKGROUND);
        String summaryBuiltAt = summary.path("meta").path("built_at").asText(null);
        if (summaryBuiltAt != null && builtAt != null && !summaryBuiltAt.equals(builtAt)) {
            throw new IllegalStateException("Los datos cambiaron durante la descarga; se reintenta en la próxima revisión.");
        }

        List<JsonNode> decisions = pageAll((limit, offset) -> client.search(java.util.Map.of(), limit, offset,
                Mode.BACKGROUND), "decisiones");
        Set<String> keys = new HashSet<>();
        for (JsonNode row : decisions) {
            String key = row.path("item_id").asText() + "|" + row.path("component_id").asText();
            if (!keys.add(key)) throw new IllegalStateException("La API devolvió la decisión " + key + " dos veces.");
        }

        JsonNode componentsResponse = client.components(Mode.BACKGROUND);
        List<JsonNode> components = new ArrayList<>();
        componentsResponse.path("components").forEach(components::add);
        int expectedComponents = componentsResponse.path("total").asInt(components.size());
        if (components.size() != expectedComponents) {
            throw new IllegalStateException("Llegaron " + components.size() + " de " + expectedComponents + " componentes.");
        }

        ArrayNode articles = objectMapper.createArrayNode();
        pageAll((limit, offset) -> client.articles(limit, offset, Mode.BACKGROUND), "artículos").forEach(articles::add);

        String after = feedBuiltAt(client.health(Mode.BACKGROUND));
        if (!Objects.equals(after, builtAt)) {
            throw new IllegalStateException("Los datos cambiaron durante la descarga; se reintenta en la próxima revisión.");
        }
        return new Snapshot(builtAt, summary, decisions, components, articles);
    }

    interface PageFetcher {
        JsonNode page(int limit, int offset);
    }

    /** Pide páginas de 500 hasta juntar {@code total}. Falla si la API devuelve menos filas de las que anuncia. */
    static List<JsonNode> pageAll(PageFetcher fetcher, String what) {
        List<JsonNode> rows = new ArrayList<>();
        int offset = 0;
        int total = -1;
        for (int page = 0; page < MAX_PAGES; page++) {
            JsonNode response = fetcher.page(PAGE_SIZE, offset);
            int pageTotal = response.path("total").asInt(-1);
            if (pageTotal < 0) throw new IllegalStateException("La respuesta de " + what + " no trae 'total'.");
            if (total == -1) total = pageTotal;
            else if (pageTotal != total) {
                throw new IllegalStateException("El total de " + what + " cambió durante la descarga.");
            }
            JsonNode results = response.path("results");
            int returned = response.path("returned").asInt(results.size());
            results.forEach(rows::add);
            offset += returned;
            if (returned == 0 || offset >= total) break;
        }
        if (rows.size() != total) {
            throw new IllegalStateException("Llegaron " + rows.size() + " de " + total + " " + what + ".");
        }
        return rows;
    }

    // ------------------------------------------------------------------ guardado

    private TiSyncRun store(Snapshot snapshot, Instant started, String requestedBy) {
        Instant now = Instant.now();
        entityManager.createQuery("delete from TiDecision").executeUpdate();
        entityManager.createQuery("delete from TiComponent").executeUpdate();

        int count = 0;
        for (JsonNode row : snapshot.decisions()) {
            TiDecision decision = LyftTiMapper.decision(row, snapshot.feedBuiltAt(), now);
            entityManager.persist(decision);
            if (++count % 100 == 0) {
                entityManager.flush();
                entityManager.clear();
            }
        }
        for (JsonNode node : snapshot.components()) {
            entityManager.persist(LyftTiMapper.component(node, snapshot.feedBuiltAt(), now));
        }

        JsonNode summary = snapshot.summary();
        TiSyncRun run = new TiSyncRun();
        run.status = TiSyncRun.Status.SUCCESS;
        run.requestedBy = requestedBy;
        run.startedAt = started;
        run.finishedAt = Instant.now();
        run.feedBuiltAt = snapshot.feedBuiltAt();
        run.epssScoreDate = LyftTiMapper.text(summary.path("meta").path("as_of"), "epss_score_date");
        JsonNode range = summary.path("published_range");
        run.newestPublished = range.isArray() && range.size() > 1 ? LyftTiMapper.cut(range.get(1).asText(), 16) : null;
        run.decisions = snapshot.decisions().size();
        run.distinctCves = summary.path("totals").path("distinct_cves").asInt(0);
        run.components = snapshot.components().size();
        run.articles = snapshot.articles().size();
        run.summaryJson = summary;
        ObjectNode articles = objectMapper.createObjectNode();
        articles.put("total", snapshot.articles().size());
        articles.set("results", snapshot.articles());
        run.articlesJson = articles;
        entityManager.persist(run);
        pruneOldRuns();
        return run;
    }

    private void pruneOldRuns() {
        List<String> old = entityManager.createQuery("select r.id from TiSyncRun r order by r.startedAt desc", String.class)
                .setFirstResult(KEEP_RUNS)
                .getResultList();
        if (!old.isEmpty()) {
            entityManager.createQuery("delete from TiSyncRun r where r.id in :ids").setParameter("ids", old).executeUpdate();
        }
    }

    private void recordFailure(Instant started, String builtAt, String requestedBy, String message) {
        try {
            QuarkusTransaction.requiringNew().run(() -> {
                TiSyncRun run = new TiSyncRun();
                run.status = TiSyncRun.Status.FAILED;
                run.requestedBy = requestedBy;
                run.startedAt = started;
                run.finishedAt = Instant.now();
                run.feedBuiltAt = builtAt;
                run.error = LyftTiMapper.cut(message, 1000);
                entityManager.persist(run);
            });
        } catch (RuntimeException ex) {
            LOG.errorf(ex, "Lyft TI: no se pudo registrar la sincronización fallida");
        }
    }

    private static String feedBuiltAt(JsonNode health) {
        String value = health.path("feed_built_at").asText(null);
        if (value == null || value.isBlank()) throw new LyftTiException(LyftTiException.Kind.UPSTREAM,
                "La respuesta de /health no trae feed_built_at.");
        return value;
    }
}
