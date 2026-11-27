package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.client.LyftTiClient;
import org.acme.client.LyftTiException;
import org.acme.domain.entity.TiDecision;
import org.acme.domain.entity.TiSyncRun;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Busca un CVE: primero en la copia local (traducción y rationale_llm incluidos) y, si no está, en vivo con
 * {@code /cve/{id}}.
 *
 * <p>La API permite 20 búsquedas en vivo por minuto por dirección y todos los usuarios salen por la del backend. Por
 * eso hay un límite por usuario y otro global (ambos menores a 20), una caché de 24 h (igual a la de la API) y como
 * máximo 3 búsquedas en vivo a la vez (la API atiende 4).</p>
 */
@ApplicationScoped
public class LyftTiCveLookupService {
    static final int MAX_CACHE = 2000;
    static final Duration NOT_FOUND_TTL = Duration.ofHours(1);
    static final Duration WINDOW = Duration.ofMinutes(1);

    /**
     * Resultado normalizado.
     *
     * @param source   feed (copia local) o live (API en vivo)
     * @param status   ok | no_match | not_found ("aún no está en NVD")
     * @param decisions filas completas de la API (para live: sin rationale_llm ni predicted_cwe)
     */
    public record LookupResult(String cveId, String source, String status, boolean cached, String published,
                               String description, String descriptionLanguage, List<JsonNode> decisions,
                               String feedBuiltAt, String epssScoreDate, String asOfUtc, String note) {
    }

    record CacheEntry(LookupResult result, Instant expiresAt) {
    }

    @Inject
    LyftTiClient client;

    @Inject
    LyftTiQueryService query;

    @Inject
    LyftTiSyncService sync;

    @ConfigProperty(name = "argus.lyft-ti.cve-per-user-per-minute", defaultValue = "8")
    int perUserPerMinute;

    @ConfigProperty(name = "argus.lyft-ti.cve-global-per-minute", defaultValue = "15")
    int globalPerMinute;

    @ConfigProperty(name = "argus.lyft-ti.cve-cache-ttl", defaultValue = "PT24H")
    Duration cacheTtl;

    Clock clock = Clock.systemUTC();

    final Map<String, CacheEntry> cache = new ConcurrentHashMap<>();
    final Map<String, Deque<Instant>> perUser = new ConcurrentHashMap<>();
    final Deque<Instant> global = new ArrayDeque<>();
    final Semaphore liveSlots = new Semaphore(3);

    public LookupResult lookup(String rawId, String userId) {
        String cveId = LyftTiClient.normalizeCveId(rawId);

        List<TiDecision> stored = query.byCve(cveId);
        if (!stored.isEmpty()) return fromFeed(cveId, stored);

        Instant now = clock.instant();
        CacheEntry hit = cache.get(cveId);
        if (hit != null && hit.expiresAt().isAfter(now)) return withCached(hit.result());

        if (!client.configured()) {
            throw new LyftTiException(LyftTiException.Kind.NOT_CONFIGURED,
                    "La búsqueda en vivo no está disponible: falta LYFT_TI_API_URL o LYFT_TI_API_KEY.");
        }
        reserve(userId == null ? "anonymous" : userId, now);

        boolean acquired;
        try {
            acquired = liveSlots.tryAcquire(10, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new LyftTiException(LyftTiException.Kind.UNAVAILABLE, "Se interrumpió la búsqueda.");
        }
        if (!acquired) {
            throw new LyftTiException(LyftTiException.Kind.UNAVAILABLE,
                    "Hay demasiadas búsquedas en vivo en curso. Intenta en unos segundos.");
        }
        try {
            Optional<JsonNode> response = client.cve(cveId, LyftTiClient.Mode.INTERACTIVE);
            LookupResult result = response.map(body -> fromLive(cveId, body)).orElseGet(() -> notFound(cveId));
            remember(cveId, result, "not_found".equals(result.status()) ? NOT_FOUND_TTL : cacheTtl);
            return result;
        } finally {
            liveSlots.release();
        }
    }

    // ------------------------------------------------------------------ límites

    /** Cuenta la búsqueda en vivo o lanza RATE_LIMITED. Solo cuentan las llamadas a la API (no la caché). */
    synchronized void reserve(String userId, Instant now) {
        Instant cutoff = now.minus(WINDOW);
        prune(global, cutoff);
        Deque<Instant> mine = perUser.computeIfAbsent(userId, k -> new ArrayDeque<>());
        prune(mine, cutoff);
        if (mine.size() >= perUserPerMinute) {
            throw new LyftTiException(LyftTiException.Kind.RATE_LIMITED,
                    "Llegaste al límite de " + perUserPerMinute + " búsquedas en vivo por minuto. Espera un momento.");
        }
        if (global.size() >= globalPerMinute) {
            throw new LyftTiException(LyftTiException.Kind.RATE_LIMITED,
                    "Argus llegó al límite de búsquedas en vivo por minuto (compartido por todos los usuarios). "
                            + "Espera un momento.");
        }
        mine.addLast(now);
        global.addLast(now);
        if (perUser.size() > 1000) perUser.values().removeIf(Deque::isEmpty);
    }

    private static void prune(Deque<Instant> times, Instant cutoff) {
        while (!times.isEmpty() && !times.peekFirst().isAfter(cutoff)) times.pollFirst();
    }

    private void remember(String cveId, LookupResult result, Duration ttl) {
        Instant now = clock.instant();
        if (cache.size() >= MAX_CACHE) {
            cache.values().removeIf(e -> !e.expiresAt().isAfter(now));
            if (cache.size() >= MAX_CACHE) cache.clear();
        }
        cache.put(cveId, new CacheEntry(result, now.plus(ttl)));
    }

    // ------------------------------------------------------------------ resultados

    private LookupResult fromFeed(String cveId, List<TiDecision> stored) {
        JsonNode first = stored.get(0).payload;
        Optional<TiSyncRun> run = sync.latestSuccess();
        return new LookupResult(cveId, "feed", "ok", false,
                LyftTiMapper.text(first, "published"),
                LyftTiMapper.text(first, "description"),
                LyftTiMapper.text(first, "description_language"),
                stored.stream().map(d -> d.payload).toList(),
                stored.get(0).feedBuiltAt,
                run.map(r -> r.epssScoreDate).orElse(LyftTiMapper.text(first, "epss_score_date")),
                null,
                "El inventario de Lyft es inferido, no confirmado, y no tiene versiones.");
    }

    static LookupResult fromLive(String cveId, JsonNode body) {
        String status = "no_match".equals(body.path("status").asText()) ? "no_match" : "ok";
        List<JsonNode> decisions = new java.util.ArrayList<>();
        body.path("decisions").forEach(decisions::add);
        if (decisions.isEmpty()) status = "no_match";
        JsonNode data = body.path("data");
        // /cve/{id} devuelve la descripción cruda de NVD (en inglés aunque se pida lang=es).
        String language = decisions.isEmpty() ? "en"
                : Optional.ofNullable(LyftTiMapper.text(decisions.get(0), "description_language")).orElse("en");
        return new LookupResult(cveId, "live", status, false,
                LyftTiMapper.text(body, "published"),
                LyftTiMapper.text(body, "description"),
                language,
                decisions,
                null,
                LyftTiMapper.text(data, "epss_score_date"),
                LyftTiMapper.text(data, "as_of_utc"),
                LyftTiMapper.text(body, "note"));
    }

    static LookupResult notFound(String cveId) {
        return new LookupResult(cveId, "live", "not_found", false, null, null, null, List.of(), null, null, null,
                "NVD aún no tiene un registro de este CVE (puede ser un id mal escrito, reservado o demasiado nuevo).");
    }

    private static LookupResult withCached(LookupResult r) {
        return new LookupResult(r.cveId(), r.source(), r.status(), true, r.published(), r.description(),
                r.descriptionLanguage(), r.decisions(), r.feedBuiltAt(), r.epssScoreDate(), r.asOfUtc(), r.note());
    }
}
