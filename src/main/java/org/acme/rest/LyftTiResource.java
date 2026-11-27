package org.acme.rest;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import org.acme.client.LyftTiClient;
import org.acme.domain.entity.TiSyncRun;
import org.acme.security.CurrentUser;
import org.acme.service.LyftTiCveLookupService;
import org.acme.service.LyftTiQueryService;
import org.acme.service.LyftTiSyncService;
import org.eclipse.microprofile.openapi.annotations.Operation;

import java.time.Instant;

/**
 * Sección "Inteligencia de amenazas": datos de la API de Lyft servidos desde la copia en MySQL. Requiere token de
 * Firebase como todo /api/*. La llave de Lyft nunca sale del backend.
 *
 * <p>El inventario de Lyft es inferido y sin versiones: cada respuesta lleva {@code architectureInferred: true}. El
 * tier de Lyft no reemplaza la prioridad de Argus.</p>
 */
@Path("/api/v1/ti")
@Produces(MediaType.APPLICATION_JSON)
public class LyftTiResource {
    static final String FRESHNESS_NOTE = "feed_built_at es cuándo se construyeron los datos, no qué tan recientes son "
            + "los CVE: para eso mira newestPublished (CVE más reciente) y epssScoreDate.";

    /** Copia guardada en MySQL (null si todavía no hay ninguna). */
    public record DataInfo(String feedBuiltAt, Instant syncedAt, String epssScoreDate, String newestPublished,
                           Integer decisions, Integer distinctCves, Integer components, Integer articles) {
        static DataInfo of(TiSyncRun run) {
            return new DataInfo(run.feedBuiltAt, run.finishedAt, run.epssScoreDate, run.newestPublished, run.decisions,
                    run.distinctCves, run.components, run.articles);
        }
    }

    public record RunInfo(String status, String requestedBy, Instant startedAt, Instant finishedAt, String feedBuiltAt,
                          String error) {
        static RunInfo of(TiSyncRun run) {
            return new RunInfo(run.status.name().toLowerCase(), run.requestedBy, run.startedAt, run.finishedAt,
                    run.feedBuiltAt, run.error);
        }
    }

    /**
     * @param configured       hay URL y llave
     * @param keyRejected      Lyft respondió 401: no se usa la llave hasta reiniciar el backend
     * @param upstreamBuiltAt  feed_built_at que reportó /health en la última revisión
     * @param updateAvailable  /health reporta datos más nuevos que la copia guardada
     */
    public record StatusResponse(boolean configured, boolean keyRejected, boolean syncing, Instant lastCheckAt,
                                 String lastCheckError, String upstreamBuiltAt, boolean updateAvailable, DataInfo data,
                                 RunInfo lastRun, boolean architectureInferred, String freshnessNote) {
    }

    public record SummaryResponse(StatusResponse status, JsonNode summary) {
    }

    @Inject
    LyftTiClient client;

    @Inject
    LyftTiSyncService sync;

    @Inject
    LyftTiQueryService query;

    @Inject
    LyftTiCveLookupService cveLookup;

    @Inject
    CurrentUser currentUser;

    @GET
    @Path("/status")
    @Operation(summary = "Configuration and freshness of the local copy of the Lyft threat-intelligence API")
    public StatusResponse status() {
        TiSyncRun success = sync.latestSuccess().orElse(null);
        TiSyncRun last = sync.latestRun().orElse(null);
        String upstream = sync.lastSeenFeedBuiltAt();
        boolean updateAvailable = upstream != null && (success == null || !upstream.equals(success.feedBuiltAt));
        return new StatusResponse(client.configured(), client.keyRejected(), sync.isRunning(), sync.lastCheckAt(),
                sync.lastCheckError(), upstream, updateAvailable, success == null ? null : DataInfo.of(success),
                last == null ? null : RunInfo.of(last), true, FRESHNESS_NOTE);
    }

    @GET
    @Path("/summary")
    @Operation(summary = "Stored /summary of the Lyft threat-intelligence API (null until the first sync)")
    public SummaryResponse summary() {
        JsonNode summary = sync.latestSuccess().map(r -> r.summaryJson).orElse(null);
        return new SummaryResponse(status(), summary);
    }

    @GET
    @Path("/decisions")
    @Operation(summary = "Stored decisions: tier first, then score inside the tier. Same filters as /search")
    public LyftTiQueryService.DecisionPage decisions(@QueryParam("product") String product,
                                                     @QueryParam("text") String text,
                                                     @QueryParam("cve") String cve,
                                                     @QueryParam("tier") String tier,
                                                     @QueryParam("from") String from,
                                                     @QueryParam("to") String to,
                                                     @QueryParam("kev") Boolean kev,
                                                     @QueryParam("review") Boolean review,
                                                     @QueryParam("cwe") String cwe,
                                                     @QueryParam("component") String component,
                                                     @QueryParam("limit") Integer limit,
                                                     @QueryParam("offset") Integer offset) {
        return query.search(new LyftTiQueryService.Filters(product, text, cve, tier, from, to, kev, review, cwe,
                component), limit, offset);
    }

    @GET
    @Path("/decisions/{itemId}/{componentId}")
    @Operation(summary = "Full stored decision row (as returned by the Lyft API)")
    public JsonNode decision(@PathParam("itemId") String itemId, @PathParam("componentId") String componentId) {
        return query.decision(itemId, componentId)
                .orElseThrow(() -> new NotFoundException("Esa decisión no está en la copia actual."));
    }

    @GET
    @Path("/cve/{id}")
    @Operation(summary = "Look up one CVE: stored copy first, then the live API (rate-limited per user, cached 24 h)")
    public LyftTiCveLookupService.LookupResult cve(@PathParam("id") String id) {
        return cveLookup.lookup(id, currentUser.get().uid());
    }

    @POST
    @Path("/sync")
    @Operation(summary = "Check /health now and download the data if feed_built_at changed")
    public LyftTiSyncService.SyncResult syncNow() {
        return sync.syncIfChanged(currentUser.get().email());
    }
}
