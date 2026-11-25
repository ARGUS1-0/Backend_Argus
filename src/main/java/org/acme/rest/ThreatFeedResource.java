package org.acme.rest;

import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import org.acme.domain.entity.ThreatIntelItem;
import org.acme.service.FeedException;
import org.acme.service.ThreatFeedService;
import org.eclipse.microprofile.openapi.annotations.Operation;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

/** Avisos de feeds de vulnerabilidades (RSS) para el dashboard. Requiere token de Firebase. */
@Path("/api/v1/feeds")
@Produces(MediaType.APPLICATION_JSON)
public class ThreatFeedResource {

    public record ImportRequest(String url) {
    }

    /** severity: critical|high|medium|low, o null si el aviso no trae CVSS ni marca KEV. */
    public record FeedAdvisoryResponse(String id, String cveId, String title, String link, String category,
                                       Instant publishedAt, String description, BigDecimal cvssScore,
                                       String severity, boolean knownExploited, boolean suspicious,
                                       List<String> suspiciousReasons, String feedTitle, String feedUrl,
                                       Instant lastSeenAt) {
        static FeedAdvisoryResponse of(ThreatIntelItem item) {
            return new FeedAdvisoryResponse(item.id, item.cveId, item.title, item.link, item.category,
                    item.publishedAt, item.description, item.cvssScore,
                    item.severity == null ? null : item.severity.name().toLowerCase(Locale.ROOT),
                    item.knownExploited, item.suspicious,
                    item.suspiciousReasons == null ? List.of() : List.of(item.suspiciousReasons.split("\n")),
                    item.feedTitle, item.feedUrl, item.lastSeenAt);
        }
    }

    @Inject
    ThreatFeedService feeds;

    @POST
    @Path("/import")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(summary = "Download an RSS vulnerability feed from an allowed domain and store its advisories")
    public ThreatFeedService.ImportResult importFeed(ImportRequest request) {
        if (request == null) throw new FeedException(400, "Escribe la URL del feed.");
        return feeds.importFeed(request.url());
    }

    @GET
    @Path("/items")
    @Operation(summary = "Stored feed advisories, most recent first")
    public List<FeedAdvisoryResponse> items(@QueryParam("limit") Integer limit) {
        return feeds.recent(limit == null ? 100 : limit).stream().map(FeedAdvisoryResponse::of).toList();
    }
}
