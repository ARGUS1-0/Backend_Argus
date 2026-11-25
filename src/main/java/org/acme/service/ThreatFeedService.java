package org.acme.service;

import io.quarkus.narayana.jta.QuarkusTransaction;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.acme.domain.entity.ThreatIntelItem;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Lee un feed de avisos (RSS) y guarda cada aviso en {@code threat_intel_items}. Una nueva lectura del mismo feed
 * actualiza los avisos por su guid en lugar de duplicarlos.
 */
@ApplicationScoped
public class ThreatFeedService {
    private static final Logger LOG = Logger.getLogger(ThreatFeedService.class);

    public record ImportResult(String feedTitle, String feedUrl, boolean insecureTransport, int total, int created,
                               int updated, int suspicious, int knownExploited) {
    }

    @Inject
    ThreatFeedFetcher fetcher;

    @Inject
    EntityManager entityManager;

    /** La descarga va fuera de la transacción: solo el guardado abre una. */
    public ImportResult importFeed(String url) {
        ThreatFeedFetcher.FetchedFeed fetched = fetcher.fetch(url);

        ThreatFeedParser.ParsedFeed feed;
        try {
            feed = ThreatFeedParser.parse(fetched.body());
        } catch (IOException ex) {
            throw new FeedException(400, ex.getMessage());
        }
        if (feed.entries().isEmpty()) {
            throw new FeedException(400, "El feed no tiene avisos.");
        }

        String feedUrl = fetched.uri().toString();
        ImportResult result = QuarkusTransaction.requiringNew().call(() -> store(feed, feedUrl,
                fetched.insecureTransport()));
        LOG.infof("Feed %s: %d avisos (%d nuevos, %d sospechosos)", feedUrl, result.total(), result.created(),
                result.suspicious());
        return result;
    }

    public List<ThreatIntelItem> recent(int limit) {
        return entityManager.createQuery(
                        "select t from ThreatIntelItem t order by t.publishedAt desc nulls last, t.lastSeenAt desc",
                        ThreatIntelItem.class)
                .setMaxResults(Math.max(1, Math.min(limit, ThreatFeedParser.MAX_ITEMS)))
                .getResultList();
    }

    private ImportResult store(ThreatFeedParser.ParsedFeed feed, String feedUrl, boolean insecure) {
        List<String> guids = feed.entries().stream().map(ThreatFeedParser.Entry::guid).distinct().toList();
        Map<String, ThreatIntelItem> existing = entityManager.createQuery(
                        "select t from ThreatIntelItem t where t.guid in :guids", ThreatIntelItem.class)
                .setParameter("guids", guids)
                .getResultStream()
                .collect(Collectors.toMap(t -> t.guid, Function.identity()));

        Instant now = Instant.now();
        int created = 0;
        int updated = 0;
        int suspicious = 0;
        int kev = 0;
        for (ThreatFeedParser.Entry entry : feed.entries()) {
            ThreatIntelItem item = existing.get(entry.guid());
            boolean isNew = item == null;
            if (isNew) {
                item = new ThreatIntelItem();
                item.guid = entry.guid();
                existing.put(entry.guid(), item);
            }
            item.cveId = entry.cveId();
            item.title = entry.title();
            item.link = entry.link();
            item.category = entry.category();
            item.publishedAt = entry.publishedAt();
            item.description = entry.description();
            item.cvssScore = entry.cvssScore();
            item.severity = entry.severity();
            item.knownExploited = entry.knownExploited();
            item.suspicious = entry.suspicious();
            item.suspiciousReasons = entry.suspicious() ? String.join("\n", entry.suspiciousReasons()) : null;
            item.feedUrl = feedUrl;
            item.feedTitle = feed.title();
            item.lastSeenAt = now;
            if (isNew) {
                entityManager.persist(item);
                created++;
            } else {
                updated++;
            }
            if (entry.suspicious()) suspicious++;
            if (entry.knownExploited()) kev++;
        }
        return new ImportResult(feed.title(), feedUrl, insecure, feed.entries().size(), created, updated, suspicious,
                kev);
    }
}
