package org.acme.service;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ThreatFeedFetcherTest {
    private static final List<String> ALLOWED = List.of("martinmolina.com.mx");
    private static final ThreatFeedFetcher.Resolver PUBLIC = host -> new InetAddress[]{
            InetAddress.getByAddress(host, new byte[]{(byte) 203, 0, 113, 10})};

    @Test
    void acceptsTheAllowedFeedUrl() {
        URI uri = ThreatFeedFetcher.validate("  http://martinmolina.com.mx/concentracion/lyft-threat-feed.xml ",
                ALLOWED, PUBLIC);
        assertEquals("http://martinmolina.com.mx/concentracion/lyft-threat-feed.xml", uri.toString());
    }

    @Test
    void acceptsSubdomainsOfAnAllowedHost() {
        assertNotNull(ThreatFeedFetcher.validate("https://www.martinmolina.com.mx/feed.xml", ALLOWED, PUBLIC));
    }

    @Test
    void rejectsHostsOutsideTheAllowlist() {
        assertRejected("https://evil.example/feed.xml", "no está en la lista");
        assertRejected("https://martinmolina.com.mx.evil.example/feed.xml", "no está en la lista");
    }

    @Test
    void rejectsOtherSchemesCredentialsAndPorts() {
        assertRejected("file:///etc/passwd", "http://");
        assertRejected("ftp://martinmolina.com.mx/feed.xml", "http://");
        assertRejected("http://user:pass@martinmolina.com.mx/feed.xml", "usuario");
        assertRejected("http://martinmolina.com.mx:8081/feed.xml", "puertos");
        assertRejected("", "URL");
    }

    @Test
    void rejectsAllowedHostsThatResolveToInternalAddresses() {
        for (byte[] ip : List.of(new byte[]{127, 0, 0, 1}, new byte[]{10, 0, 0, 5},
                new byte[]{(byte) 169, (byte) 254, (byte) 169, (byte) 254}, new byte[]{(byte) 192, (byte) 168, 1, 1})) {
            ThreatFeedFetcher.Resolver internal = host -> new InetAddress[]{InetAddress.getByAddress(host, ip)};
            FeedException error = assertThrows(FeedException.class,
                    () -> ThreatFeedFetcher.validate("http://martinmolina.com.mx/f.xml", ALLOWED, internal));
            assertTrue(error.getMessage().contains("interna"));
        }
    }

    @Test
    void unknownHostIsA400() {
        ThreatFeedFetcher.Resolver missing = host -> {
            throw new UnknownHostException(host);
        };
        FeedException error = assertThrows(FeedException.class,
                () -> ThreatFeedFetcher.validate("http://martinmolina.com.mx/f.xml", ALLOWED, missing));
        assertEquals(400, error.status());
    }

    private static void assertRejected(String url, String messagePart) {
        FeedException error = assertThrows(FeedException.class, () -> ThreatFeedFetcher.validate(url, ALLOWED, PUBLIC));
        assertEquals(400, error.status());
        assertTrue(error.getMessage().contains(messagePart), error.getMessage());
    }
}
