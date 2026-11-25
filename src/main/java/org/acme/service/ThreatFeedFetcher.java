package org.acme.service;

import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Descarga un feed desde el backend. El navegador no puede hacerlo (CORS) y una URL libre permitiría usar el backend
 * para llegar a servicios internos (SSRF), así que:
 * <ul>
 *   <li>Solo http/https, sin usuario:contraseña en la URL y en los puertos 80/443.</li>
 *   <li>El host debe estar en {@code argus.feeds.allowed-hosts} (o ser un subdominio de uno).</li>
 *   <li>Se rechazan hosts que resuelven a direcciones internas (loopback, privadas, link-local).</li>
 *   <li>No se siguen redirecciones; hay timeout y tamaño máximo.</li>
 * </ul>
 */
@ApplicationScoped
public class ThreatFeedFetcher {
    static final int MAX_URL_LENGTH = 2048;

    public record FetchedFeed(URI uri, byte[] body, boolean insecureTransport) {
    }

    /** Resuelve un host a sus direcciones; se reemplaza en las pruebas. */
    interface Resolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    @ConfigProperty(name = "argus.feeds.allowed-hosts", defaultValue = "martinmolina.com.mx")
    List<String> allowedHosts;

    @ConfigProperty(name = "argus.feeds.max-bytes", defaultValue = "5242880")
    int maxBytes;

    @ConfigProperty(name = "argus.feeds.timeout", defaultValue = "PT15S")
    Duration timeout;

    Resolver resolver = InetAddress::getAllByName;

    public FetchedFeed fetch(String rawUrl) {
        URI uri = validate(rawUrl, allowedHosts, resolver);

        HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(timeout)
                .build();
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .header("Accept", "application/rss+xml, application/xml;q=0.9, text/xml;q=0.8")
                .header("User-Agent", "Argus-ThreatFeed/1.0")
                .GET()
                .build();

        HttpResponse<InputStream> response;
        try {
            response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (IOException ex) {
            throw new FeedException(503, "No se pudo descargar el feed: " + describe(ex));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new FeedException(503, "Se interrumpió la descarga del feed.");
        }

        try (InputStream body = response.body()) {
            int status = response.statusCode();
            if (status >= 300 && status < 400) {
                String location = response.headers().firstValue("Location").orElse("otra dirección");
                throw new FeedException(400, "El feed redirige a " + location
                        + ". Usa directamente esa URL (su dominio también debe estar permitido).");
            }
            if (status != 200) {
                throw new FeedException(503, "El servidor del feed respondió con el código " + status + ".");
            }
            byte[] bytes = body.readNBytes(maxBytes + 1);
            if (bytes.length > maxBytes) {
                throw new FeedException(400, "El feed supera el límite de " + (maxBytes / (1024 * 1024)) + " MB.");
            }
            if (bytes.length == 0) throw new FeedException(400, "El feed está vacío.");
            return new FetchedFeed(uri, bytes, "http".equals(uri.getScheme()));
        } catch (IOException ex) {
            throw new FeedException(503, "No se pudo leer el feed: " + describe(ex));
        }
    }

    /** Valida la URL contra las reglas anti-SSRF. Lanza {@link FeedException} 400 con el motivo. */
    static URI validate(String rawUrl, List<String> allowedHosts, Resolver resolver) {
        if (rawUrl == null || rawUrl.isBlank()) throw new FeedException(400, "Escribe la URL del feed.");
        String trimmed = rawUrl.trim();
        if (trimmed.length() > MAX_URL_LENGTH) throw new FeedException(400, "La URL es demasiado larga.");

        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException ex) {
            throw new FeedException(400, "La URL no es válida.");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new FeedException(400, "La URL debe empezar con http:// o https://.");
        }
        if (uri.getRawUserInfo() != null) {
            throw new FeedException(400, "La URL no puede incluir usuario ni contraseña.");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) throw new FeedException(400, "La URL no tiene un dominio válido.");
        host = host.toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        if (port != -1 && port != 80 && port != 443) {
            throw new FeedException(400, "Solo se permiten los puertos 80 y 443.");
        }
        if (!isAllowed(host, allowedHosts)) {
            throw new FeedException(400, "El dominio " + host + " no está en la lista de feeds permitidos "
                    + "(ARGUS_FEED_ALLOWED_HOSTS).");
        }

        InetAddress[] addresses;
        try {
            addresses = resolver.resolve(host);
        } catch (UnknownHostException ex) {
            throw new FeedException(400, "No se encontró el dominio " + host + ".");
        }
        if (addresses.length == 0 || Arrays.stream(addresses).anyMatch(ThreatFeedFetcher::isInternal)) {
            throw new FeedException(400, "El dominio " + host + " apunta a una dirección interna.");
        }

        try {
            // Normaliza esquema y host; se descarta el fragmento (#...), que no viaja al servidor.
            return new URI(scheme, null, host, port, uri.getRawPath() == null || uri.getRawPath().isEmpty()
                    ? "/" : uri.getPath(), uri.getQuery(), null);
        } catch (URISyntaxException ex) {
            throw new FeedException(400, "La URL no es válida.");
        }
    }

    static boolean isAllowed(String host, List<String> allowedHosts) {
        if (allowedHosts == null) return false;
        for (String allowed : allowedHosts) {
            if (allowed == null || allowed.isBlank()) continue;
            String domain = allowed.trim().toLowerCase(Locale.ROOT);
            if (host.equals(domain) || host.endsWith("." + domain)) return true;
        }
        return false;
    }

    static boolean isInternal(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) {
            return true;
        }
        byte[] raw = address.getAddress();
        if (address instanceof Inet6Address) {
            return (raw[0] & 0xFE) == 0xFC; // fc00::/7 (ULA)
        }
        int first = raw[0] & 0xFF;
        int second = raw[1] & 0xFF;
        return first == 0 || (first == 100 && second >= 64 && second <= 127); // 0.0.0.0/8 y CGNAT 100.64/10
    }

    private static String describe(IOException ex) {
        return ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
    }
}
