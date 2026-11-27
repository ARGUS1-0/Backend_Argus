package org.acme.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Cliente de solo lectura de la API de inteligencia de amenazas de Lyft ("Lyft TI API", ver AGENT_GUIDE).
 *
 * <ul>
 *   <li>La URL y la llave salen de {@code LYFT_TI_API_URL} y {@code LYFT_TI_API_KEY}. La llave viaja solo en el
 *       header {@code X-API-Key}: nunca en la URL, en un log ni en un mensaje de error.</li>
 *   <li>Solo {@code GET}, sin seguir redirecciones, con timeouts y tamaño máximo de respuesta.</li>
 *   <li>Reintentos según la sección 6 de la guía. En modo {@link Mode#INTERACTIVE} (una petición del dashboard)
 *       no se espera un minuto por un 429 o un 502: se responde el error de inmediato.</li>
 *   <li>Un 401 detiene el cliente: no se vuelve a llamar con la llave hasta reiniciar el backend.</li>
 * </ul>
 */
@ApplicationScoped
public class LyftTiClient {
    private static final Logger LOG = Logger.getLogger(LyftTiClient.class);
    static final String KEY_HEADER = "X-API-Key";
    static final Pattern CVE_ID = Pattern.compile("^CVE-\\d{4}-\\d{4,7}$");

    /** BACKGROUND = job de sincronización (puede esperar); INTERACTIVE = petición de un usuario. */
    public enum Mode { BACKGROUND, INTERACTIVE }

    /** Respuesta cruda: código y cuerpo. */
    record RawResponse(int status, byte[] body) {
    }

    /** Hace la petición HTTP; se reemplaza en las pruebas. */
    interface Transport {
        RawResponse get(URI uri, Map<String, String> headers, Duration timeout) throws IOException, InterruptedException;
    }

    /** Espera entre reintentos; se reemplaza en las pruebas. */
    interface Sleeper {
        void sleep(Duration duration) throws InterruptedException;
    }

    @ConfigProperty(name = "argus.lyft-ti.url")
    Optional<String> url;

    @ConfigProperty(name = "argus.lyft-ti.api-key")
    Optional<String> apiKey;

    @ConfigProperty(name = "argus.lyft-ti.lang", defaultValue = "es")
    String lang;

    @ConfigProperty(name = "argus.lyft-ti.connect-timeout", defaultValue = "PT5S")
    Duration connectTimeout;

    @ConfigProperty(name = "argus.lyft-ti.read-timeout", defaultValue = "PT30S")
    Duration readTimeout;

    /** /cve/{id} puede tardar hasta un minuto si NVD está limitando. */
    @ConfigProperty(name = "argus.lyft-ti.cve-timeout", defaultValue = "PT90S")
    Duration cveTimeout;

    @ConfigProperty(name = "argus.lyft-ti.max-bytes", defaultValue = "16777216")
    int maxBytes;

    @Inject
    ObjectMapper objectMapper;

    URI baseUri;
    Transport transport;
    Sleeper sleeper = duration -> Thread.sleep(duration.toMillis());

    /** Momento del último 401. Mientras no sea null no se usa la llave. */
    volatile Instant keyRejectedAt;

    @PostConstruct
    void init() {
        try {
            baseUri = url.map(String::trim).filter(u -> !u.isEmpty()).map(LyftTiClient::parseBase).orElse(null);
        } catch (IllegalArgumentException ex) {
            LOG.error(ex.getMessage() + ". La inteligencia de amenazas de Lyft queda apagada.");
            baseUri = null;
        }
        if (transport == null) transport = httpTransport(connectTimeout, maxBytes);
        if (baseUri != null && !hasKey()) {
            LOG.warn("LYFT_TI_API_URL está definida pero LYFT_TI_API_KEY no: la inteligencia de amenazas de Lyft queda apagada");
        }
    }

    // ------------------------------------------------------------------ estado

    /** URL y llave presentes. */
    public boolean configured() {
        return baseUri != null && hasKey();
    }

    public boolean keyRejected() {
        return keyRejectedAt != null;
    }

    public Instant keyRejectedAt() {
        return keyRejectedAt;
    }

    /** Idioma que se pide a la API (es). */
    public String language() {
        return lang;
    }

    // ------------------------------------------------------------------ endpoints

    /** {@code GET /health}: no usa la llave, solo prueba la red. */
    public JsonNode health(Mode mode) {
        requireBase();
        return json(fetch("/health", Map.of(), readTimeout, mode, false));
    }

    /** {@code GET /summary}. */
    public JsonNode summary(Mode mode) {
        return json(fetch("/summary", withLang(Map.of()), readTimeout, mode, true));
    }

    /** Una página de {@code GET /search}. Los filtros vacíos se omiten. */
    public JsonNode search(Map<String, String> filters, int limit, int offset, Mode mode) {
        Map<String, String> query = new LinkedHashMap<>(filters == null ? Map.of() : filters);
        query.put("limit", String.valueOf(Math.max(1, Math.min(limit, 500))));
        query.put("offset", String.valueOf(Math.max(0, offset)));
        return json(fetch("/search", withLang(query), readTimeout, mode, true));
    }

    /** {@code GET /components}: las 106 piezas del inventario inferido. */
    public JsonNode components(Mode mode) {
        return json(fetch("/components", withLang(Map.of()), readTimeout, mode, true));
    }

    /** Una página de {@code GET /articles}. */
    public JsonNode articles(int limit, int offset, Mode mode) {
        Map<String, String> query = new LinkedHashMap<>();
        query.put("limit", String.valueOf(Math.max(1, Math.min(limit, 500))));
        query.put("offset", String.valueOf(Math.max(0, offset)));
        return json(fetch("/articles", withLang(query), readTimeout, mode, true));
    }

    /**
     * {@code GET /cve/{id}} en vivo. Vacío si la API responde 404 ("aún no está en NVD"). Cada llamada cuenta para
     * el límite de 20 por minuto de la API: quien llama debe aplicar su propio límite y caché.
     */
    public Optional<JsonNode> cve(String cveId, Mode mode) {
        String id = normalizeCveId(cveId);
        try {
            return Optional.of(json(fetch("/cve/" + id, withLang(Map.of()), cveTimeout, mode, true)));
        } catch (LyftTiException ex) {
            if (ex.kind() == LyftTiException.Kind.NOT_FOUND) return Optional.empty();
            throw ex;
        }
    }

    /** {@code GET /report}: el reporte HTML (~750 KB). Solo para mostrarlo en un iframe aislado o descargarlo. */
    public byte[] report(Mode mode) {
        return fetch("/report", withLang(Map.of()), cveTimeout, mode, true);
    }

    // ------------------------------------------------------------------ utilidades (probadas sin red)

    /** {@code CVE-AAAA-NNNN} en mayúsculas, o {@link LyftTiException} BAD_REQUEST. */
    public static String normalizeCveId(String raw) {
        String id = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (id.length() > 32 || !CVE_ID.matcher(id).matches()) {
            throw new LyftTiException(LyftTiException.Kind.BAD_REQUEST,
                    "El id debe tener la forma CVE-AAAA-NNNN (por ejemplo CVE-2026-12345).");
        }
        return id;
    }

    static URI parseBase(String raw) {
        URI uri = URI.create(raw.replaceAll("/+$", ""));
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https") || uri.getHost() == null || uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("LYFT_TI_API_URL debe ser http(s)://host[:puerto], sin usuario ni contraseña");
        }
        return uri;
    }

    static String queryString(Map<String, String> query) {
        return query.entrySet().stream()
                .filter(e -> e.getValue() != null && !e.getValue().isBlank())
                .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(e.getValue().trim(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }

    // ------------------------------------------------------------------ HTTP

    private byte[] fetch(String path, Map<String, String> query, Duration timeout, Mode mode, boolean withKey) {
        requireBase();
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Accept", "application/json, text/html;q=0.9");
        headers.put("User-Agent", "Argus-LyftTi/1.0");
        if (withKey) {
            if (!hasKey()) {
                throw new LyftTiException(LyftTiException.Kind.NOT_CONFIGURED,
                        "Falta LYFT_TI_API_KEY en el entorno del backend.");
            }
            if (keyRejected()) {
                throw new LyftTiException(LyftTiException.Kind.KEY_REJECTED, 401,
                        "La API de Lyft rechazó la llave (401). Revisa LYFT_TI_API_KEY y reinicia el backend.");
            }
            headers.put(KEY_HEADER, apiKey.get().trim());
        }

        String qs = queryString(query);
        URI uri = URI.create(baseUri + path + (qs.isEmpty() ? "" : "?" + qs));

        int retries429 = 0;
        int retries502 = 0;
        int retries503 = 0;
        while (true) {
            RawResponse response;
            try {
                response = transport.get(uri, headers, timeout);
            } catch (IOException ex) {
                LOG.warnf("Lyft TI %s: sin respuesta (%s)", path, ex.getClass().getSimpleName());
                throw new LyftTiException(LyftTiException.Kind.UNREACHABLE,
                        "No se pudo conectar con la API de inteligencia de amenazas (red Tailscale o servicio caído).");
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new LyftTiException(LyftTiException.Kind.UNREACHABLE, "Se interrumpió la consulta a la API de Lyft.");
            }

            int status = response.status();
            if (status == 200) return response.body();

            String detail = errorText(response.body());
            switch (status) {
                case 401 -> {
                    if (keyRejectedAt == null) {
                        keyRejectedAt = Instant.now();
                        LOG.error("La API de Lyft respondió 401 (llave faltante o incorrecta). No se volverá a llamar "
                                + "con la llave hasta reiniciar el backend. Revisa LYFT_TI_API_KEY.");
                    }
                    throw new LyftTiException(LyftTiException.Kind.KEY_REJECTED, 401,
                            "La API de Lyft rechazó la llave (401). Revisa LYFT_TI_API_KEY y reinicia el backend.");
                }
                case 400, 414 -> throw new LyftTiException(LyftTiException.Kind.BAD_REQUEST, status,
                        "La API de Lyft rechazó la consulta: " + detail);
                case 404 -> throw new LyftTiException(LyftTiException.Kind.NOT_FOUND, 404, "No encontrado: " + detail);
                case 429 -> {
                    if (mode == Mode.BACKGROUND && retries429 < 2) {
                        retries429++;
                        pause(Duration.ofSeconds(65), path, status);
                        continue;
                    }
                    throw new LyftTiException(LyftTiException.Kind.RATE_LIMITED, 429,
                            "La API de Lyft alcanzó su límite de consultas. Espera un minuto.");
                }
                case 502 -> {
                    if (mode == Mode.BACKGROUND && retries502 < 3) {
                        retries502++;
                        pause(Duration.ofSeconds(30), path, status);
                        continue;
                    }
                    throw new LyftTiException(LyftTiException.Kind.UPSTREAM, 502,
                            "Una fuente de la API de Lyft (NVD u otra) falló. Intenta más tarde.");
                }
                case 503 -> {
                    // Un archivo de datos faltante no se arregla reintentando.
                    boolean missingData = detail.toLowerCase(Locale.ROOT).contains("not found");
                    if (!missingData && retries503 < 1) {
                        retries503++;
                        pause(Duration.ofSeconds(10), path, status);
                        continue;
                    }
                    throw new LyftTiException(LyftTiException.Kind.UNAVAILABLE, 503, missingData
                            ? "A la API de Lyft le falta un archivo de datos; avisa al responsable del servicio."
                            : "La API de Lyft está ocupada con otras búsquedas en vivo. Intenta en unos segundos.");
                }
                default -> throw new LyftTiException(LyftTiException.Kind.UPSTREAM, status,
                        "La API de Lyft respondió con el código " + status + ".");
            }
        }
    }

    private void pause(Duration duration, String path, int status) {
        LOG.infof("Lyft TI %s respondió %d; se reintenta en %d s", path, status, duration.toSeconds());
        try {
            sleeper.sleep(duration);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new LyftTiException(LyftTiException.Kind.UNREACHABLE, "Se interrumpió la consulta a la API de Lyft.");
        }
    }

    private JsonNode json(byte[] body) {
        try {
            return objectMapper.readTree(body);
        } catch (IOException ex) {
            throw new LyftTiException(LyftTiException.Kind.UPSTREAM, "La API de Lyft devolvió una respuesta que no es JSON.");
        }
    }

    /** El texto de {@code {"error": "..."}}, recortado y sin caracteres de control (es dato externo). */
    private String errorText(byte[] body) {
        String text;
        try {
            JsonNode node = objectMapper.readTree(body);
            text = node.path("error").asText("");
        } catch (IOException | RuntimeException ex) {
            text = "";
        }
        if (text.isBlank()) text = "sin detalle";
        text = text.replaceAll("\\p{Cntrl}", " ").trim();
        return text.length() > 200 ? text.substring(0, 200) + "…" : text;
    }

    private Map<String, String> withLang(Map<String, String> query) {
        Map<String, String> copy = new LinkedHashMap<>(query);
        copy.putIfAbsent("lang", lang);
        return copy;
    }

    private boolean hasKey() {
        return apiKey != null && apiKey.filter(k -> !k.isBlank()).isPresent();
    }

    private void requireBase() {
        if (baseUri == null) {
            throw new LyftTiException(LyftTiException.Kind.NOT_CONFIGURED,
                    "La API de inteligencia de amenazas no está configurada (LYFT_TI_API_URL).");
        }
    }

    private static Transport httpTransport(Duration connectTimeout, int maxBytes) {
        HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(connectTimeout)
                .build();
        return (uri, headers, timeout) -> {
            HttpRequest.Builder request = HttpRequest.newBuilder(uri).timeout(timeout).GET();
            headers.forEach(request::header);
            HttpResponse<InputStream> response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream body = response.body()) {
                byte[] bytes = body.readNBytes(maxBytes + 1);
                if (bytes.length > maxBytes) throw new IOException("response larger than " + maxBytes + " bytes");
                return new RawResponse(response.statusCode(), bytes);
            }
        };
    }
}
