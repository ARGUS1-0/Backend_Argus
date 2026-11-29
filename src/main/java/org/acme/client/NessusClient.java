package org.acme.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkus.rest.client.reactive.QuarkusRestClientBuilder;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.net.URI;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * API REST de Nessus (puerto 8834) con API keys ({@code X-ApiKeys}). Solo usa lo que las ediciones locales
 * permiten: lanzar un escaneo ya creado (con {@code alt_targets}), consultar su estado y exportar el CSV.
 * El escaneo base (política, credenciales) se crea una vez en la interfaz de Nessus.
 */
@ApplicationScoped
public class NessusClient {
    private static final Logger LOG = Logger.getLogger(NessusClient.class);

    @Path("/scans")
    public interface NessusApi {
        @POST
        @Path("/{id}/launch")
        @Consumes(MediaType.APPLICATION_JSON)
        String launch(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id, String body);

        @GET
        @Path("/{id}")
        String details(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id);

        @GET
        @Path("/{id}")
        String detailsAt(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id,
                         @QueryParam("history_id") Long historyId);

        @GET
        @Path("/{id}/hosts/{host}")
        String host(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id,
                    @PathParam("host") long hostId, @QueryParam("history_id") Long historyId);

        @GET
        @Path("/{id}/hosts/{host}/plugins/{plugin}")
        String plugin(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id,
                      @PathParam("host") long hostId, @PathParam("plugin") long pluginId,
                      @QueryParam("history_id") Long historyId);

        @POST
        @Path("/{id}/export")
        @Consumes(MediaType.APPLICATION_JSON)
        String export(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id,
                      @QueryParam("history_id") Long historyId, String body);

        @GET
        @Path("/{id}/export/{file}/status")
        String exportStatus(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id,
                            @PathParam("file") String file);

        @GET
        @Path("/{id}/export/{file}/download")
        byte[] download(@HeaderParam("X-ApiKeys") String keys, @PathParam("id") long id,
                        @PathParam("file") String file);
    }

    public static class NessusException extends RuntimeException {
        /** Código HTTP de Nessus, o 0 si el error no vino de una respuesta HTTP. */
        public final int status;

        public NessusException(String message) {
            this(message, 0);
        }

        public NessusException(String message, int status) {
            super(message);
            this.status = status;
        }

        /** Nessus rechazó la operación por la edición (Essentials no exporta por API: responde 400/403/412). */
        public boolean blockedByEdition() {
            return status == 400 || status == 403 || status == 412;
        }
    }

    /** Estado de un escaneo según Nessus, más el history_id de la ejecución pedida (si ya aparece). */
    public record ScanState(String status, Long historyId) {
    }

    @ConfigProperty(name = "argus.nessus.url")
    Optional<String> url;

    @ConfigProperty(name = "argus.nessus.access-key")
    Optional<String> accessKey;

    @ConfigProperty(name = "argus.nessus.secret-key")
    Optional<String> secretKey;

    /** Nessus usa un certificado autofirmado. Solo para la red interna de argus1, nunca para endpoints públicos. */
    @ConfigProperty(name = "argus.nessus.tls-trust-all", defaultValue = "false")
    boolean trustAll;

    @Inject
    ObjectMapper objectMapper;

    NessusApi api;

    @PostConstruct
    void init() {
        if (url.filter(u -> !u.isBlank()).isEmpty() || keys() == null) return;
        api = QuarkusRestClientBuilder.newBuilder()
                .baseUri(URI.create(url.get().trim().replaceAll("/+$", "")))
                .trustAll(trustAll)
                .verifyHost(!trustAll)
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(60, TimeUnit.SECONDS)
                .build(NessusApi.class);
        if (trustAll) LOG.warn("Nessus TLS verification is disabled (argus.nessus.tls-trust-all=true)");
    }

    public boolean configured() {
        return api != null;
    }

    /** @return el scan_uuid de la ejecución lanzada */
    public String launch(long scanId, List<String> targets) {
        ObjectNode body = objectMapper.createObjectNode();
        if (targets != null && !targets.isEmpty()) {
            targets.forEach(body.putArray("alt_targets")::add);
        }
        JsonNode response = call("launch", () -> api.launch(keys(), scanId, body.toString()));
        String uuid = response.path("scan_uuid").asText(null);
        if (uuid == null) throw new NessusException("Nessus did not return a scan_uuid");
        return uuid;
    }

    public ScanState state(long scanId, String scanUuid) {
        JsonNode response = call("scan details", () -> api.details(keys(), scanId));
        Long historyId = null;
        String status = response.path("info").path("status").asText("unknown");
        for (JsonNode entry : response.path("history")) {
            if (scanUuid != null && scanUuid.equals(entry.path("uuid").asText())) {
                historyId = entry.path("history_id").asLong();
                // El estado de la ejecución concreta manda sobre el del escaneo.
                status = entry.path("status").asText(status);
            }
        }
        return new ScanState(status, historyId);
    }

    /** Una ejecución del escaneo según su historial en Nessus. */
    public record HistoryEntry(long historyId, String uuid, String status) {
    }

    /**
     * Ejecución más reciente del escaneo (mayor history_id). Sirve en ediciones que no permiten lanzar por API
     * (Essentials responde 412): el escaneo se lanza en la interfaz o con el horario de Nessus y Argus lo importa.
     */
    public Optional<HistoryEntry> latestHistory(long scanId) {
        JsonNode response = call("scan details", () -> api.details(keys(), scanId));
        HistoryEntry latest = null;
        for (JsonNode entry : response.path("history")) {
            long id = entry.path("history_id").asLong(-1);
            String uuid = entry.path("uuid").asText(null);
            if (id < 0 || uuid == null) continue;
            if (latest == null || id > latest.historyId()) {
                latest = new HistoryEntry(id, uuid, entry.path("status").asText("unknown"));
            }
        }
        return Optional.ofNullable(latest);
    }

    /** @return el id del archivo de exportación */
    public String requestCsvExport(long scanId, Long historyId) {
        JsonNode response = call("export", () -> api.export(keys(), scanId, historyId, "{\"format\":\"csv\"}"));
        String file = response.path("file").asText(null);
        if (file == null) throw new NessusException("Nessus did not return an export file id");
        return file;
    }

    /** Detalle de una ejecución concreta: hosts y resumen de vulnerabilidades. */
    public JsonNode scanDetails(long scanId, Long historyId) {
        return call("scan details", () -> api.detailsAt(keys(), scanId, historyId));
    }

    /** Vulnerabilidades de un host (plugin_id y severidad 0-4) en esa ejecución. */
    public JsonNode hostDetails(long scanId, long hostId, Long historyId) {
        return call("host details", () -> api.host(keys(), scanId, hostId, historyId));
    }

    /** Salida del plugin por puerto y sus atributos (CVSS, CVE, descripción, solución). */
    public JsonNode pluginDetails(long scanId, long hostId, long pluginId, Long historyId) {
        return call("plugin details", () -> api.plugin(keys(), scanId, hostId, pluginId, historyId));
    }

    public boolean exportReady(long scanId, String fileId) {
        JsonNode response = call("export status", () -> api.exportStatus(keys(), scanId, fileId));
        return "ready".equalsIgnoreCase(response.path("status").asText());
    }

    public byte[] download(long scanId, String fileId) {
        try {
            return api.download(keys(), scanId, fileId);
        } catch (WebApplicationException ex) {
            throw new NessusException(describe("download", ex.getResponse().getStatus()));
        } catch (RuntimeException ex) {
            throw new NessusException("Nessus download failed: " + ex.getMessage());
        }
    }

    private JsonNode call(String operation, java.util.function.Supplier<String> request) {
        if (!configured()) throw new NessusException("Nessus is not configured (NESSUS_URL, NESSUS_ACCESS_KEY, NESSUS_SECRET_KEY)");
        try {
            return objectMapper.readTree(request.get());
        } catch (WebApplicationException ex) {
            int status = ex.getResponse().getStatus();
            throw new NessusException(describe(operation, status) + nessusError(ex), status);
        } catch (NessusException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new NessusException("Nessus " + operation + " failed: " + ex.getMessage());
        }
    }

    /** El cuerpo de error de Nessus ({"error":"..."}), si se puede leer. */
    private String nessusError(WebApplicationException ex) {
        try {
            String body = ex.getResponse().readEntity(String.class);
            String error = body == null ? null : objectMapper.readTree(body).path("error").asText(null);
            return error == null || error.isBlank() ? "" : ": " + error;
        } catch (RuntimeException | java.io.IOException ignored) {
            return "";
        }
    }

    /** Mensajes accionables para los códigos típicos de Nessus. */
    public static String describe(String operation, int status) {
        return switch (status) {
            case 401 -> "Nessus rejected the API keys (401). Regenerate them in Settings > My Account > API Keys";
            case 403 -> "Nessus denied '" + operation + "' (403). This Nessus edition may not allow it through the API "
                    + "(Nessus Essentials cannot export scans); export the CSV manually and upload it instead";
            case 404 -> "Nessus scan not found (404). Check NESSUS_SCAN_ID";
            case 409 -> "Nessus says the scan is already running (409)";
            case 412 -> "Nessus does not allow '" + operation + "' through the API in this edition (412)";
            default -> "Nessus " + operation + " failed with HTTP " + status;
        };
    }

    private String keys() {
        String access = accessKey == null ? null : accessKey.filter(k -> !k.isBlank()).orElse(null);
        String secret = secretKey == null ? null : secretKey.filter(k -> !k.isBlank()).orElse(null);
        return access == null || secret == null ? null : "accessKey=" + access.trim() + "; secretKey=" + secret.trim();
    }
}
