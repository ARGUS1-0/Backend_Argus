package org.acme.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkus.rest.client.reactive.QuarkusRestClientBuilder;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.net.URI;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Cliente de la API REST de iTop ({@code /webservices/rest.php}, operación {@code core/get}, solo lectura).
 *
 * <p>Lo usa el agente para traer el contexto de negocio del activo: criticidad, datos que aloja y custodio.
 * La cuenta de iTop debe tener perfil de solo lectura además de "REST Services User".
 */
@ApplicationScoped
public class ItopClient {
    static final int MAX_OBJECTS = 20;
    private static final Pattern SELECT_CLASS = Pattern.compile("^\\s*SELECT\\s+([A-Za-z][A-Za-z0-9_]*)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern IP = Pattern.compile("^[0-9A-Fa-f:.]{2,45}$");

    /** Interfaz REST de iTop: todo va como formulario (auth_user, auth_pwd, json_data). */
    @Path("/webservices/rest.php")
    public interface ItopApi {
        @POST
        @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
        String call(@QueryParam("version") String version,
                    @FormParam("auth_user") String user,
                    @FormParam("auth_pwd") String password,
                    @FormParam("json_data") String jsonData);
    }

    public static class ItopException extends RuntimeException {
        public ItopException(String message) {
            super(message);
        }
    }

    @ConfigProperty(name = "argus.itop.url")
    Optional<String> url;

    @ConfigProperty(name = "argus.itop.user")
    Optional<String> user;

    @ConfigProperty(name = "argus.itop.password")
    Optional<String> password;

    @ConfigProperty(name = "argus.itop.api-version", defaultValue = "1.3")
    String apiVersion;

    @ConfigProperty(name = "argus.itop.asset-oql")
    String assetOql;

    @ConfigProperty(name = "argus.itop.allowed-classes")
    String allowedClassesConfig;

    @Inject
    ObjectMapper objectMapper;

    Set<String> allowedClasses;
    ItopApi api;

    @PostConstruct
    void init() {
        allowedClasses = Arrays.stream(allowedClassesConfig.split(","))
                .map(String::trim).filter(s -> !s.isEmpty())
                .map(s -> s.toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());
        url.filter(u -> !u.isBlank()).ifPresent(base -> api = QuarkusRestClientBuilder.newBuilder()
                .baseUri(URI.create(base.replaceAll("/+$", "")))
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(20, TimeUnit.SECONDS)
                .build(ItopApi.class));
    }

    public boolean configured() {
        return api != null;
    }

    /** Busca el CI dueño de un IP:puerto con la plantilla {@code argus.itop.asset-oql}. */
    public JsonNode findAsset(String ip, Integer port) {
        return query(assetOql(assetOql, ip, port));
    }

    /**
     * Ejecuta un {@code SELECT} de OQL de solo lectura. Solo se permiten las clases de
     * {@code argus.itop.allowed-classes}, para que el agente no lea objetos sensibles (usuarios, contraseñas...).
     */
    public JsonNode query(String oql) {
        String className = validateOql(oql, allowedClasses);
        if (!configured()) throw new ItopException("iTop is not configured (ITOP_URL)");

        ObjectNode request = objectMapper.createObjectNode()
                .put("operation", "core/get")
                .put("class", className)
                .put("key", oql.trim())
                .put("output_fields", "*+");
        String raw;
        try {
            raw = api.call(apiVersion, user.orElse(""), password.orElse(""), request.toString());
        } catch (RuntimeException ex) {
            throw new ItopException("iTop request failed: " + ex.getMessage());
        }
        return summarize(parse(raw));
    }

    // ------------------------------------------------------------------ utilidades (probadas sin red)

    static String assetOql(String template, String ip, Integer port) {
        if (ip == null || !IP.matcher(ip.trim()).matches()) throw new ItopException("Invalid ip");
        String portText = port == null || port <= 0 ? "" : String.valueOf(port);
        return template.replace("__IP__", ip.trim()).replace("__PORT__", portText);
    }

    static String validateOql(String oql, Set<String> allowed) {
        if (oql == null || oql.isBlank()) throw new ItopException("OQL is required");
        if (oql.length() > 1000) throw new ItopException("OQL is too long");
        Matcher matcher = SELECT_CLASS.matcher(oql);
        if (!matcher.find()) throw new ItopException("Only 'SELECT <Class> ...' OQL queries are allowed");
        String className = matcher.group(1);
        if (!allowed.contains(className.toLowerCase(Locale.ROOT))) {
            throw new ItopException("Class " + className + " is not allowed. Allowed: " + allowed);
        }
        return className;
    }

    private JsonNode parse(String raw) {
        try {
            JsonNode node = objectMapper.readTree(raw);
            if (node.path("code").asInt(-1) != 0) {
                throw new ItopException("iTop error " + node.path("code").asText() + ": " + node.path("message").asText());
            }
            return node;
        } catch (ItopException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ItopException("iTop returned a non-JSON response (check ITOP_URL and credentials)");
        }
    }

    /** {@code {count, truncated, objects:[{class, key, fields}]}}, con un máximo de {@link #MAX_OBJECTS}. */
    JsonNode summarize(JsonNode response) {
        ArrayNode objects = objectMapper.createArrayNode();
        int total = 0;
        for (JsonNode object : response.path("objects")) {
            total++;
            if (objects.size() >= MAX_OBJECTS) continue;
            objects.addObject()
                    .put("class", object.path("class").asText())
                    .put("key", object.path("key").asText())
                    .set("fields", object.path("fields"));
        }
        ObjectNode result = objectMapper.createObjectNode();
        result.put("source", "itop");
        result.put("count", total);
        result.put("truncated", total > objects.size());
        result.set("objects", objects);
        return result;
    }
}
