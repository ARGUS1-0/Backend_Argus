package org.acme.security;

import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.HttpMethod;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.Optional;

/**
 * Exige {@code Authorization: Bearer <Firebase ID token>} en todo {@code /api/*}.
 *
 * <p>El frontend lo obtiene con {@code await auth.currentUser.getIdToken()}. Las preflight CORS (OPTIONS) las
 * responde Quarkus antes de llegar aquí. El usuario verificado queda en la propiedad {@link #USER_PROPERTY}.
 *
 * <p>Excepción: en {@code /api/v1/agent/*} el agente de IA (un servicio, sin usuario de Firebase) puede mandar
 * {@code X-Argus-Agent-Key: <ARGUS_AGENT_API_KEY>} en lugar del token. Si la variable no está definida, solo se
 * aceptan tokens de Firebase.
 */
@Provider
@Priority(Priorities.AUTHENTICATION)
public class FirebaseAuthFilter implements ContainerRequestFilter {
    private static final Logger LOG = Logger.getLogger(FirebaseAuthFilter.class);
    public static final String USER_PROPERTY = "argus.user";
    public static final String AGENT_KEY_HEADER = "X-Argus-Agent-Key";
    private static final String BEARER = "Bearer ";
    private static final String AGENT_PATH = "api/v1/agent/";

    @Inject
    TokenVerifier verifier;

    @ConfigProperty(name = "argus.auth.enabled", defaultValue = "true")
    boolean enabled;

    @ConfigProperty(name = "argus.agent.api-key")
    Optional<String> agentApiKey;

    @Inject
    CurrentUser currentUser;

    @Override
    public void filter(ContainerRequestContext request) {
        if (!enabled || HttpMethod.OPTIONS.equals(request.getMethod())) return;
        String path = request.getUriInfo().getPath();
        if (path == null) return;
        if (path.startsWith("/")) path = path.substring(1);
        if (!path.startsWith("api/")) return;

        String agentKey = request.getHeaderString(AGENT_KEY_HEADER);
        if (agentKey != null && path.startsWith(AGENT_PATH)) {
            if (agentKeyMatches(agentKey)) {
                identify(request, CurrentUser.AGENT);
            } else {
                abort(request, Response.Status.UNAUTHORIZED, "Invalid " + AGENT_KEY_HEADER);
            }
            return;
        }

        String header = request.getHeaderString(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.regionMatches(true, 0, BEARER, 0, BEARER.length())
                || header.substring(BEARER.length()).isBlank()) {
            abort(request, Response.Status.UNAUTHORIZED, "Missing Authorization: Bearer <Firebase ID token>");
            return;
        }
        try {
            identify(request, verifier.verify(header.substring(BEARER.length()).trim()));
        } catch (TokenVerifier.InvalidTokenException ex) {
            LOG.debugf("Rejected token: %s", ex.getCause() == null ? ex.getMessage() : ex.getCause().getMessage());
            abort(request, Response.Status.UNAUTHORIZED, "Invalid or expired Firebase ID token");
        } catch (TokenVerifier.VerifierUnavailableException ex) {
            abort(request, Response.Status.SERVICE_UNAVAILABLE, "Authentication is not configured on the server");
        }
    }

    private void identify(ContainerRequestContext request, TokenVerifier.AuthenticatedUser user) {
        request.setProperty(USER_PROPERTY, user);
        currentUser.set(user);
    }

    /** Comparación en tiempo constante. Sin llave configurada nunca coincide. */
    private boolean agentKeyMatches(String candidate) {
        String expected = agentApiKey == null ? null : agentApiKey.filter(key -> !key.isBlank()).orElse(null);
        if (expected == null || candidate.isBlank()) return false;
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                candidate.trim().getBytes(StandardCharsets.UTF_8));
    }

    private static void abort(ContainerRequestContext request, Response.Status status, String message) {
        Response.ResponseBuilder response = Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .entity(Map.of("error", message));
        if (status == Response.Status.UNAUTHORIZED) response.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        request.abortWith(response.build());
    }
}
