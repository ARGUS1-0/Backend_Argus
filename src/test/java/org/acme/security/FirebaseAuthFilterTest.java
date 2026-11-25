package org.acme.security;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class FirebaseAuthFilterTest {
    private static final TokenVerifier.AuthenticatedUser USER =
            new TokenVerifier.AuthenticatedUser("uid-1", "soc@argus.test", "SOC");
    private static final String AGENT_KEY = "0123456789abcdef0123456789abcdef";

    private FirebaseAuthFilter filter;
    private TokenVerifier verifier;

    @BeforeEach
    void setUp() throws Exception {
        verifier = mock(TokenVerifier.class);
        when(verifier.verify("good-token")).thenReturn(USER);
        when(verifier.verify("bad-token")).thenThrow(new TokenVerifier.InvalidTokenException("expired", null));
        filter = new FirebaseAuthFilter();
        filter.verifier = verifier;
        filter.enabled = true;
        filter.agentApiKey = Optional.of(AGENT_KEY);
        filter.currentUser = new CurrentUser();
    }

    @Test
    void exposesVerifiedUserToResources() {
        filter.filter(request("GET", "/api/v1/vulnerabilities", "Bearer good-token"));
        assertEquals(USER, filter.currentUser.get());
    }

    @Test
    void agentKeyAuthenticatesOnlyAgentEndpoints() {
        ContainerRequestContext agent = agentRequest("/api/v1/agent/findings/pending", AGENT_KEY);
        filter.filter(agent);
        verify(agent, never()).abortWith(any());
        verify(agent).setProperty(FirebaseAuthFilter.USER_PROPERTY, CurrentUser.AGENT);
        assertTrue(filter.currentUser.isAgent());

        // Fuera de /api/v1/agent/ la llave no sirve: se exige token de Firebase.
        assertAborted(agentRequest("/api/v1/vulnerabilities", AGENT_KEY), 401);
    }

    @Test
    void rejectsWrongOrUnconfiguredAgentKey() {
        assertAborted(agentRequest("/api/v1/agent/findings/pending", "wrong-key"), 401);

        filter.agentApiKey = Optional.empty();
        assertAborted(agentRequest("/api/v1/agent/findings/pending", AGENT_KEY), 401);
    }

    @Test
    void acceptsValidBearerTokenAndExposesUser() {
        ContainerRequestContext request = request("GET", "/api/v1/vulnerabilities", "Bearer good-token");
        filter.filter(request);

        verify(request, never()).abortWith(any());
        verify(request).setProperty(FirebaseAuthFilter.USER_PROPERTY, USER);
    }

    @Test
    void rejectsMissingOrMalformedHeaderWith401() {
        assertAborted(request("GET", "/api/v1/vulnerabilities", null), 401);
        assertAborted(request("GET", "/api/v1/vulnerabilities", "Basic dXNlcjpwYXNz"), 401);
        assertAborted(request("GET", "/api/v1/vulnerabilities", "Bearer   "), 401);
    }

    @Test
    void rejectsInvalidTokenWith401() {
        ContainerRequestContext request = request("POST", "/api/v1/ingest/nessus", "Bearer bad-token");
        assertAborted(request, 401);
    }

    @Test
    void answers503WhenFirebaseIsNotConfigured() throws Exception {
        when(verifier.verify("good-token"))
                .thenThrow(new TokenVerifier.VerifierUnavailableException("no credentials", null));
        assertAborted(request("GET", "/api/v1/vulnerabilities", "Bearer good-token"), 503);
    }

    @Test
    void skipsPreflightNonApiPathsAndDisabledMode() {
        ContainerRequestContext preflight = request("OPTIONS", "/api/v1/vulnerabilities", null);
        filter.filter(preflight);
        verify(preflight, never()).abortWith(any());

        ContainerRequestContext swagger = request("GET", "/q/swagger-ui", null);
        filter.filter(swagger);
        verify(swagger, never()).abortWith(any());

        filter.enabled = false;
        ContainerRequestContext api = request("GET", "/api/v1/vulnerabilities", null);
        filter.filter(api);
        verify(api, never()).abortWith(any());
    }

    private void assertAborted(ContainerRequestContext request, int status) {
        filter.filter(request);
        ArgumentCaptor<Response> captor = ArgumentCaptor.forClass(Response.class);
        verify(request).abortWith(captor.capture());
        assertEquals(status, captor.getValue().getStatus());
        verify(request, never()).setProperty(eq(FirebaseAuthFilter.USER_PROPERTY), any());
    }

    private static ContainerRequestContext agentRequest(String path, String key) {
        ContainerRequestContext request = request("GET", path, null);
        when(request.getHeaderString(FirebaseAuthFilter.AGENT_KEY_HEADER)).thenReturn(key);
        return request;
    }

    private static ContainerRequestContext request(String method, String path, String authorization) {
        ContainerRequestContext request = mock(ContainerRequestContext.class);
        UriInfo uriInfo = mock(UriInfo.class);
        when(uriInfo.getPath()).thenReturn(path);
        when(request.getUriInfo()).thenReturn(uriInfo);
        when(request.getMethod()).thenReturn(method);
        when(request.getHeaderString(HttpHeaders.AUTHORIZATION)).thenReturn(authorization);
        return request;
    }
}
