package org.acme.rest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.annotation.Retention;
import java.lang.annotation.Target;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static io.restassured.RestAssured.given;
import static java.lang.annotation.ElementType.FIELD;
import static java.lang.annotation.RetentionPolicy.RUNTIME;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.*;

/** Recorre HTTP -> validación -> servicio CDI -> cliente REST -> servidor Slack local. */
@QuarkusTest
@TestProfile(SlackNotificationFlowTest.FlowProfile.class)
@QuarkusTestResource(value = SlackNotificationFlowTest.SlackStub.class, restrictToAnnotatedClass = true)
class SlackNotificationFlowTest {
    private static final String ENDPOINT = "/api/v1/notifications/slack";
    private static final String AGENT_KEY = "offline-agent-key-for-http-tests";
    private static final String INSTRUCTION = """
            {
              "slack_target_user": "U0123456789",
              "vulnerabilidad": "Servicio expuesto sin autenticación",
              "criticidad": "ALTA",
              "cvss": 7.5,
              "recomendacion_mitigacion": "Restringir el acceso y habilitar autenticación."
            }
            """;

    @InjectSlackStub
    SlackStub slack;

    @BeforeEach
    void prepareSuccessfulSlackResponse() {
        slack.prepare(200, """
                {"ok":true,"channel":"C0123456789","ts":"1234567890.001","message":{"text":"accepted"}}
                """, null);
    }

    @Test
    void sendsFiveFieldsToSlackWithBearerAuthenticationAndSnakeCaseJson() {
        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body(INSTRUCTION)
                .when().post(ENDPOINT)
                .then().statusCode(200)
                .body("status", equalTo("DELIVERED"))
                .body("slack_target_user", equalTo("U0123456789"))
                .body("channel", equalTo("C0123456789"))
                .body("ts", equalTo("1234567890.001"));

        CapturedRequest request = slack.lastRequest();
        assertNotNull(request);
        assertEquals(1, slack.requestCount());
        assertEquals("POST", request.method());
        assertEquals("/chat.postMessage", request.path());
        assertEquals("Bearer xoxb-offline-resource-test", request.authorization());
        assertTrue(request.contentType().startsWith("application/json"));
        JsonNode body = request.body();
        assertEquals("C0123456789", body.path("channel").asText());
        assertEquals("none", body.path("parse").asText());
        assertTrue(body.path("mrkdwn").asBoolean());
        assertFalse(body.path("unfurl_links").asBoolean(true));
        assertFalse(body.path("unfurl_media").asBoolean(true));
        assertFalse(body.path("link_names").asBoolean(true));
        assertFalse(body.has("unfurlLinks"));
        assertFalse(body.has("unfurlMedia"));
        assertFalse(body.has("linkNames"));
        String text = body.path("text").asText();
        assertAll(
                () -> assertTrue(text.contains("*Vulnerabilidad:* Servicio expuesto sin autenticación")),
                () -> assertTrue(text.contains("*Criticidad:* ALTA")),
                () -> assertTrue(text.contains("*CVSS:* 7.5 / 10")),
                () -> assertTrue(text.contains("*Destinatario:* <@U0123456789>")),
                () -> assertTrue(text.contains("*Recomendación de Mitigación:* Restringir el acceso y habilitar autenticación.")),
                () -> assertFalse(text.contains("xoxb-")),
                () -> assertFalse(text.contains(AGENT_KEY)));
    }

    @Test
    void rejectsSlackLogicalErrorEvenWhenHttpStatusIs200() {
        slack.prepare(200, "{\"ok\":false,\"error\":\"not_in_channel\"}", null);

        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body(INSTRUCTION)
                .when().post(ENDPOINT)
                .then().statusCode(502)
                .body("error", equalTo("SLACK_API_ERROR"));

        assertEquals(1, slack.requestCount(), "No debe reintentar automáticamente");
    }

    @Test
    void propagatesSlackHttp429AndRetryAfterThroughRealRestClient() {
        slack.prepare(429, "{\"ok\":false,\"error\":\"ratelimited\"}", "17");

        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body(INSTRUCTION)
                .when().post(ENDPOINT)
                .then().statusCode(429)
                .header("Retry-After", "17")
                .body("error", equalTo("SLACK_RATE_LIMITED"));

        assertEquals(1, slack.requestCount(), "No debe reintentar automáticamente");
    }

    public static class FlowProfile extends SlackNotificationResourceTest.IsolatedProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            Map<String, String> configuration = new HashMap<>(super.getConfigOverrides());
            configuration.remove("quarkus.rest-client.slack.url");
            return configuration;
        }
    }

    @Retention(RUNTIME)
    @Target(FIELD)
    public @interface InjectSlackStub {
    }

    private record CapturedRequest(String method, String path, String authorization,
                                   String contentType, JsonNode body) {
    }

    public static class SlackStub implements QuarkusTestResourceLifecycleManager {
        private final ObjectMapper mapper = new ObjectMapper();
        private final AtomicInteger requestCount = new AtomicInteger();
        private final AtomicReference<CapturedRequest> lastRequest = new AtomicReference<>();
        private HttpServer server;
        private volatile int responseStatus;
        private volatile String responseBody;
        private volatile String retryAfter;

        @Override
        public Map<String, String> start() {
            try {
                server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
                server.createContext("/chat.postMessage", this::handle);
                server.start();
                return Map.of("quarkus.rest-client.slack.url", "http://127.0.0.1:" + server.getAddress().getPort());
            } catch (IOException ex) {
                throw new IllegalStateException("No se pudo iniciar el stub local de Slack", ex);
            }
        }

        @Override
        public void inject(TestInjector testInjector) {
            testInjector.injectIntoFields(this,
                    new TestInjector.AnnotatedAndMatchesType(InjectSlackStub.class, SlackStub.class));
        }

        @Override
        public void stop() {
            if (server != null) server.stop(0);
        }

        void prepare(int status, String body, String retryAfterSeconds) {
            responseStatus = status;
            responseBody = body;
            retryAfter = retryAfterSeconds;
            requestCount.set(0);
            lastRequest.set(null);
        }

        int requestCount() {
            return requestCount.get();
        }

        CapturedRequest lastRequest() {
            return lastRequest.get();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try (exchange) {
                lastRequest.set(new CapturedRequest(exchange.getRequestMethod(), exchange.getRequestURI().getPath(),
                        exchange.getRequestHeaders().getFirst("Authorization"),
                        exchange.getRequestHeaders().getFirst("Content-Type"),
                        mapper.readTree(exchange.getRequestBody())));
                requestCount.incrementAndGet();
                exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
                if (retryAfter != null) exchange.getResponseHeaders().set("Retry-After", retryAfter);
                byte[] payload = responseBody.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(responseStatus, payload.length);
                exchange.getResponseBody().write(payload);
            }
        }
    }
}
