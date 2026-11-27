package org.acme.rest;

import io.quarkus.test.InjectMock;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.ws.rs.core.Response;
import org.acme.domain.notification.SlackNotificationRequest;
import org.acme.domain.notification.SlackNotificationResult;
import org.acme.service.SlackNotificationException;
import org.acme.service.SlackNotificationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Map;
import java.util.Optional;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@QuarkusTest
@TestProfile(SlackNotificationResourceTest.IsolatedProfile.class)
class SlackNotificationResourceTest {
    private static final String AGENT_KEY = "offline-agent-key-for-http-tests";
    private static final String ENDPOINT = "/api/v1/notifications/slack";
    private static final String VALID_INSTRUCTION = """
            {
              "slack_target_user": "U0123456789",
              "vulnerabilidad": "Servicio expuesto sin autenticación",
              "criticidad": "ALTA",
              "cvss": 7.5,
              "recomendacion_mitigacion": "Restringir el acceso y habilitar autenticación."
            }
            """;

    @InjectMock
    SlackNotificationService service;

    @BeforeEach
    void resetService() {
        reset(service);
    }

    @Test
    void acceptsAgentInstructionAndReturnsConfirmedDelivery() {
        when(service.notifyResponsible(any(SlackNotificationRequest.class)))
                .thenReturn(new SlackNotificationResult("DELIVERED", "U0123456789", "C0123456789", "1234567890.001"));

        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body(VALID_INSTRUCTION)
                .when().post(ENDPOINT)
                .then().statusCode(200)
                .body("status", equalTo("DELIVERED"))
                .body("slack_target_user", equalTo("U0123456789"))
                .body("channel", equalTo("C0123456789"))
                .body("ts", equalTo("1234567890.001"))
                .body(not(containsString(AGENT_KEY)));

        ArgumentCaptor<SlackNotificationRequest> instruction = ArgumentCaptor.forClass(SlackNotificationRequest.class);
        verify(service).notifyResponsible(instruction.capture());
        assertEquals("U0123456789", instruction.getValue().slackTargetUser());
        assertEquals("Servicio expuesto sin autenticación", instruction.getValue().vulnerability());
        assertEquals(SlackNotificationRequest.Severity.ALTA, instruction.getValue().severity());
        assertEquals("Restringir el acceso y habilitar autenticación.", instruction.getValue().mitigationRecommendation());
    }

    @Test
    void rejectsMissingAgentKeyWithoutSending() {
        given().contentType("application/json").body(VALID_INSTRUCTION)
                .when().post(ENDPOINT)
                .then().statusCode(401).body("error", equalTo("UNAUTHORIZED"));

        verifyNoInteractions(service);
    }

    @Test
    void rejectsIncorrectAgentKeyWithoutSending() {
        given().contentType("application/json")
                .header("X-Argus-Agent-Key", "incorrect-key")
                .body(VALID_INSTRUCTION)
                .when().post(ENDPOINT)
                .then().statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"))
                .body(not(containsString(AGENT_KEY)));

        verifyNoInteractions(service);
    }

    @Test
    void rejectsDisplayNameInsteadOfSlackUserId() {
        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body(VALID_INSTRUCTION.replace("U0123456789", "@custodio"))
                .when().post(ENDPOINT)
                .then().statusCode(400);

        verifyNoInteractions(service);
    }

    @Test
    void rejectsCvssOutsideAllowedRange() {
        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body(VALID_INSTRUCTION.replace("7.5", "10.1"))
                .when().post(ENDPOINT)
                .then().statusCode(400);

        verifyNoInteractions(service);
    }

    @Test
    void rejectsEmptyInstruction() {
        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body("{}")
                .when().post(ENDPOINT)
                .then().statusCode(400);

        verifyNoInteractions(service);
    }

    @Test
    void propagatesSlackRateLimitAndRetryAfterWithoutClaimingDelivery() {
        SlackNotificationException failure = new SlackNotificationException(429, "SLACK_RATE_LIMITED",
                "Slack solicita esperar antes de repetir el envío.", 30);
        when(service.notifyResponsible(any(SlackNotificationRequest.class))).thenThrow(failure);

        given().contentType("application/json")
                .header("X-Argus-Agent-Key", AGENT_KEY)
                .body(VALID_INSTRUCTION)
                .when().post(ENDPOINT)
                .then().statusCode(429)
                .header("Retry-After", "30")
                .body("error", equalTo("SLACK_RATE_LIMITED"))
                .body(not(containsString("DELIVERED")));
    }

    @Test
    void refusesRequestsWhenAgentKeyIsNotConfigured() {
        SlackNotificationResource resource = new SlackNotificationResource();
        resource.agentApiKey = Optional.empty();
        resource.service = service;

        try (Response response = resource.notifyResponsible(AGENT_KEY, null)) {
            assertEquals(503, response.getStatus());
            assertEquals("NOTIFICATION_NOT_CONFIGURED", ((Map<?, ?>) response.getEntity()).get("error"));
        }
        verifyNoInteractions(service);
    }

    public static class IsolatedProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.ofEntries(
                    Map.entry("argus.notifications.agent-api-key", AGENT_KEY),
                    Map.entry("argus.slack.bot-token", "xoxb-offline-resource-test"),
                    Map.entry("argus.slack.channel-id", "C0123456789"),
                    Map.entry("quarkus.rest-client.slack.url", "http://127.0.0.1:9"),
                    Map.entry("quarkus.http.host", "127.0.0.1"),
                    Map.entry("quarkus.http.test-port", "0"),
                    Map.entry("quarkus.devservices.enabled", "false"),
                    Map.entry("quarkus.datasource.active", "false"),
                    Map.entry("quarkus.datasource.devservices.enabled", "false"),
                    Map.entry("quarkus.hibernate-orm.enabled", "false"),
                    Map.entry("quarkus.kafka.devservices.enabled", "false"),
                    Map.entry("quarkus.rabbitmq.devservices.enabled", "false"),
                    Map.entry("mp.messaging.outgoing.vulnerability-ingest.enabled", "false"),
                    Map.entry("quarkus.arc.exclude-types",
                            "org.acme.rest.NessusIngestResource,org.acme.service.NessusIngestionService,org.acme.service.NessusKafkaProducer,org.acme.service.NessusParserService"));
        }
    }
}
