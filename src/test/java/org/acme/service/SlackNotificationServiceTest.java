package org.acme.service;

import jakarta.validation.Validation;
import jakarta.validation.ValidatorFactory;
import jakarta.ws.rs.ProcessingException;
import jakarta.ws.rs.core.Response;
import org.acme.client.SlackNotifierClient;
import org.acme.client.SlackNotifierClient.PostMessageRequest;
import org.acme.client.SlackNotifierClient.PostMessageResponse;
import org.acme.domain.notification.SlackNotificationRequest;
import org.acme.domain.notification.SlackNotificationRequest.Severity;
import org.hibernate.validator.messageinterpolation.ParameterMessageInterpolator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.math.BigDecimal;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

class SlackNotificationServiceTest {
    private static final String TOKEN = "xoxb-UNIT-TEST-NOT-A-REAL-TOKEN";
    private static ValidatorFactory validators;
    private SlackNotificationService service;
    private SlackNotifierClient client;

    @BeforeAll
    static void createValidator() {
        validators = Validation.byDefaultProvider().configure()
                .messageInterpolator(new ParameterMessageInterpolator()).buildValidatorFactory();
    }

    @AfterAll
    static void closeValidator() {
        validators.close();
    }

    @BeforeEach
    void setUp() {
        client = mock(SlackNotifierClient.class);
        service = new SlackNotificationService();
        service.client = client;
        service.validator = validators.getValidator();
        service.botToken = Optional.of(TOKEN);
        service.channelId = Optional.of("CTESTCHANNEL");
    }

    @Test
    void sendsFiveFieldsToConfiguredChannelAndUsesRecipientFromEachInstruction() {
        Response response = response(200, new PostMessageResponse(true, null, "CTESTCHANNEL", "12345.000001"));
        when(client.postMessage(anyString(), any())).thenReturn(response);

        var first = service.notifyResponsible(validRequest("UFIRST"));
        var second = service.notifyResponsible(validRequest("USECOND"));

        ArgumentCaptor<PostMessageRequest> sent = ArgumentCaptor.forClass(PostMessageRequest.class);
        verify(client, times(2)).postMessage(eq("Bearer " + TOKEN), sent.capture());
        String text = sent.getAllValues().getFirst().text();
        assertAll(
                () -> assertEquals("CTESTCHANNEL", sent.getValue().channel()),
                () -> assertTrue(text.contains("*Vulnerabilidad:* Servicio sin autenticación")),
                () -> assertTrue(text.contains("*Criticidad:* ALTA")),
                () -> assertTrue(text.contains("*CVSS:* 7.5 / 10")),
                () -> assertTrue(text.contains("*Destinatario:* <@UFIRST>")),
                () -> assertTrue(text.contains("*Recomendación de Mitigación:* Habilitar autenticación.")),
                () -> assertTrue(sent.getValue().text().contains("<@USECOND>")),
                () -> assertFalse(sent.getValue().text().contains("<@UFIRST>")),
                () -> assertFalse(text.contains(TOKEN)),
                () -> assertEquals("DELIVERED", first.status()),
                () -> assertEquals("UFIRST", first.slackTargetUser()),
                () -> assertEquals("USECOND", second.slackTargetUser()),
                () -> assertEquals("12345.000001", second.ts()));
        verify(response, times(2)).close();
    }

    @Test
    void sendsDirectMessageWhenChannelIsAbsentAndDoesNotInventMissingCvss() {
        service.channelId = Optional.empty();
        Response response = response(200, new PostMessageResponse(true, null, "DTESTDM", "12345.000002"));
        when(client.postMessage(anyString(), any())).thenReturn(response);
        var request = new SlackNotificationRequest("WRECIPIENT", "Sin puntuación", Severity.MEDIA,
                null, "Revisar la configuración.");

        var result = service.notifyResponsible(request);

        ArgumentCaptor<PostMessageRequest> sent = ArgumentCaptor.forClass(PostMessageRequest.class);
        verify(client).postMessage(anyString(), sent.capture());
        assertEquals("WRECIPIENT", sent.getValue().channel());
        assertTrue(sent.getValue().text().contains("*CVSS:* No disponible"));
        assertEquals("DTESTDM", result.channel());
    }

    @Test
    void escapesAgentTextSoOnlyTheRequestedRecipientIsMentioned() {
        Response response = response(200, new PostMessageResponse(true, null, "CTESTCHANNEL", "12345.000003"));
        when(client.postMessage(anyString(), any())).thenReturn(response);
        var request = new SlackNotificationRequest("URECIPIENT", " <@UOTHER> & Redis ", Severity.ALTA,
                new BigDecimal("7.5"), "Evitar <!channel> y <https://example.invalid|link>.");

        service.notifyResponsible(request);

        ArgumentCaptor<PostMessageRequest> sent = ArgumentCaptor.forClass(PostMessageRequest.class);
        verify(client).postMessage(anyString(), sent.capture());
        String text = sent.getValue().text();
        assertTrue(text.contains("&lt;@UOTHER&gt; &amp; Redis"));
        assertTrue(text.contains("&lt;!channel&gt;"));
        assertTrue(text.contains("&lt;https://example.invalid|link&gt;"));
        assertTrue(text.contains("<@URECIPIENT>"));
        assertFalse(text.contains("<@UOTHER>"));
        assertFalse(text.contains("<!channel>"));
        assertFalse(sent.getValue().linkNames());
        assertFalse(sent.getValue().unfurlLinks());
        assertFalse(sent.getValue().unfurlMedia());
    }

    @Test
    void invalidInstructionsNeverCallSlack() {
        List<SlackNotificationRequest> invalid = Arrays.asList(
                null,
                new SlackNotificationRequest("@name", "Vuln", Severity.ALTA, BigDecimal.ONE, "Mitigar"),
                new SlackNotificationRequest("UTEST", " ", Severity.ALTA, BigDecimal.ONE, "Mitigar"),
                new SlackNotificationRequest("UTEST", "x".repeat(301), Severity.ALTA, BigDecimal.ONE, "Mitigar"),
                new SlackNotificationRequest("UTEST", "Vuln", null, BigDecimal.ONE, "Mitigar"),
                new SlackNotificationRequest("UTEST", "Vuln", Severity.ALTA, new BigDecimal("-0.1"), "Mitigar"),
                new SlackNotificationRequest("UTEST", "Vuln", Severity.ALTA, new BigDecimal("10.1"), "Mitigar"),
                new SlackNotificationRequest("UTEST", "Vuln", Severity.ALTA, new BigDecimal("7.55"), "Mitigar"),
                new SlackNotificationRequest("UTEST", "Vuln", Severity.ALTA, BigDecimal.ONE, " "),
                new SlackNotificationRequest("UTEST", "Vuln", Severity.ALTA, BigDecimal.ONE, "x".repeat(2001)));
        for (var request : invalid) {
            SlackNotificationException error = assertThrows(SlackNotificationException.class,
                    () -> service.notifyResponsible(request));
            assertEquals(400, error.statusCode());
            assertEquals("INVALID_NOTIFICATION", error.code());
        }
        verifyNoInteractions(client);
    }

    @Test
    void missingTokenOrInvalidConfiguredChannelNeverCallSlack() {
        service.botToken = Optional.empty();
        SlackNotificationException missingToken = assertThrows(SlackNotificationException.class,
                () -> service.notifyResponsible(validRequest("UTEST")));
        assertEquals(503, missingToken.statusCode());
        assertEquals("NOTIFICATION_NOT_CONFIGURED", missingToken.code());

        service.botToken = Optional.of(TOKEN);
        service.channelId = Optional.of("#channel-name");
        SlackNotificationException invalidChannel = assertThrows(SlackNotificationException.class,
                () -> service.notifyResponsible(validRequest("UTEST")));
        assertEquals(503, invalidChannel.statusCode());
        verifyNoInteractions(client);
    }

    @Test
    void http200WithSlackErrorDoesNotReportDeliveryOrExposeProviderData() {
        Response response = response(200, new PostMessageResponse(false, "missing_scope", null, null));
        when(client.postMessage(anyString(), any())).thenReturn(response);

        SlackNotificationException error = assertThrows(SlackNotificationException.class,
                () -> service.notifyResponsible(validRequest("UTEST")));

        assertEquals(502, error.statusCode());
        assertEquals("SLACK_API_ERROR", error.code());
        assertTrue(error.getMessage().contains("chat:write"));
        assertFalse(error.getMessage().contains(TOKEN));
        verify(client).postMessage(anyString(), any());
        verify(response).close();
    }

    @Test
    void rateLimitPropagatesRetryAfterWithoutRetrying() {
        Response response = response(429, null);
        when(response.getHeaderString("Retry-After")).thenReturn("42");
        when(client.postMessage(anyString(), any())).thenReturn(response);

        SlackNotificationException error = assertThrows(SlackNotificationException.class,
                () -> service.notifyResponsible(validRequest("UTEST")));

        assertEquals(429, error.statusCode());
        assertEquals("SLACK_RATE_LIMITED", error.code());
        assertEquals(42, error.retryAfterSeconds());
        verify(client).postMessage(anyString(), any());
        verify(response).close();
    }

    @Test
    void timeoutAndConnectionFailureAreSanitizedAndNeverRetried() {
        when(client.postMessage(anyString(), any())).thenThrow(
                new ProcessingException(TOKEN, new SocketTimeoutException("provider secret")),
                new ProcessingException(TOKEN));

        SlackNotificationException timeout = assertThrows(SlackNotificationException.class,
                () -> service.notifyResponsible(validRequest("UTEST")));
        SlackNotificationException connection = assertThrows(SlackNotificationException.class,
                () -> service.notifyResponsible(validRequest("UTEST")));

        assertEquals(504, timeout.statusCode());
        assertEquals("SLACK_TIMEOUT", timeout.code());
        assertEquals(503, connection.statusCode());
        assertEquals("SLACK_CONNECTION_FAILED", connection.code());
        assertFalse(timeout.getMessage().contains(TOKEN));
        assertFalse(connection.getMessage().contains(TOKEN));
        assertNull(timeout.getCause());
        assertNull(connection.getCause());
        verify(client, times(2)).postMessage(anyString(), any());
    }

    @Test
    void unexpectedHttpStatusDoesNotReadOrExposeItsBody() {
        Response response = response(500, null);
        when(client.postMessage(anyString(), any())).thenReturn(response);

        SlackNotificationException error = assertThrows(SlackNotificationException.class,
                () -> service.notifyResponsible(validRequest("UTEST")));

        assertEquals(502, error.statusCode());
        assertEquals("SLACK_HTTP_ERROR", error.code());
        verify(response, never()).readEntity(PostMessageResponse.class);
        verify(response).close();
    }

    @Test
    void malformedJsonOrIncompleteConfirmationNeverReportsDelivery() {
        Response invalidJson = response(200, null);
        when(invalidJson.readEntity(PostMessageResponse.class)).thenThrow(new ProcessingException(TOKEN));
        List<Response> responses = Arrays.asList(
                null,
                invalidJson,
                response(200, null),
                response(200, new PostMessageResponse(null, null, "CTEST", "123.456")),
                response(200, new PostMessageResponse(true, null, null, "123.456")),
                response(200, new PostMessageResponse(true, null, "not-a-channel", "123.456")),
                response(200, new PostMessageResponse(true, null, "CTEST", null)),
                response(200, new PostMessageResponse(true, null, "CTEST", "not-a-timestamp")));
        for (Response response : responses) {
            when(client.postMessage(anyString(), any())).thenReturn(response);
            SlackNotificationException error = assertThrows(SlackNotificationException.class,
                    () -> service.notifyResponsible(validRequest("UTEST")));
            assertEquals(502, error.statusCode());
            assertEquals("SLACK_INVALID_RESPONSE", error.code());
            assertFalse(error.getMessage().contains(TOKEN));
            if (response != null) verify(response).close();
        }
        verify(client, times(responses.size())).postMessage(anyString(), any());
    }

    private static SlackNotificationRequest validRequest(String recipient) {
        return new SlackNotificationRequest(recipient, "Servicio sin autenticación", Severity.ALTA,
                new BigDecimal("7.5"), "Habilitar autenticación.");
    }

    private static Response response(int status, PostMessageResponse body) {
        Response response = mock(Response.class);
        when(response.getStatus()).thenReturn(status);
        when(response.readEntity(PostMessageResponse.class)).thenReturn(body);
        return response;
    }
}
