package org.acme.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.validation.Validator;
import jakarta.ws.rs.ProcessingException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import org.acme.client.SlackNotifierClient;
import org.acme.client.SlackNotifierClient.PostMessageRequest;
import org.acme.client.SlackNotifierClient.PostMessageResponse;
import org.acme.domain.notification.SlackNotificationRequest;
import org.acme.domain.notification.SlackNotificationResult;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.rest.client.inject.RestClient;

import java.net.SocketTimeoutException;
import java.net.http.HttpTimeoutException;
import java.util.Optional;
import java.util.concurrent.TimeoutException;

@ApplicationScoped
public class SlackNotificationService {
    @Inject
    @RestClient
    SlackNotifierClient client;

    @Inject
    Validator validator;

    @ConfigProperty(name = "argus.slack.bot-token")
    Optional<String> botToken;

    @ConfigProperty(name = "argus.slack.channel-id")
    Optional<String> channelId;

    /** Invocable desde el recurso HTTP o desde un agente/orquestador CDI. No reintenta envios. */
    public SlackNotificationResult notifyResponsible(SlackNotificationRequest request) {
        if (request == null || !validator.validate(request).isEmpty()) {
            throw failure(400, "INVALID_NOTIFICATION", "La instrucción de notificación contiene campos inválidos.");
        }
        String token = botToken.map(String::trim).orElse("");
        if (!token.startsWith("xoxb-") || token.chars().anyMatch(Character::isWhitespace)) {
            throw failure(503, "NOTIFICATION_NOT_CONFIGURED", "Configura SLACK_BOT_TOKEN con el token del bot.");
        }
        String configuredChannel = channelId.map(String::trim).orElse("");
        if (!configuredChannel.isEmpty() && !configuredChannel.matches("^[CG][A-Z0-9]{1,63}$")) {
            throw failure(503, "NOTIFICATION_NOT_CONFIGURED", "SLACK_CHANNEL_ID debe ser el ID de un canal de Slack.");
        }
        String destination = configuredChannel.isEmpty() ? request.slackTargetUser() : configuredChannel;
        PostMessageRequest message = new PostMessageRequest(destination, formatMessage(request),
                true, false, false, "none", false);

        try (Response response = client.postMessage("Bearer " + token, message)) {
            if (response == null) {
                throw invalidResponse();
            }
            if (response.getStatus() == 429) {
                throw rateLimited(response);
            }
            if (response.getStatus() != 200) {
                throw failure(502, "SLACK_HTTP_ERROR", "Slack rechazó la solicitud HTTP de notificación.");
            }

            PostMessageResponse result;
            try {
                result = response.readEntity(PostMessageResponse.class);
            } catch (ProcessingException | IllegalStateException ex) {
                throw invalidResponse();
            }
            if (result == null || result.ok() == null) {
                throw invalidResponse();
            }
            if (!result.ok()) {
                if ("ratelimited".equals(result.error())) {
                    throw rateLimited(response);
                }
                throw slackRejection(result.error());
            }
            if (result.channel() == null || !result.channel().matches("^[CGD][A-Z0-9]+$")
                    || result.ts() == null || !result.ts().matches("^[0-9]+\\.[0-9]+$")) {
                throw invalidResponse();
            }
            return new SlackNotificationResult("DELIVERED", request.slackTargetUser(), result.channel(), result.ts());
        } catch (ProcessingException ex) {
            boolean timedOut = isTimeout(ex);
            throw failure(timedOut ? 504 : 503, timedOut ? "SLACK_TIMEOUT" : "SLACK_CONNECTION_FAILED",
                    "No se pudo confirmar el envío. Revisa Slack antes de repetir para evitar duplicados.");
        } catch (WebApplicationException ex) {
            // Proteccion adicional si otro entorno habilita el mapper HTTP por defecto del cliente.
            throw failure(502, "SLACK_HTTP_ERROR", "Slack rechazó la solicitud HTTP de notificación.");
        }
    }

    private static String formatMessage(SlackNotificationRequest request) {
        String score = request.cvss() == null ? "No disponible" : request.cvss().toPlainString() + " / 10";
        return """
                :warning: *ARGUS | ALERTA DE RIESGO*
                *Vulnerabilidad:* %s
                *Criticidad:* %s
                *CVSS:* %s
                *Destinatario:* <@%s>
                *Recomendación de Mitigación:* %s
                """.formatted(escape(request.vulnerability()), request.severity(), score,
                request.slackTargetUser(), escape(request.mitigationRecommendation()));
    }

    private static String escape(String text) {
        // Neutralizar menciones/links inyectados en textos del agente; solo el destinatario es una mencion.
        return text.trim().replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static SlackNotificationException slackRejection(String error) {
        String message = switch (error == null ? "" : error) {
            case "invalid_auth", "token_revoked", "token_expired", "not_authed", "account_inactive" ->
                    "Slack rechazó las credenciales del bot. Revisa SLACK_BOT_TOKEN.";
            case "missing_scope" -> "Agrega chat:write a los permisos del bot y reinstala la app.";
            case "not_in_channel", "no_permission" -> "Agrega el bot al canal de Slack configurado.";
            case "channel_not_found", "user_not_found", "users_not_found" ->
                    "Slack no encontró el destino o el bot no tiene acceso. Revisa el canal y el responsable.";
            case "is_archived" -> "El canal de Slack está archivado.";
            default -> "Slack rechazó el mensaje de notificación.";
        };
        return failure(502, "SLACK_API_ERROR", message);
    }

    private static SlackNotificationException rateLimited(Response response) {
        Integer seconds = null;
        String header = response.getHeaderString("Retry-After");
        if (header != null && header.matches("[0-9]{1,9}")) {
            seconds = Math.max(1, Integer.parseInt(header));
        }
        return new SlackNotificationException(429, "SLACK_RATE_LIMITED",
                "Slack alcanzó su límite de envíos. Espera antes de volver a intentarlo.", seconds);
    }

    private static boolean isTimeout(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SocketTimeoutException || cause instanceof HttpTimeoutException
                    || cause instanceof TimeoutException) return true;
        }
        return false;
    }

    private static SlackNotificationException invalidResponse() {
        return failure(502, "SLACK_INVALID_RESPONSE", "Slack devolvió una respuesta sin confirmación válida de envío.");
    }

    private static SlackNotificationException failure(int status, String code, String message) {
        return new SlackNotificationException(status, code, message);
    }
}
