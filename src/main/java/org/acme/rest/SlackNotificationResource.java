package org.acme.rest;

import io.smallrye.common.annotation.Blocking;
import jakarta.inject.Inject;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.acme.domain.notification.SlackNotificationRequest;
import org.acme.service.SlackNotificationException;
import org.acme.service.SlackNotificationService;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.openapi.annotations.Operation;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.Optional;

@Path("/api/v1/notifications/slack")
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class SlackNotificationResource {
    @Inject
    SlackNotificationService service;

    @ConfigProperty(name = "argus.notifications.agent-api-key")
    Optional<String> agentApiKey;

    @POST
    @Blocking
    @Operation(summary = "Notificar por Slack al responsable indicado por el Agente de IA",
            description = "Requiere X-Argus-Agent-Key. Confirma entrega solo después de que Slack acepta el mensaje.")
    public Response notifyResponsible(
            @HeaderParam("X-Argus-Agent-Key") String suppliedKey,
            @NotNull(message = "La instrucción del agente es obligatoria.") @Valid SlackNotificationRequest request) {
        String expectedKey = agentApiKey.map(String::trim).orElse("");
        if (expectedKey.isEmpty()) {
            return error(503, "NOTIFICATION_NOT_CONFIGURED",
                    "La clave de acceso del agente no está configurada.").build();
        }
        if (suppliedKey == null || !MessageDigest.isEqual(
                expectedKey.getBytes(StandardCharsets.UTF_8), suppliedKey.getBytes(StandardCharsets.UTF_8))) {
            return error(401, "UNAUTHORIZED", "La clave de acceso del agente es inválida o está ausente.").build();
        }

        try {
            return Response.ok(service.notifyResponsible(request)).build();
        } catch (SlackNotificationException ex) {
            Response.ResponseBuilder response = error(ex.statusCode(), ex.code(), ex.getMessage());
            if (ex.retryAfterSeconds() != null) {
                response.header("Retry-After", ex.retryAfterSeconds());
            }
            return response.build();
        }
    }

    private static Response.ResponseBuilder error(int status, String code, String message) {
        return Response.status(status).entity(Map.of("error", code, "message", message));
    }
}
