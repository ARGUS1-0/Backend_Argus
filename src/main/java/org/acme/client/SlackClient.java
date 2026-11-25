package org.acme.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.rest.client.reactive.QuarkusRestClientBuilder;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.MediaType;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.net.URI;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/** Slack Web API con bot token ({@code chat.postMessage}). No usa Incoming Webhooks (contexto.md). */
@ApplicationScoped
public class SlackClient {

    @Path("/api")
    public interface SlackApi {
        @POST
        @Path("/chat.postMessage")
        @Consumes(MediaType.APPLICATION_JSON)
        String postMessage(@HeaderParam("Authorization") String authorization, String body);
    }

    /** Respuesta de Slack: {@code ok=false} trae el código en {@code error} (p. ej. channel_not_found). */
    public record Result(boolean ok, String detail) {
    }

    @ConfigProperty(name = "argus.slack.bot-token")
    Optional<String> botToken;

    @Inject
    ObjectMapper objectMapper;

    SlackApi api;

    @PostConstruct
    void init() {
        if (configured()) {
            api = QuarkusRestClientBuilder.newBuilder()
                    .baseUri(URI.create("https://slack.com"))
                    .connectTimeout(5, TimeUnit.SECONDS)
                    .readTimeout(15, TimeUnit.SECONDS)
                    .build(SlackApi.class);
        }
    }

    public boolean configured() {
        return botToken != null && botToken.filter(t -> !t.isBlank()).isPresent();
    }

    public Result postMessage(JsonNode message) {
        if (!configured()) return new Result(false, "SLACK_BOT_TOKEN not configured");
        try {
            String raw = api.postMessage("Bearer " + botToken.get().trim(), objectMapper.writeValueAsString(message));
            JsonNode response = objectMapper.readTree(raw);
            boolean ok = response.path("ok").asBoolean(false);
            return new Result(ok, ok ? "ts=" + response.path("ts").asText() : response.path("error").asText("unknown_error"));
        } catch (Exception ex) {
            return new Result(false, "Slack request failed: " + ex.getMessage());
        }
    }
}
