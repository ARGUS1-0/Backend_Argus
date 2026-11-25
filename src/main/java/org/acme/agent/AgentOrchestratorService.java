package org.acme.agent;

import com.anthropic.client.AnthropicClient;
import com.anthropic.client.okhttp.AnthropicOkHttpClient;
import com.anthropic.core.JsonValue;
import com.anthropic.errors.AnthropicException;
import com.anthropic.models.messages.CacheControlEphemeral;
import com.anthropic.models.messages.ContentBlock;
import com.anthropic.models.messages.ContentBlockParam;
import com.anthropic.models.messages.Message;
import com.anthropic.models.messages.MessageCreateParams;
import com.anthropic.models.messages.MessageParam;
import com.anthropic.models.messages.OutputConfig;
import com.anthropic.models.messages.StopReason;
import com.anthropic.models.messages.TextBlockParam;
import com.anthropic.models.messages.ToolResultBlockParam;
import com.anthropic.models.messages.ToolUseBlock;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.NotFoundException;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.acme.service.AgentGatewayService;
import org.acme.service.SlackNotifierService;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Agente Claude de ArgusTEC: recibe el bundle STIX 2.1 crudo del hallazgo, consulta iTop con herramientas,
 * decide la prioridad, la guarda (el dashboard la muestra) y avisa al custodio por Slack si supera el umbral.
 *
 * <pre>
 * hallazgo PENDING ─► Claude (STIX crudo + contexto)
 *                      ├─ itop_find_asset / itop_query ─► iTop (o inventario local)
 *                      └─ submit_analysis ─► MySQL ─► dashboard
 *                                         └─► SlackNotifierService ─► custodio
 * </pre>
 *
 * Ciclo de tool use manual con el SDK oficial (sin APIs beta). El prompt vive en un archivo para que el equipo
 * lo ajuste sin tocar código (argus.claude.system-prompt-file).
 */
@ApplicationScoped
public class AgentOrchestratorService {
    private static final Logger LOG = Logger.getLogger(AgentOrchestratorService.class);
    static final String DEFAULT_PROMPT = "agent/system-prompt.md";
    static final String FALLBACK_BETA = "server-side-fallback-2026-07-01";
    private static final String REMINDER =
            "Aún no registras tu decisión. Llama a submit_analysis con tu análisis de este hallazgo.";

    /** Resultado de un análisis completo. */
    public record Run(AgentFindingContext finding, SlackNotifierService.Outcome notification, int turns) {
    }

    @ConfigProperty(name = "argus.claude.api-key")
    Optional<String> apiKey;

    @ConfigProperty(name = "argus.claude.model")
    String model;

    @ConfigProperty(name = "argus.claude.effort", defaultValue = "medium")
    String effort;

    @ConfigProperty(name = "argus.claude.max-turns", defaultValue = "8")
    int maxTurns;

    @ConfigProperty(name = "argus.claude.fallbacks", defaultValue = "default")
    String fallbacks;

    @ConfigProperty(name = "argus.claude.system-prompt-file")
    Optional<String> systemPromptFile;

    @Inject
    AgentGatewayService gateway;

    @Inject
    AgentTools tools;

    @Inject
    SlackNotifierService notifier;

    @Inject
    ObjectMapper objectMapper;

    AnthropicClient client;
    String systemPrompt;
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();

    @PostConstruct
    void init() {
        systemPrompt = loadSystemPrompt();
        String key = apiKey == null ? null : apiKey.filter(k -> !k.isBlank()).orElse(null);
        if (key == null) {
            LOG.warn("ANTHROPIC_API_KEY is not set: the Claude agent is disabled");
            return;
        }
        client = AnthropicOkHttpClient.builder()
                .apiKey(key.trim())
                .timeout(Duration.ofMinutes(3))
                .maxRetries(2)
                .build();
        LOG.infof("Claude agent ready (model %s, effort %s)", model, effort);
    }

    @PreDestroy
    void close() {
        if (client != null) client.close();
    }

    public boolean available() {
        return client != null;
    }

    public boolean isRunning(String id) {
        return inFlight.contains(id);
    }

    /**
     * Analiza un hallazgo de punta a punta. Bloquea hasta que el agente termina (normalmente 10-60 s).
     *
     * @throws NotFoundException si el hallazgo no existe
     * @throws AgentException    si el agente no está configurado, ya está analizando ese hallazgo o falló
     */
    public Run analyze(String id) {
        if (!available()) {
            throw new AgentException(AgentException.Kind.UNAVAILABLE, "Claude agent is disabled: set ANTHROPIC_API_KEY");
        }
        if (!inFlight.add(id)) {
            throw new AgentException(AgentException.Kind.BUSY, "Finding " + id + " is already being analyzed");
        }
        try {
            AgentFindingContext context = gateway.context(id)
                    .orElseThrow(() -> new NotFoundException("Vulnerability " + id + " not found"));
            return runLoop(context);
        } finally {
            inFlight.remove(id);
        }
    }

    private Run runLoop(AgentFindingContext context) {
        List<MessageParam> messages = new ArrayList<>();
        messages.add(MessageParam.ofUser(userPrompt(context)));
        boolean reminded = false;

        for (int turn = 1; turn <= maxTurns; turn++) {
            Message response = call(messages);
            messages.add(assistantMessage(response));
            StopReason stop = response.stopReason().orElse(StopReason.END_TURN);

            if (stop.equals(StopReason.REFUSAL)) {
                String category = response.stopDetails().map(d -> String.valueOf(d.category())).orElse("unknown");
                throw new AgentException(AgentException.Kind.FAILED, "Claude declined to analyze the finding (" + category + ")");
            }

            List<ToolUseBlock> toolUses = response.content().stream()
                    .flatMap(block -> block.toolUse().stream())
                    .toList();
            if (!toolUses.isEmpty()) {
                List<ContentBlockParam> results = new ArrayList<>();
                AgentFindingContext submitted = null;
                for (ToolUseBlock toolUse : toolUses) {
                    JsonNode input = toolUse._input().convert(JsonNode.class);
                    AgentTools.Outcome outcome = tools.execute(context.id(), toolUse.name(), input);
                    LOG.debugf("Agent tool %s for %s -> error=%s", toolUse.name(), context.id(), outcome.error());
                    if (outcome.submitted() != null) submitted = outcome.submitted();
                    results.add(ContentBlockParam.ofToolResult(ToolResultBlockParam.builder()
                            .toolUseId(toolUse.id())
                            .content(outcome.content())
                            .isError(outcome.error())
                            .build()));
                }
                if (submitted != null) return finish(submitted, turn);
                messages.add(MessageParam.ofUserOfContentBlockParams(results));
                continue;
            }

            if (stop.equals(StopReason.PAUSE_TURN)) continue;
            if (stop.equals(StopReason.MAX_TOKENS) || reminded) {
                throw new AgentException(AgentException.Kind.FAILED,
                        "Claude finished without calling submit_analysis (stop_reason=" + stop.asString() + ")");
            }
            messages.add(MessageParam.ofUser(REMINDER));
            reminded = true;
        }
        throw new AgentException(AgentException.Kind.FAILED, "Claude did not finish within " + maxTurns + " turns");
    }

    private Run finish(AgentFindingContext submitted, int turns) {
        SlackNotifierService.Outcome notification;
        try {
            notification = notifier.notifyIfNeeded(submitted);
        } catch (RuntimeException ex) {
            // El análisis ya quedó guardado: un fallo de Slack no lo deshace.
            LOG.errorf(ex, "Slack notification failed for %s", submitted.id());
            notification = SlackNotifierService.Outcome.FAILED;
        }
        LOG.infof("Agent analyzed %s: %s / %s (turns=%d, slack=%s)", submitted.id(),
                submitted.analysis().prioridad(), submitted.analysis().accion(), turns, notification);
        return new Run(submitted, notification, turns);
    }

    private Message call(List<MessageParam> messages) {
        MessageCreateParams.Builder params = MessageCreateParams.builder()
                .model(model)
                .maxTokens(16000L)
                // System prompt y herramientas fijos: se cachean entre hallazgos.
                .systemOfTextBlockParams(List.of(TextBlockParam.builder()
                        .text(systemPrompt)
                        .cacheControl(CacheControlEphemeral.builder().build())
                        .build()))
                .outputConfig(OutputConfig.builder().effort(OutputConfig.Effort.of(effort)).build())
                .messages(List.copyOf(messages));
        AgentTools.definitions().forEach(params::addTool);
        if (!"off".equalsIgnoreCase(fallbacks)) {
            // Si el modelo declina por política (p. ej. clasificadores de ciberseguridad), la API reintenta con otro.
            params.putAdditionalHeader("anthropic-beta", FALLBACK_BETA)
                    .putAdditionalBodyProperty("fallbacks", JsonValue.from(fallbacks));
        }
        try {
            return client.messages().create(params.build());
        } catch (AnthropicException ex) {
            throw new AgentException(AgentException.Kind.FAILED, "Claude API error: " + ex.getMessage(), ex);
        }
    }

    /**
     * Se devuelven tal cual los bloques que la API necesita para continuar (texto, thinking y tool_use).
     * Bloques que el SDK no tipa (p. ej. "fallback") se omiten.
     */
    static MessageParam assistantMessage(Message response) {
        List<ContentBlockParam> blocks = new ArrayList<>();
        for (ContentBlock block : response.content()) {
            if (block.isText() || block.isThinking() || block.isRedactedThinking() || block.isToolUse()) {
                blocks.add(block.toParam());
            }
        }
        return MessageParam.ofAssistantOfContentBlockParams(blocks);
    }

    /** Canal de datos al agente: el contexto del hallazgo con el bundle STIX 2.1 crudo. */
    String userPrompt(AgentFindingContext context) {
        try {
            return "Analiza este hallazgo de Nessus y registra tu decisión con submit_analysis.\n\n"
                    + "<finding_context>\n" + objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(context)
                    + "\n</finding_context>";
        } catch (IOException ex) {
            throw new AgentException(AgentException.Kind.FAILED, "Could not serialize the finding context", ex);
        }
    }

    private String loadSystemPrompt() {
        Optional<String> file = systemPromptFile == null ? Optional.empty()
                : systemPromptFile.filter(path -> !path.isBlank());
        try {
            if (file.isPresent()) {
                LOG.infof("Loading agent prompt from %s", file.get());
                return Files.readString(Path.of(file.get()), StandardCharsets.UTF_8);
            }
            try (InputStream in = Thread.currentThread().getContextClassLoader().getResourceAsStream(DEFAULT_PROMPT)) {
                if (in == null) throw new IOException(DEFAULT_PROMPT + " not found on the classpath");
                return new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Cannot load the agent system prompt: " + ex.getMessage(), ex);
        }
    }
}
