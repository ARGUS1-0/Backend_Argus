package org.acme.agent;

import com.anthropic.core.JsonValue;
import com.anthropic.models.messages.Tool;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.client.ItopClient;
import org.acme.rest.dto.agent.AgentAnalysisRequest;
import org.acme.rest.dto.agent.AgentFindingContext;
import org.acme.service.AgentGatewayService;
import org.acme.service.InvalidRequestException;
import org.jboss.logging.Logger;

import java.util.List;
import java.util.Map;

/**
 * Herramientas que Claude puede llamar durante el análisis de UN hallazgo. Se ejecutan en el backend:
 * Claude nunca ve credenciales de iTop ni escribe sobre otros hallazgos (el id lo fija el orquestador).
 */
@ApplicationScoped
public class AgentTools {
    private static final Logger LOG = Logger.getLogger(AgentTools.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    public static final String FIND_ASSET = "itop_find_asset";
    public static final String QUERY = "itop_query";
    public static final String SUBMIT = "submit_analysis";

    /** Resultado de una herramienta. {@code submitted} solo se llena cuando se guardó el análisis. */
    public record Outcome(String content, boolean error, AgentFindingContext submitted) {
        static Outcome ok(String content) {
            return new Outcome(content, false, null);
        }

        static Outcome error(String message) {
            return new Outcome(JSON.createObjectNode().put("error", message).toString(), true, null);
        }
    }

    @Inject
    ItopClient itop;

    @Inject
    AgentGatewayService gateway;

    @Inject
    ObjectMapper objectMapper;

    /** Definiciones (strict) que se mandan a la API de Claude. Orden fijo para no romper el caché del prompt. */
    public static List<Tool> definitions() {
        return List.of(
                tool(FIND_ASSET,
                        "Busca en la CMDB iTop el activo de Lyft que expone el servicio IP:puerto del hallazgo. "
                                + "Devuelve los objetos de iTop con todos sus campos (criticidad, datos alojados, contactos...). "
                                + "Si iTop no está disponible, devuelve el inventario local de Argus.",
                        Map.of("ip", Map.of("type", "string", "description", "IPv4/IPv6 del objeto infrastructure de STIX"),
                                "port", Map.of("type", List.of("integer", "null"),
                                        "description", "Puerto del servicio; null para hallazgos a nivel de host")),
                        List.of("ip", "port")),
                tool(QUERY,
                        "Consulta de solo lectura a iTop con OQL, para datos que itop_find_asset no trajo "
                                + "(solución de negocio, contactos/custodio, organización). Ejemplo: "
                                + "SELECT Person WHERE id = 12. Solo se permiten SELECT sobre clases de CMDB y contactos.",
                        Map.of("oql", Map.of("type", "string", "description", "Consulta OQL que empieza con SELECT <Clase>")),
                        List.of("oql")),
                tool(SUBMIT,
                        "Registra la decisión final sobre el hallazgo. Llámala una sola vez, al terminar el análisis.",
                        Map.of("prioridad", Map.of("type", "string", "enum", List.of("CRITICA", "ALTA", "MEDIA", "BAJA")),
                                "accion", Map.of("type", "string", "enum", List.of("Parchear", "Monitorear", "Ignorar")),
                                "justificacion_tecnica", Map.of("type", "string",
                                        "description", "Por qué esta prioridad: datos del escaneo y de negocio que pesaron"),
                                "recomendacion_mitigacion", Map.of("type", "string",
                                        "description", "Pasos concretos para el custodio, uno por línea"),
                                "slack_target_user", Map.of("type", List.of("string", "null"),
                                        "description", "Slack ID del custodio (U0123ABCD) si aparece en iTop; si no, null"),
                                "rol_responsable", Map.of("type", List.of("string", "null"),
                                        "description", "Rol o equipo que debe aplicar la mitigación (p. ej. Administrador de bases de datos); null si no se puede saber")),
                        List.of("prioridad", "accion", "justificacion_tecnica", "recomendacion_mitigacion", "slack_target_user",
                                "rol_responsable")));
    }

    private static Tool tool(String name, String description, Map<String, Object> properties, List<String> required) {
        Tool.InputSchema.Properties.Builder props = Tool.InputSchema.Properties.builder();
        properties.forEach((key, schema) -> props.putAdditionalProperty(key, JsonValue.from(schema)));
        return Tool.builder()
                .name(name)
                .description(description)
                .strict(true)
                .inputSchema(Tool.InputSchema.builder()
                        .properties(props.build())
                        .required(required)
                        .putAdditionalProperty("additionalProperties", JsonValue.from(false))
                        .build())
                .build();
    }

    /** Ejecuta una herramienta. Los errores vuelven a Claude como tool_result con is_error para que corrija. */
    public Outcome execute(String findingId, String name, JsonNode input) {
        try {
            return switch (name) {
                case FIND_ASSET -> findAsset(input);
                case QUERY -> Outcome.ok(itop.query(input.path("oql").asText(null)).toString());
                case SUBMIT -> submit(findingId, input);
                default -> Outcome.error("Unknown tool " + name);
            };
        } catch (ItopClient.ItopException | InvalidRequestException ex) {
            return Outcome.error(ex.getMessage());
        } catch (RuntimeException ex) {
            LOG.warnf(ex, "Agent tool %s failed for %s", name, findingId);
            return Outcome.error("Tool failed: " + ex.getClass().getSimpleName());
        }
    }

    private Outcome findAsset(JsonNode input) {
        String ip = input.path("ip").asText(null);
        Integer port = input.path("port").isInt() ? input.path("port").asInt() : null;

        ObjectNode result = objectMapper.createObjectNode();
        if (itop.configured()) {
            try {
                result.set("itop", itop.findAsset(ip, port));
            } catch (ItopClient.ItopException ex) {
                result.put("itop_error", ex.getMessage());
            }
        } else {
            result.put("itop_error", "iTop is not configured on this backend");
        }
        // El inventario local siempre acompaña: sirve de respaldo y para contrastar.
        result.set("local_inventory", objectMapper.valueToTree(gateway.lookupAsset(ip, port)));
        return Outcome.ok(result.toString());
    }

    private Outcome submit(String findingId, JsonNode input) {
        AgentAnalysisRequest request = new AgentAnalysisRequest(
                text(input, "prioridad"),
                text(input, "accion"),
                text(input, "justificacion_tecnica"),
                text(input, "recomendacion_mitigacion"),
                input.path("slack_target_user").isTextual() ? input.path("slack_target_user").asText() : null,
                input.path("rol_responsable").isTextual() ? input.path("rol_responsable").asText() : null);
        for (String field : new String[]{"prioridad", "accion", "justificacion_tecnica", "recomendacion_mitigacion"}) {
            if (text(input, field) == null || text(input, field).isBlank()) {
                return Outcome.error(field + " is required");
            }
        }
        AgentFindingContext saved = gateway.recordAnalysis(findingId, request)
                .orElseThrow(() -> new InvalidRequestException("Finding " + findingId + " no longer exists"));
        return new Outcome("{\"saved\":true}", false, saved);
    }

    private static String text(JsonNode input, String field) {
        JsonNode node = input.path(field);
        return node.isTextual() ? node.asText() : null;
    }
}
