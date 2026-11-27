package org.acme.rest.dto.agent;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Salida del agente, exactamente el JSON definido en contexto.md ("Salida esperada del agente"):
 *
 * <pre>
 * {
 *   "prioridad": "CRITICA | ALTA | MEDIA | BAJA",
 *   "accion": "Parchear | Monitorear | Ignorar",
 *   "justificacion_tecnica": "string",
 *   "recomendacion_mitigacion": "string",
 *   "slack_target_user": "@custodio_id",
 *   "rol_responsable": "Administrador de bases de datos"
 * }
 * </pre>
 *
 * Se aceptan con o sin acentos y en cualquier capitalización (también en inglés: CRITICAL, Patch...).
 */
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public record AgentAnalysisRequest(
        @NotBlank String prioridad,
        @NotBlank String accion,
        @NotBlank @Size(max = 8000) String justificacionTecnica,
        @NotBlank @Size(max = 8000) String recomendacionMitigacion,
        @Size(max = 100) String slackTargetUser,
        /** Rol o equipo que debe aplicar la mitigación. Opcional; va en el aviso de Slack de las críticas. */
        @Size(max = 150) String rolResponsable) {
}
