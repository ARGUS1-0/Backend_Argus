package org.acme.domain.notification;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.math.BigDecimal;

/** Instruccion estructurada del agente; el destinatario siempre pertenece a la solicitud. */
public record SlackNotificationRequest(
        @JsonProperty("slack_target_user")
        @NotBlank @Pattern(regexp = "^[UW][A-Z0-9]{1,63}$") String slackTargetUser,
        @JsonProperty("vulnerabilidad")
        @NotBlank @Size(max = 300) String vulnerability,
        @JsonProperty("criticidad") @JsonAlias("prioridad")
        @NotNull Severity severity,
        @JsonProperty("cvss")
        @DecimalMin("0.0") @DecimalMax("10.0") @Digits(integer = 2, fraction = 1) BigDecimal cvss,
        @JsonProperty("recomendacion_mitigacion")
        @NotBlank @Size(max = 2000) String mitigationRecommendation) {

    public enum Severity { CRITICA, ALTA, MEDIA, BAJA }
}
