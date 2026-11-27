package org.acme.domain.notification;

import com.fasterxml.jackson.annotation.JsonProperty;

/** Confirmacion del proveedor, no un acuse de lectura del custodio. */
public record SlackNotificationResult(
        String status,
        @JsonProperty("slack_target_user") String slackTargetUser,
        String channel,
        String ts) {
}
