package org.acme.rest.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Cuerpo de {@code PATCH /api/v1/vulnerabilities/{id}/status}.
 *
 * @param status        "open" | "in_progress" | "resolved" | "false_positive"
 * @param justification obligatoria para "false_positive"; opcional en los demás estados
 */
public record StatusChangeRequest(
        @NotBlank String status,
        @Size(max = 2000) String justification) {
}
