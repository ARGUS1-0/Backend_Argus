package org.acme.rest.dto;

/**
 * Respuesta de {@code GET /api/v1/me}.
 *
 * @param role "SOC_ANALYST" | "SOC_MANAGER" | "SYS_ADMIN" | "AGENT"
 */
public record CurrentUserResponse(String uid, String email, String name, String role) {
}
