package org.acme.rest.dto;

/**
 * Una entrada de la bitácora del SOC ({@code alert_audits}) de un hallazgo.
 *
 * @param action        "status_changed" | "marked_as_false_positive" | "severity_changed" | "escalated_to_jira"
 * @param previousValue p. ej. "open"
 * @param newValue      p. ej. "false_positive"
 * @param reviewedAt    ISO-8601 UTC
 */
public record AuditEntryResponse(
        Integer id,
        String action,
        String previousValue,
        String newValue,
        String justification,
        String userEmail,
        String userName,
        String reviewedAt) {
}
