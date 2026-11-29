package org.acme.service;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Prioridad determinista (el {@code RiskEvaluator} de contexto.md) con el contexto de Inteligencia de amenazas.
 *
 * <ol>
 *   <li><b>Base por CVSS</b> (o el riesgo de Nessus si no hay CVSS): ≥ 9 CRÍTICA, ≥ 7 ALTA, ≥ 4 MEDIA, si no BAJA.</li>
 *   <li><b>Ajustes por contexto</b>, cada uno de ±1:
 *     <ul>
 *       <li>+1 si el componente de Lyft está expuesto a internet (exposure = open).</li>
 *       <li>+1 si el componente es de criticidad alta o muy alta.</li>
 *       <li>+1 si el feed tiene CVE explotados activamente (KEV) o un tier "immediate" en ese componente.</li>
 *       <li>−1 si el hallazgo tiene CVSS menor a 5 y no está expuesto a internet (ruido de red interna).</li>
 *     </ul>
 *   </li>
 *   <li>La suma de ajustes se limita a ±1: el contexto sube o baja <b>un</b> nivel, nunca convierte una Media en
 *       Crítica.</li>
 * </ol>
 *
 * Sin LLM: el resultado es reproducible y cada ajuste queda escrito en la justificación.
 */
public final class SimulatedRiskEvaluator {
    static final String[] PRIORITIES = {"BAJA", "MEDIA", "ALTA", "CRITICA"};
    static final String[] LABELS = {"Baja", "Media", "Alta", "Crítica"};
    static final String[] SLA = {"15–30 días o monitoreo", "15–30 días o monitoreo", "7 días", "24–48 h"};

    /**
     * @param prioridad CRITICA | ALTA | MEDIA | BAJA
     * @param accion    Parchear | Monitorear (nunca Ignorar: eso lo decide el SOC)
     */
    public record Decision(String prioridad, String accion, String justificacion, String rolResponsable,
                           String sla) {
    }

    private SimulatedRiskEvaluator() {
    }

    public static Decision evaluate(BigDecimal cvss, String scannerRisk,
                                    ThreatIntelContextService.ComponentContext ti, String assetName) {
        int base = base(cvss, scannerRisk);
        List<String> reasons = new ArrayList<>();
        int adjustment = 0;
        boolean open = ti != null && "open".equalsIgnoreCase(ti.exposure());

        if (ti != null) {
            if (open) {
                adjustment++;
                reasons.add("+1: el componente está expuesto a internet en la arquitectura de Lyft");
            }
            if (isHigh(ti.criticality())) {
                adjustment++;
                reasons.add("+1: criticidad " + criticalityLabel(ti.criticality()) + " del componente para el negocio");
            }
            if (ti.kev() > 0 || "immediate".equalsIgnoreCase(ti.tierMasUrgente())) {
                adjustment++;
                reasons.add(ti.kev() > 0
                        ? "+1: el feed reporta " + ti.kev() + " CVE explotado(s) activamente (KEV) en este componente"
                        : "+1: el feed tiene decisiones de parcheo inmediato en este componente");
            }
        }
        if (cvss != null && cvss.doubleValue() < 5.0 && !open) {
            adjustment--;
            reasons.add("−1: CVSS " + cvss.toPlainString() + " sin exposición a internet (ruido de red interna)");
        }

        int applied = Math.max(-1, Math.min(1, adjustment));
        int level = Math.max(0, Math.min(3, base + applied));

        StringBuilder text = new StringBuilder("Agente simulado de Argus (reglas deterministas, sin LLM).\n");
        text.append("Base: ").append(cvss == null ? "riesgo de Nessus " + nz(scannerRisk) : "CVSS " + cvss.toPlainString())
                .append(" → ").append(LABELS[base]).append(".\n");
        if (ti == null) {
            text.append("Inteligencia de amenazas: no hay un componente equivalente en el inventario de Lyft; ")
                    .append("se usa solo la severidad técnica.\n");
        } else {
            text.append("Inteligencia de amenazas: componente de Lyft \"").append(ti.name()).append("\" (criticidad ")
                    .append(criticalityLabel(ti.criticality())).append(", exposición ")
                    .append(exposureLabel(ti.exposure())).append(", capa ").append(nz(ti.layer())).append("). ")
                    .append("El feed tiene ").append(ti.decisiones()).append(" decisiones, ").append(ti.kev())
                    .append(" KEV").append(ti.tierMasUrgente() == null ? "" : "; tier más urgente: " + ti.tierMasUrgente())
                    .append(ti.epssMaximo() == null ? "" : String.format(Locale.ROOT, "; EPSS máximo: percentil %.0f",
                            ti.epssMaximo() * 100))
                    .append(".\n");
        }
        if (assetName != null) text.append("Activo en iTop: ").append(assetName).append(".\n");
        text.append(reasons.isEmpty() ? "Sin ajustes por contexto.\n" : "Ajustes: " + String.join("; ", reasons) + ".\n");
        if (adjustment != applied) {
            text.append("(Los ajustes se limitan a un nivel: ").append(adjustment > 0 ? "+" : "").append(adjustment)
                    .append(" → ").append(applied > 0 ? "+" : "").append(applied).append(".)\n");
        }
        text.append("Prioridad final: ").append(LABELS[level]).append(". SLA de remediación: ").append(SLA[level]).append('.');

        return new Decision(PRIORITIES[level], level >= 2 ? "Parchear" : "Monitorear", text.toString(),
                role(ti), SLA[level]);
    }

    static int base(BigDecimal cvss, String scannerRisk) {
        if (cvss != null) {
            double s = cvss.doubleValue();
            if (s >= 9.0) return 3;
            if (s >= 7.0) return 2;
            if (s >= 4.0) return 1;
            return 0;
        }
        return switch (nz(scannerRisk).toLowerCase(Locale.ROOT)) {
            case "critical" -> 3;
            case "high" -> 2;
            case "medium" -> 1;
            default -> 0;
        };
    }

    /** Quién debe mitigar, según la capa del componente en el inventario de Lyft. */
    static String role(ThreatIntelContextService.ComponentContext ti) {
        if (ti == null || ti.layer() == null) return "Custodio del activo";
        return switch (ti.layer()) {
            case "data-store" -> "Administrador de bases de datos";
            case "edge" -> "Equipo de plataforma de red (edge)";
            case "ci-cd" -> "Equipo de DevOps";
            case "streaming" -> "Equipo de plataforma de datos";
            case "application", "compute" -> "Equipo de desarrollo del servicio";
            default -> "Custodio del activo";
        };
    }

    private static boolean isHigh(String criticality) {
        return "high".equalsIgnoreCase(criticality) || "very-high".equalsIgnoreCase(criticality);
    }

    private static String criticalityLabel(String value) {
        return switch (nz(value).toLowerCase(Locale.ROOT)) {
            case "very-high" -> "muy alta";
            case "high" -> "alta";
            case "medium" -> "media";
            case "low" -> "baja";
            default -> "sin dato";
        };
    }

    private static String exposureLabel(String value) {
        return switch (nz(value).toLowerCase(Locale.ROOT)) {
            case "open" -> "abierta a internet";
            case "controlled" -> "controlada";
            default -> "sin dato";
        };
    }

    private static String nz(String value) {
        return value == null ? "" : value;
    }
}
