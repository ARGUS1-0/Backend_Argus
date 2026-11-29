package org.acme.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import org.acme.domain.entity.AlertAudit;
import org.acme.domain.entity.User;
import org.acme.domain.entity.Vulnerability;
import org.jboss.logging.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Cierra los hallazgos que un re-escaneo ya no detecta: si Nessus escaneó el host y el hallazgo
 * ({@code nessus:{plugin}:{ip}:{puerto}}) no salió, la mitigación funcionó y pasa a RESOLVED.
 *
 * <ul>
 *   <li>Solo se tocan hosts que aparecen en el reporte: un host apagado o fuera del escaneo no "resuelve" nada.</li>
 *   <li>Solo OPEN e IN_PROGRESS. Los falsos positivos y los ya resueltos los decide el SOC.</li>
 *   <li>Cada cierre queda en {@code alert_audits} a nombre del usuario de sistema.</li>
 *   <li>Si el hallazgo vuelve a aparecer, {@link VulnerabilityStorageService} lo reabre y se vuelve a avisar.</li>
 * </ul>
 */
@ApplicationScoped
public class ScanReconciliationService {
    private static final Logger LOG = Logger.getLogger(ScanReconciliationService.class);
    static final String KEY_PREFIX = "nessus:";

    @Inject
    EntityManager entityManager;

    @Inject
    UserDirectory users;

    /**
     * @param scannedHosts IPs que aparecen en el reporte (con cualquier riesgo)
     * @param currentKeys  finding keys que el reporte sí trae (Medium+)
     * @param source       nombre del reporte, para la bitácora
     * @return cuántos hallazgos se cerraron
     */
    @Transactional
    public int resolveMissing(Set<String> scannedHosts, Set<String> currentKeys, String source) {
        if (scannedHosts == null || scannedHosts.isEmpty()) return 0;
        List<Vulnerability> open = entityManager.createQuery("""
                        select v from Vulnerability v
                        where v.status in :open and v.findingKey like :prefix""", Vulnerability.class)
                .setParameter("open", List.of(Vulnerability.Status.OPEN, Vulnerability.Status.IN_PROGRESS))
                .setParameter("prefix", KEY_PREFIX + "%")
                .getResultList();

        List<Vulnerability> fixed = new ArrayList<>();
        for (Vulnerability v : open) {
            if (isFixed(v.findingKey, scannedHosts, currentKeys)) fixed.add(v);
        }
        if (fixed.isEmpty()) return 0;

        User system = users.system();
        String note = "Cerrado automáticamente: Nessus escaneó el host y ya no detecta este hallazgo ("
                + (source == null || source.isBlank() ? "re-escaneo" : source) + ").";
        for (Vulnerability v : fixed) {
            String previous = VulnerabilityMapper.status(v.status);
            v.status = Vulnerability.Status.RESOLVED;
            v.resolvedAt = java.time.LocalDateTime.now(java.time.ZoneOffset.UTC);

            AlertAudit audit = new AlertAudit();
            audit.vulnerability = v;
            audit.user = system;
            audit.actionTaken = AlertAudit.ActionTaken.STATUS_CHANGED;
            audit.justification = note;
            audit.previousValue = previous;
            audit.newValue = VulnerabilityMapper.status(Vulnerability.Status.RESOLVED);
            entityManager.persist(audit);
        }
        LOG.infof("Re-scan '%s': %d findings no longer detected, marked as resolved", source, fixed.size());
        return fixed.size();
    }

    /** true si el host del hallazgo se escaneó y el hallazgo no está en el reporte. */
    static boolean isFixed(String findingKey, Set<String> scannedHosts, Set<String> currentKeys) {
        if (findingKey == null || currentKeys.contains(findingKey)) return false;
        String host = host(findingKey);
        return host != null && scannedHosts.contains(host);
    }

    /** {@code nessus:{plugin}:{ip}:{puerto}} → ip. Acepta IPv6: la IP va entre el plugin y el último ':'. */
    static String host(String findingKey) {
        if (findingKey == null || !findingKey.startsWith(KEY_PREFIX)) return null;
        int afterPlugin = findingKey.indexOf(':', KEY_PREFIX.length());
        int beforePort = findingKey.lastIndexOf(':');
        if (afterPlugin < 0 || beforePort <= afterPlugin) return null;
        String host = findingKey.substring(afterPlugin + 1, beforePort).trim();
        return host.isEmpty() ? null : host;
    }
}
