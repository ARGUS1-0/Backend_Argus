package org.acme.domain.event;

import com.fasterxml.jackson.databind.JsonNode;
import org.acme.domain.entity.Vulnerability;

import java.math.BigDecimal;
import java.time.Instant;

/**
 * Vista validada de un evento de {@code nessus-raw-events}, con solo lo que se persiste en {@code vulnerabilities}.
 *
 * @param findingKey  key del registro Kafka ({@code nessus:{plugin}:{ip}:{puerto}})
 * @param scannerRisk riesgo de Nessus (null si es None o no vino)
 * @param port        puerto del servicio, para deducir la tecnología cuando el título no la nombra
 * @param assetId     activo de iTop/inventario, solo si {@code finding.asset.resolution = MATCHED}
 * @param stixBundle  bundle STIX 2.1 completo tal como llegó (vulnerability, infrastructure, ip, relationships)
 */
public record IngestedFinding(
        String findingKey,
        String eventId,
        String scanId,
        Instant ingestedAt,
        String cveId,
        String title,
        BigDecimal cvssScore,
        Vulnerability.Severity scannerRisk,
        String solution,
        Integer port,
        Integer assetId,
        JsonNode stixBundle) {
}
