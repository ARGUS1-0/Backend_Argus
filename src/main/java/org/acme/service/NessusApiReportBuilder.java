package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.client.NessusClient;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reconstruye el CSV de un escaneo leyendo la API de resultados de Nessus, para las ediciones que no exportan por API
 * (Nessus Essentials responde {@code "csv reports are not available"}).
 *
 * <pre>
 * GET /scans/{id}?history_id            → hosts
 * GET /scans/{id}/hosts/{host}          → plugins del host con su severidad (0-4)
 * GET /scans/{id}/hosts/{host}/plugins/{plugin} → salida por puerto, CVSS, CVE, descripción, solución
 * </pre>
 * Solo se consultan los plugins con severidad &ge; {@code argus.nessus.min-risk}. El CSV usa las columnas de la
 * exportación de Nessus, así que entra al mismo {@link NessusParserService}.
 */
@ApplicationScoped
public class NessusApiReportBuilder {
    private static final Logger LOG = Logger.getLogger(NessusApiReportBuilder.class);

    static final String[] HEADERS = {
            "Plugin ID", "CVE", "CVSS v4.0 Base Score", "CVSS v3.0 Base Score", "CVSS v2.0 Base Score", "Risk",
            "Host", "Protocol", "Port", "Name", "Synopsis", "Description", "Solution", "See Also", "Plugin Output"};
    private static final String[] RISKS = {"None", "Low", "Medium", "High", "Critical"};

    @Inject
    NessusClient nessus;

    @ConfigProperty(name = "argus.nessus.min-risk", defaultValue = "MEDIUM")
    NessusFinding.Risk minRisk;

    /** CSV (UTF-8) con los hallazgos de la ejecución {@code historyId} del escaneo. */
    public byte[] buildCsv(long scanId, Long historyId) {
        int minSeverity = minRisk == null ? NessusFinding.Risk.MEDIUM.ordinal() : minRisk.ordinal();
        List<List<String>> rows = new ArrayList<>();
        JsonNode scan = nessus.scanDetails(scanId, historyId);
        for (JsonNode host : scan.path("hosts")) {
            long hostId = host.path("host_id").asLong();
            JsonNode hostDetails = nessus.hostDetails(scanId, hostId, historyId);
            String ip = firstText(hostDetails.path("info").path("host-ip"), host.path("hostname"));
            int before = rows.size();
            for (JsonNode vuln : hostDetails.path("vulnerabilities")) {
                int severity = vuln.path("severity").asInt(0);
                if (severity < minSeverity) continue;
                long pluginId = vuln.path("plugin_id").asLong();
                JsonNode plugin = nessus.pluginDetails(scanId, hostId, pluginId, historyId);
                rows.addAll(rows(ip, severity, vuln.path("plugin_name").asText(null), plugin));
            }
            if (rows.size() == before && ip != null) rows.add(scannedHostRow(ip));
        }
        LOG.infof("Nessus scan %d (history %s) read through the API: %d rows", scanId, historyId, rows.size());
        return toCsv(rows).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Fila de riesgo None para un host escaneado sin hallazgos Medium+. El parser la descarta por el umbral, pero así
     * sabe que el host se escaneó y puede cerrar los hallazgos que ya no aparecen ({@link ScanReconciliationService}).
     */
    static List<String> scannedHostRow(String ip) {
        return List.of(SCANNED_HOST_PLUGIN_ID, "", "", "", "", "None", ip, "", "0",
                "Host escaneado sin hallazgos Medium+ (marcador de Argus)", "", "", "", "", "");
    }

    static final String SCANNED_HOST_PLUGIN_ID = "0";

    /** Una fila por puerto en el que Nessus reportó el plugin. */
    static List<List<String>> rows(String ip, int severity, String fallbackName, JsonNode plugin) {
        JsonNode description = plugin.path("info").path("plugindescription");
        JsonNode attributes = description.path("pluginattributes");
        JsonNode risk = attributes.path("risk_information");
        String pluginId = firstText(description.path("pluginid"),
                attributes.path("plugin_information").path("plugin_id"));
        String name = firstText(attributes.path("plugin_name"), description.path("pluginname"));
        if (name == null) name = fallbackName;
        String riskLabel = RISKS[Math.max(0, Math.min(RISKS.length - 1, severity))];

        List<String> common = List.of(
                nz(pluginId), String.join(",", cves(attributes)),
                nz(text(risk.path("cvss4_base_score"))), nz(text(risk.path("cvss3_base_score"))),
                nz(text(risk.path("cvss_base_score"))), riskLabel, nz(ip));
        List<String> tail = List.of(nz(name), nz(text(attributes.path("synopsis"))),
                nz(text(attributes.path("description"))), nz(text(attributes.path("solution"))),
                String.join("\n", texts(attributes.path("see_also"))));

        List<List<String>> rows = new ArrayList<>();
        for (JsonNode output : plugin.path("outputs")) {
            String pluginOutput = nz(text(output.path("plugin_output")));
            for (Iterator<Map.Entry<String, JsonNode>> ports = output.path("ports").fields(); ports.hasNext(); ) {
                String[] port = ports.next().getKey().split("/");
                String number = port.length > 0 ? port[0].trim() : "0";
                String protocol = port.length > 1 ? port[1].trim().toLowerCase(Locale.ROOT) : "";
                rows.add(row(common, protocol, number.isEmpty() ? "0" : number, tail, pluginOutput));
            }
        }
        if (rows.isEmpty()) rows.add(row(common, "", "0", tail, ""));
        return rows;
    }

    /** CVE del plugin: pluginattributes.ref_information.ref[name=cve].values.value. */
    static Set<String> cves(JsonNode attributes) {
        Set<String> cves = new LinkedHashSet<>();
        for (JsonNode ref : attributes.path("ref_information").path("ref")) {
            if (!"cve".equalsIgnoreCase(ref.path("name").asText())) continue;
            cves.addAll(texts(ref.path("values").path("value")));
        }
        return cves;
    }

    static String toCsv(List<List<String>> rows) {
        StringWriter out = new StringWriter();
        try (CSVPrinter printer = new CSVPrinter(out, CSVFormat.RFC4180.builder().setHeader(HEADERS).build())) {
            for (List<String> row : rows) printer.printRecord(row);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
        return out.toString();
    }

    private static List<String> row(List<String> common, String protocol, String port, List<String> tail,
                                    String output) {
        List<String> row = new ArrayList<>(common);
        row.add(protocol);
        row.add(port);
        row.addAll(tail);
        row.add(output);
        return row;
    }

    /** Nessus devuelve algunos campos como texto o como arreglo según el plugin. */
    private static List<String> texts(JsonNode node) {
        List<String> values = new ArrayList<>();
        if (node.isArray()) {
            node.forEach(item -> {
                String value = text(item);
                if (value != null) values.add(value);
            });
        } else {
            String value = text(node);
            if (value != null) values.add(value);
        }
        return values;
    }

    private static String text(JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) return null;
        if (node.isArray()) return texts(node).isEmpty() ? null : String.join("\n", texts(node));
        String value = node.asText();
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static String firstText(JsonNode first, JsonNode fallback) {
        String value = text(first);
        return value != null ? value : text(fallback);
    }

    private static String nz(String value) {
        return value == null ? "" : value;
    }
}
