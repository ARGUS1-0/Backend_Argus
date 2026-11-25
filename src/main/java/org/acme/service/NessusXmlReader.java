package org.acme.service;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * Lee el XML de Nessus ({@code .nessus}, formato NessusClientData_v2) en streaming con StAX.
 *
 * <pre>
 * NessusClientData_v2 / Report / ReportHost[@name]
 *   HostProperties / tag[@name="host-ip" | "host-fqdn"]
 *   ReportItem[@port @protocol @severity @pluginID @pluginName]
 *     risk_factor, synopsis, description, solution, see_also, cve*, cvss*_base_score, plugin_output
 * </pre>
 *
 * Cada ReportItem produce un {@link NessusFinding} con los mismos campos que una fila del CSV. El filtrado por riesgo
 * y la agregación los hace {@link NessusParserService}. Los DTD y las entidades externas están deshabilitados (XXE).
 */
final class NessusXmlReader {
    static final String ROOT = "NessusClientData_v2";

    /** Atributo severity de ReportItem: 0..4. Es el mismo valor que la columna Risk del CSV. */
    private static final String[] RISK_BY_SEVERITY = {"None", "Low", "Medium", "High", "Critical"};

    private NessusXmlReader() {
    }

    static void read(InputStream input, Consumer<NessusFinding> sink) throws IOException {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.setProperty(XMLInputFactory.IS_COALESCING, true);

        XMLStreamReader xml = null;
        try {
            xml = factory.createXMLStreamReader(input);
            xml.nextTag();
            if (!ROOT.equals(xml.getLocalName())) {
                throw new IOException("Unsupported XML: expected a Nessus export (" + ROOT + "), found <"
                        + xml.getLocalName() + ">");
            }
            readReport(xml, sink);
        } catch (XMLStreamException ex) {
            throw new IOException("Invalid Nessus XML: " + ex.getMessage(), ex);
        } finally {
            if (xml != null) {
                try {
                    xml.close();
                } catch (XMLStreamException ignored) {
                    // El stream lo cierra NessusParserService.
                }
            }
        }
    }

    private static void readReport(XMLStreamReader xml, Consumer<NessusFinding> sink)
            throws XMLStreamException, IOException {
        String reportHost = null;
        String hostIp = null;
        String hostFqdn = null;
        boolean inHostProperties = false;
        List<NessusFinding> hostItems = new ArrayList<>();

        while (xml.hasNext()) {
            int event = xml.next();
            if (event == XMLStreamConstants.START_ELEMENT) {
                switch (xml.getLocalName()) {
                    case "ReportHost" -> {
                        reportHost = attribute(xml, "name");
                        hostIp = null;
                        hostFqdn = null;
                        hostItems.clear();
                    }
                    case "HostProperties" -> inHostProperties = true;
                    case "tag" -> {
                        if (!inHostProperties) {
                            skipElement(xml);
                            continue;
                        }
                        String name = attribute(xml, "name");
                        String value = blankToNull(xml.getElementText());
                        if ("host-ip".equals(name)) hostIp = value;
                        else if ("host-fqdn".equals(name)) hostFqdn = value;
                    }
                    case "ReportItem" -> hostItems.add(readItem(xml));
                    default -> {
                        // Policy, Report y demás contenedores: se recorren sin hacer nada.
                    }
                }
            } else if (event == XMLStreamConstants.END_ELEMENT) {
                switch (xml.getLocalName()) {
                    case "HostProperties" -> inHostProperties = false;
                    // HostProperties puede ir antes o después de los ReportItem: la IP se asigna al cerrar el host.
                    case "ReportHost" -> {
                        String ip = NessusParserService.firstNonBlank(hostIp, reportHost);
                        if (ip == null) throw new IOException("ReportHost without name or host-ip");
                        String alias = NessusParserService.firstNonBlank(hostFqdn,
                                reportHost != null && !reportHost.equals(ip) ? reportHost : null);
                        for (NessusFinding item : hostItems) {
                            item.hostIp = ip;
                            item.hostName = alias;
                            sink.accept(item);
                        }
                        hostItems.clear();
                    }
                    default -> {
                    }
                }
            }
        }
    }

    /** Lee un ReportItem completo; deja el cursor en su END_ELEMENT. */
    private static NessusFinding readItem(XMLStreamReader xml) throws XMLStreamException, IOException {
        NessusFinding finding = new NessusFinding();
        finding.pluginId = attribute(xml, "pluginID");
        finding.name = attribute(xml, "pluginName");
        finding.port = parsePort(attribute(xml, "port"), finding.pluginId);
        String protocol = attribute(xml, "protocol");
        finding.protocol = protocol == null ? null : protocol.toLowerCase(Locale.ROOT);
        String severity = attribute(xml, "severity");

        String riskFactor = null;
        BigDecimal cvss4 = null;
        BigDecimal cvss3 = null;
        BigDecimal cvss2 = null;

        while (xml.nextTag() == XMLStreamConstants.START_ELEMENT) {
            String element = xml.getLocalName();
            if (!isTextElement(element)) {
                skipElement(xml);
                continue;
            }
            String text = blankToNull(xml.getElementText());
            switch (element) {
                case "plugin_name" -> finding.name = NessusParserService.firstNonBlank(finding.name, text);
                case "risk_factor" -> riskFactor = text;
                case "synopsis" -> finding.synopsis = text;
                case "description" -> finding.description = text;
                case "solution" -> finding.solution = text;
                case "see_also" -> finding.seeAlso.addAll(NessusParserService.urls(text));
                case "cve" -> finding.cveIds.addAll(NessusParserService.cves(text));
                case "plugin_output" -> finding.pluginOutput = NessusParserService.truncate(text);
                case "cvss4_base_score" -> cvss4 = parseScore(text, finding.pluginId);
                case "cvss3_base_score" -> cvss3 = parseScore(text, finding.pluginId);
                case "cvss_base_score" -> cvss2 = parseScore(text, finding.pluginId);
                default -> {
                }
            }
        }

        if (finding.pluginId == null || finding.name == null) {
            throw new IOException("ReportItem without pluginID or pluginName");
        }

        // Misma prioridad que el CSV: CVSS v4, luego v3, luego v2.
        if (cvss4 != null) {
            finding.cvssScore = cvss4;
            finding.cvssVersion = "4.0";
        } else if (cvss3 != null) {
            finding.cvssScore = cvss3;
            finding.cvssVersion = "3.0";
        } else if (cvss2 != null) {
            finding.cvssScore = cvss2;
            finding.cvssVersion = "2.0";
        }

        finding.risk = NessusParserService.firstNonBlank(riskFromSeverity(severity), riskFactor);
        finding.riskLevel = NessusFinding.Risk.parse(finding.risk);
        if (finding.riskLevel == null) {
            finding.riskLevel = NessusFinding.Risk.fromCvss(finding.cvssScore);
            if (finding.riskLevel != null) finding.risk = NessusParserService.capitalize(finding.riskLevel.name());
        }
        return finding;
    }

    private static boolean isTextElement(String element) {
        return switch (element) {
            case "plugin_name", "risk_factor", "synopsis", "description", "solution", "see_also", "cve",
                 "plugin_output", "cvss4_base_score", "cvss3_base_score", "cvss_base_score" -> true;
            default -> false;
        };
    }

    /** Salta un elemento que no se usa (con hijos o no); deja el cursor en su END_ELEMENT. */
    private static void skipElement(XMLStreamReader xml) throws XMLStreamException {
        int depth = 1;
        while (depth > 0) {
            int event = xml.next();
            if (event == XMLStreamConstants.START_ELEMENT) depth++;
            else if (event == XMLStreamConstants.END_ELEMENT) depth--;
        }
    }

    private static String riskFromSeverity(String severity) {
        if (severity == null) return null;
        try {
            int level = Integer.parseInt(severity.trim());
            return level >= 0 && level < RISK_BY_SEVERITY.length ? RISK_BY_SEVERITY[level] : null;
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static String attribute(XMLStreamReader xml, String name) {
        return blankToNull(xml.getAttributeValue(null, name));
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static Integer parsePort(String value, String pluginId) throws IOException {
        if (value == null) return null;
        try {
            return Integer.valueOf(value);
        } catch (NumberFormatException ex) {
            throw new IOException("Invalid port in ReportItem " + pluginId + ": " + value, ex);
        }
    }

    private static BigDecimal parseScore(String value, String pluginId) throws IOException {
        if (value == null) return null;
        try {
            return new BigDecimal(value);
        } catch (NumberFormatException ex) {
            throw new IOException("Invalid CVSS score in ReportItem " + pluginId + ": " + value, ex);
        }
    }
}
