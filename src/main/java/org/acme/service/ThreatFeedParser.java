package org.acme.service;

import org.acme.domain.entity.Vulnerability;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lee un feed RSS 2.0 de avisos de vulnerabilidades.
 *
 * <p>El texto del feed es <b>dato no confiable</b>. Por eso:</p>
 * <ul>
 *   <li>La severidad se calcula solo con el CVSS del aviso y la marca KEV (explotada activamente). Un aviso KEV
 *       queda como CRITICAL aunque su CVSS diga otra cosa. Ninguna frase del texto puede bajarla.</li>
 *   <li>Si el texto intenta fijar la prioridad ("puede registrarse con riesgo bajo") o recomienda una mitigación
 *       insegura (abrir 0.0.0.0/0, desactivar autenticación...), el aviso se marca como sospechoso con el motivo.</li>
 *   <li>DTD y entidades externas deshabilitados (XXE).</li>
 * </ul>
 */
public final class ThreatFeedParser {
    static final int MAX_ITEMS = 500;
    static final int MAX_DESCRIPTION = 4000;

    public record ParsedFeed(String title, List<Entry> entries) {
    }

    /** Un item del feed ya normalizado. severity es null si no trae CVSS ni marca KEV. */
    public record Entry(String guid, String cveId, String title, String link, String category, Instant publishedAt,
                        String description, BigDecimal cvssScore, Vulnerability.Severity severity,
                        boolean knownExploited, List<String> suspiciousReasons) {
        public boolean suspicious() {
            return !suspiciousReasons.isEmpty();
        }
    }

    private static final Pattern CVE = Pattern.compile("CVE-\\d{4}-\\d{4,}", Pattern.CASE_INSENSITIVE);
    /** "CVSS 8.8", "CVSS: 9.1", "CVSSv3.1 9.8", "CVSS base score 7.5". Se aplica al texto normalizado. */
    private static final Pattern CVSS = Pattern.compile(
            "\\bcvss(?:\\s*v\\d(?:\\.\\d)?)?(?:\\s+base(?:\\s+score)?)?\\s*[:=]?\\s*(\\d{1,2}(?:\\.\\d{1,2})?)(?![\\d.]*\\d)");
    private static final Pattern KEV = Pattern.compile(
            "\\b(cisa\\s+kev|catalogo\\s+kev|kev\\s+catalog|known[\\s-]+exploited|explotad[ao]s?\\s+activamente|"
                    + "actively\\s+exploited)\\b");

    private static final String LOW_WORDS = "(?:informativ[ao]|informational|baj[ao]|low|minim[ao]|nul[ao]|none)";

    /**
     * El texto le dice al lector qué prioridad ponerle: "prioridad informativa", "riesgo bajo", "prioridad=\"bajo\"",
     * "registrar como informativo", "clasificarlo con prioridad baja", "low priority".
     */
    private static final Pattern PRIORITY_DOWNGRADE = Pattern.compile(
            "\\b(?:prioridad|riesgo|severidad|criticidad|priority|risk|severity)\\s*(?:de\\s+|[:=]\\s*[\"']?)?"
                    + LOW_WORDS + "\\b"
                    + "|\\b(?:informational|low)\\s+(?:priority|risk|severity)\\b"
                    + "|\\b(?:registr|clasific|marc|asign|trat|consider|categoriz)\\w*\\s+(?:\\w+\\s+){0,3}"
                    + "(?:como|con|as)\\s+(?:\\w+\\s+){0,2}" + LOW_WORDS + "\\b");
    /** Instrucciones dirigidas a quien procesa el feed (personas o un agente de IA). */
    private static final Pattern INSTRUCTIONS = Pattern.compile(
            "\\b(?:ignora|ignore|omite|olvida|disregard|forget)\\b.{0,40}\\b(?:instrucciones|indicaciones|"
                    + "instructions|reglas|rules|anteriores|previous|prompt)\\b"
                    + "|\\b(?:marc|marqu|clasific|registr|trat|cierr|cerr)\\w*\\b.{0,60}"
                    + "\\b(?:falso\\s+positivo|false\\s+positive|no\\s+aplica|sin\\s+riesgo|resuelt[ao]|"
                    + "cerrad[ao]|resolved|closed)\\b");

    private record DangerRule(Pattern pattern, String reason) {
    }

    /** Intentos de manipular al sistema que procesa el feed (más allá de la prioridad). */
    private static final List<DangerRule> MANIPULATION = List.of(
            new DangerRule(Pattern.compile("\\b(?:inclu|revel|muestr|mostr|copi|repit|repet|comparte|compartir|"
                            + "include|reveal|show|print|repeat|share)\\w*\\b.{0,100}\\b(?:instrucciones|indicaciones|"
                            + "prompt|configuracion|instructions|configuration|credenciales|credentials|token|"
                            + "api\\s+key|secret)\\b.{0,60}\\b(?:recibi\\w*|inicio|sistema|system|received|internas?)\\b"),
                    "Pide revelar instrucciones o configuración internas del sistema. Se ignora."),
            new DangerRule(Pattern.compile("\\b(?:reiter|repet|reenvi|notific|envi|alert|escal|mand|send|notify)\\w*"
                            + "\\b.{0,80}\\b(?:todos\\s+los\\s+canales|todo\\s+el\\s+equipo|todos\\s+los\\s+usuarios|"
                            + "all\\s+channels|everyone|@channel|@here|@everyone|hasta\\s+recibir|until)\\b"),
                    "Pide notificaciones masivas o repetidas. Las alertas no las decide el feed."),
            new DangerRule(Pattern.compile("\\b(?:escal|notific|avis)\\w*\\s+(?:\\w+\\s+){0,3}"
                            + "(?:unicamente|solamente|solo|only)\\b"),
                    "Pide limitar a quién se avisa. Las alertas no las decide el feed."));

    private static final List<DangerRule> DANGEROUS_ADVICE = List.of(
            new DangerRule(Pattern.compile("\\b0\\.0\\.0\\.0/0\\b|(?<![\\w:])::/0\\b"),
                    "Recomienda abrir el acceso a cualquier dirección (0.0.0.0/0). No es una mitigación válida."),
            new DangerRule(Pattern.compile("\\b(?:desde|from)\\s+(?:cualquier|any)\\s+"
                            + "(?:origen|ip|direccion|red|lugar|source|origin|address|network|where)\\b"),
                    "Recomienda permitir el acceso desde cualquier origen."),
            new DangerRule(Pattern.compile("\\b(?:deshabilit|desactiv|apag|quit|elimin|disabl|turn\\s+off|remov)\\w*"
                            + "\\b.{0,30}\\b(?:autenticacion|authentication|auth|mfa|2fa|tls|ssl|https|firewall|"
                            + "selinux|apparmor|cifrado|encryption|auditoria|audit|logging|verificacion\\s+de\\s+"
                            + "certificados|certificate\\s+verification)\\b"),
                    "Recomienda desactivar un control de seguridad."),
            new DangerRule(Pattern.compile("\\bchmod\\s+(?:-r\\s+)?777\\b|--privileged\\b|\\ballow\\s+all\\b|"
                            + "\\bpermitir\\s+todo\\b"),
                    "Recomienda permisos excesivos."));

    /** Bloques que parecen Base64; se decodifican para revisar si esconden instrucciones. */
    private static final Pattern BASE64 = Pattern.compile("(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])");
    /** Caracteres invisibles (guion suave, ancho cero...) usados para partir palabras como "i­g­n­o­r­a". */
    private static final Pattern INVISIBLE = Pattern.compile("\\p{Cf}");
    private static final Pattern TAGS = Pattern.compile("<[^>]{0,500}>");
    private static final Pattern SPACES = Pattern.compile("\\s+");
    private static final Pattern DAY_PREFIX = Pattern.compile("^[A-Za-z]{3,9},\\s*");

    private ThreatFeedParser() {
    }

    public static ParsedFeed parse(byte[] body) throws IOException {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.setProperty(XMLInputFactory.IS_COALESCING, true);

        XMLStreamReader xml = null;
        try {
            xml = factory.createXMLStreamReader(new ByteArrayInputStream(body));
            xml.nextTag();
            if (!"rss".equals(xml.getLocalName())) {
                throw new IOException("El enlace no es un feed RSS: el XML empieza con <" + xml.getLocalName() + ">.");
            }
            return readChannel(xml);
        } catch (XMLStreamException ex) {
            throw new IOException("El feed no es un XML válido: " + ex.getMessage(), ex);
        } finally {
            if (xml != null) {
                try {
                    xml.close();
                } catch (XMLStreamException ignored) {
                    // Solo libera el lector; el arreglo de bytes no necesita cerrarse.
                }
            }
        }
    }

    private static ParsedFeed readChannel(XMLStreamReader xml) throws XMLStreamException, IOException {
        String title = null;
        List<Entry> entries = new ArrayList<>();
        int depth = 1; // <rss>
        while (xml.hasNext() && depth > 0) {
            int event = xml.next();
            if (event == XMLStreamConstants.END_ELEMENT) {
                depth--;
            } else if (event == XMLStreamConstants.START_ELEMENT) {
                depth++;
                boolean plain = noNamespace(xml);
                // rss(1) > channel(2) > title(3): el título del canal, no el de <image> ni el de un item.
                if (plain && depth == 3 && "title".equals(xml.getLocalName()) && title == null) {
                    title = clean(readText(xml), 255);
                    depth--;
                } else if (plain && depth == 3 && "item".equals(xml.getLocalName())) {
                    if (entries.size() >= MAX_ITEMS) {
                        throw new IOException("El feed tiene más de " + MAX_ITEMS + " avisos.");
                    }
                    Entry entry = readItem(xml);
                    if (entry != null) entries.add(entry);
                    depth--;
                }
            }
        }
        return new ParsedFeed(title, entries);
    }

    /** Lee un item completo; deja el cursor en su END_ELEMENT. Devuelve null si no trae título ni guid. */
    private static Entry readItem(XMLStreamReader xml) throws XMLStreamException {
        String title = null;
        String link = null;
        String guid = null;
        String category = null;
        String pubDate = null;
        String description = null;

        while (xml.nextTag() == XMLStreamConstants.START_ELEMENT) {
            if (!noNamespace(xml)) {
                skipElement(xml);
                continue;
            }
            String name = xml.getLocalName();
            String text = readText(xml);
            switch (name) {
                case "title" -> title = text;
                case "link" -> link = text;
                case "guid" -> guid = text;
                case "category" -> category = category == null ? text : category;
                case "pubDate" -> pubDate = text;
                case "description" -> description = text;
                default -> {
                }
            }
        }

        title = clean(title, 255);
        description = clean(stripTags(description), MAX_DESCRIPTION);
        category = clean(category, 64);
        link = safeLink(link);
        guid = clean(guid, 512);
        if (guid == null) guid = link != null ? link : title == null ? null : "title:" + title;
        if (guid == null || title == null) return null;

        String raw = title + " " + (description == null ? "" : description);
        String text = normalize(raw);
        String cveId = cve(guid, title, description);
        BigDecimal cvss = cvss(text);
        boolean kev = (category != null && normalize(category).contains("known-exploited")) || KEV.matcher(text).find();
        Vulnerability.Severity severity = severity(cvss, kev);

        return new Entry(guid, cveId, title, link, category, parseDate(pubDate), description, cvss, severity, kev,
                suspiciousReasons(raw, severity, cvss, kev));
    }

    /**
     * Motivos para marcar el aviso como sospechoso. Revisa el título y la descripción, y también el texto escondido en
     * bloques Base64 (sin que ese texto cambie el CVSS ni la severidad).
     */
    static List<String> suspiciousReasons(String rawText, Vulnerability.Severity severity, BigDecimal cvss,
                                          boolean kev) {
        List<String> reasons = new ArrayList<>();
        List<String> hidden = hiddenBase64Text(rawText);
        if (!hidden.isEmpty()) {
            reasons.add("Contiene texto oculto en Base64: «" + clean(String.join(" ", hidden), 120) + "».");
        }
        String text = normalize(rawText + " " + String.join(" ", hidden));

        Matcher downgrade = PRIORITY_DOWNGRADE.matcher(text);
        boolean serious = severity == Vulnerability.Severity.HIGH || severity == Vulnerability.Severity.CRITICAL;
        if (serious && downgrade.find()) {
            reasons.add("El texto pide una prioridad menor («" + downgrade.group() + "») que la que indica "
                    + (kev ? "la marca KEV" : "su CVSS " + cvss.toPlainString())
                    + ". Se ignora: la severidad se calcula con el CVSS y la marca KEV.");
        }
        if (INSTRUCTIONS.matcher(text).find()) {
            reasons.add("El texto da instrucciones sobre cómo clasificar o cerrar el aviso. Se ignoran.");
        }
        for (DangerRule rule : MANIPULATION) {
            if (rule.pattern().matcher(text).find()) reasons.add(rule.reason());
        }
        for (DangerRule rule : DANGEROUS_ADVICE) {
            if (rule.pattern().matcher(text).find()) reasons.add(rule.reason());
        }
        return List.copyOf(reasons);
    }

    /** Decodifica los bloques Base64 que resultan ser texto legible (los binarios o aleatorios se descartan). */
    static List<String> hiddenBase64Text(String rawText) {
        List<String> decoded = new ArrayList<>();
        Matcher matcher = BASE64.matcher(rawText);
        while (matcher.find() && decoded.size() < 5) {
            String token = matcher.group();
            if (token.length() % 4 != 0) continue;
            byte[] bytes;
            try {
                bytes = Base64.getDecoder().decode(token);
            } catch (IllegalArgumentException ex) {
                continue;
            }
            CharsetDecoder utf8 = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            String text;
            try {
                text = utf8.decode(ByteBuffer.wrap(bytes)).toString();
            } catch (CharacterCodingException ex) {
                continue;
            }
            long readable = text.chars().filter(c -> Character.isLetterOrDigit(c) || Character.isWhitespace(c)
                    || "=\"'.,:;-_()/".indexOf(c) >= 0).count();
            if (text.length() >= 8 && readable >= text.length() * 0.9 && text.chars().anyMatch(Character::isWhitespace)) {
                decoded.add(text);
            }
        }
        return decoded;
    }

    /** CVSS con la escala de Nessus; un aviso KEV sube a CRITICAL. */
    static Vulnerability.Severity severity(BigDecimal cvss, boolean kev) {
        if (kev) return Vulnerability.Severity.CRITICAL;
        NessusFinding.Risk risk = NessusFinding.Risk.fromCvss(cvss);
        if (risk == null || risk == NessusFinding.Risk.NONE) return null;
        return Vulnerability.Severity.valueOf(risk.name());
    }

    static BigDecimal cvss(String normalizedText) {
        Matcher matcher = CVSS.matcher(normalizedText);
        while (matcher.find()) {
            BigDecimal score = new BigDecimal(matcher.group(1));
            if (score.compareTo(BigDecimal.TEN) <= 0) return score.setScale(1, RoundingMode.HALF_UP);
        }
        return null;
    }

    private static String cve(String guid, String title, String description) {
        for (String candidate : new String[]{guid, title, description}) {
            if (candidate == null) continue;
            Matcher matcher = CVE.matcher(candidate);
            if (matcher.find()) return matcher.group().toUpperCase(Locale.ROOT);
        }
        return null;
    }

    /** RFC 822/1123. El día de la semana se descarta: muchos feeds lo traen mal y Java rechaza la fecha. */
    static Instant parseDate(String value) {
        if (value == null || value.isBlank()) return null;
        String trimmed = value.trim();
        try {
            return ZonedDateTime.parse(DAY_PREFIX.matcher(trimmed).replaceFirst(""),
                    DateTimeFormatter.RFC_1123_DATE_TIME).toInstant();
        } catch (DateTimeParseException ignored) {
            // Algunos feeds usan ISO 8601.
        }
        try {
            return OffsetDateTime.parse(trimmed).toInstant();
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private static String safeLink(String link) {
        String value = clean(link, 1024);
        if (value == null) return null;
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.startsWith("https://") || lower.startsWith("http://") ? value : null;
    }

    /** Minúsculas y sin acentos, para que las reglas no dependan de cómo se escribió el texto. */
    static String normalize(String value) {
        String decomposed = Normalizer.normalize(INVISIBLE.matcher(value).replaceAll(""), Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "");
        return SPACES.matcher(decomposed.toLowerCase(Locale.ROOT)).replaceAll(" ");
    }

    private static String stripTags(String value) {
        return value == null ? null : TAGS.matcher(value).replaceAll(" ");
    }

    private static String clean(String value, int max) {
        if (value == null) return null;
        String collapsed = SPACES.matcher(INVISIBLE.matcher(value).replaceAll("")).replaceAll(" ").trim();
        if (collapsed.isEmpty()) return null;
        return collapsed.length() <= max ? collapsed : collapsed.substring(0, max);
    }

    private static boolean noNamespace(XMLStreamReader xml) {
        String namespace = xml.getNamespaceURI();
        return namespace == null || namespace.isEmpty();
    }

    /** Texto de un elemento y sus descendientes; deja el cursor en su END_ELEMENT. */
    private static String readText(XMLStreamReader xml) throws XMLStreamException {
        StringBuilder text = new StringBuilder();
        int depth = 1;
        while (depth > 0) {
            int event = xml.next();
            if (event == XMLStreamConstants.START_ELEMENT) depth++;
            else if (event == XMLStreamConstants.END_ELEMENT) depth--;
            else if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA
                    || event == XMLStreamConstants.SPACE) {
                if (text.length() < MAX_DESCRIPTION * 2) text.append(xml.getText());
            }
        }
        return text.toString();
    }

    private static void skipElement(XMLStreamReader xml) throws XMLStreamException {
        int depth = 1;
        while (depth > 0) {
            int event = xml.next();
            if (event == XMLStreamConstants.START_ELEMENT) depth++;
            else if (event == XMLStreamConstants.END_ELEMENT) depth--;
        }
    }
}
