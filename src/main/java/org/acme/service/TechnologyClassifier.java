package org.acme.service;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Deduce el producto afectado ("Redis", "MySQL", "Nginx"...) para el filtro "tecnología" del dashboard.
 *
 * <p>Primero busca el producto en el nombre del plugin de Nessus (p. ej. "Redis Server Unprotected by Password
 * Authentication"). Si no aparece, usa el puerto conocido del servicio. Si tampoco, devuelve {@link #UNKNOWN}.
 */
public final class TechnologyClassifier {
    public static final String UNKNOWN = "Otro";

    private record Rule(Pattern pattern, String technology) {
    }

    /** Orden importa: lo más específico primero (OpenSSL antes que SSL/TLS, Tomcat antes que Apache). */
    private static final List<Rule> NAME_RULES = List.of(
            rule("redis", "Redis"),
            rule("mariadb", "MariaDB"),
            rule("mysql", "MySQL"),
            rule("mongo ?db", "MongoDB"),
            rule("postgre(s|sql)", "PostgreSQL"),
            rule("elasticsearch", "Elasticsearch"),
            rule("jenkins", "Jenkins"),
            rule("juice ?shop", "Juice Shop"),
            rule("nginx", "Nginx"),
            rule("tomcat", "Tomcat"),
            rule("apache", "Apache"),
            rule("envoy", "Envoy"),
            rule("kubernetes", "Kubernetes"),
            rule("docker", "Docker"),
            rule("node\\.?js", "Node.js"),
            rule("next\\.js", "Next.js"),
            rule("php", "PHP"),
            rule("openssl", "OpenSSL"),
            rule("openssh|\\bssh\\b", "SSH"),
            rule("\\bssl\\b|\\btls\\b|certificate", "SSL/TLS"),
            rule("\\bsmb\\b|windows|microsoft", "Windows"),
            rule("\\bhttp\\b|web server", "HTTP"));

    private static final Map<Integer, String> PORTS = Map.ofEntries(
            Map.entry(6379, "Redis"),
            Map.entry(3306, "MySQL"),
            Map.entry(27017, "MongoDB"),
            Map.entry(5432, "PostgreSQL"),
            Map.entry(9200, "Elasticsearch"),
            Map.entry(22, "SSH"),
            Map.entry(80, "HTTP"),
            Map.entry(8080, "HTTP"),
            Map.entry(443, "HTTP"),
            Map.entry(8443, "HTTP"));

    private TechnologyClassifier() {
    }

    public static String classify(String title, Integer port) {
        if (title != null) {
            String normalized = title.toLowerCase(Locale.ROOT);
            for (Rule rule : NAME_RULES) {
                if (rule.pattern.matcher(normalized).find()) return rule.technology;
            }
        }
        if (port != null && PORTS.containsKey(port)) return PORTS.get(port);
        return UNKNOWN;
    }

    private static Rule rule(String regex, String technology) {
        return new Rule(Pattern.compile(regex), technology);
    }
}
