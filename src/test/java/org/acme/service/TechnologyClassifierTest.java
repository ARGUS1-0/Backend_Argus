package org.acme.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TechnologyClassifierTest {

    @Test
    void detectsProductFromNessusPluginName() {
        assertEquals("Redis", TechnologyClassifier.classify("Redis Server Unprotected by Password Authentication", 6379));
        assertEquals("Nginx", TechnologyClassifier.classify("Nginx 1.14.x < 1.15.6 HTTP/2 DoS", 8080));
        assertEquals("Jenkins", TechnologyClassifier.classify("Jenkins CLI RCE", 80));
        assertEquals("MySQL", TechnologyClassifier.classify("MySQL 5.5.x < 5.5.62 Multiple Vulnerabilities", 3306));
        assertEquals("MongoDB", TechnologyClassifier.classify("MongoDB Service Without Authentication Detection", null));
        assertEquals("Tomcat", TechnologyClassifier.classify("Apache Tomcat 9.0.x < 9.0.31 AJP", 8009));
    }

    @Test
    void specificRulesWinOverGenericOnes() {
        assertEquals("OpenSSL", TechnologyClassifier.classify("OpenSSL 1.0.2 < 1.0.2u Vulnerability", 443));
        assertEquals("SSL/TLS", TechnologyClassifier.classify("SSL Self-Signed Certificate", 27017));
        assertEquals("SSH", TechnologyClassifier.classify("OpenSSH < 9.3 Multiple Vulnerabilities", 22));
    }

    @Test
    void fallsBackToWellKnownPortThenUnknown() {
        assertEquals("Redis", TechnologyClassifier.classify("Unauthenticated service", 6379));
        assertEquals("MongoDB", TechnologyClassifier.classify(null, 27017));
        assertEquals(TechnologyClassifier.UNKNOWN, TechnologyClassifier.classify("Generic finding", 12345));
        assertEquals(TechnologyClassifier.UNKNOWN, TechnologyClassifier.classify(null, null));
    }
}
