package org.acme.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.acme.client.NessusClient;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.math.BigDecimal;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class NessusApiReportBuilderTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    /** Forma real de GET /scans/{id}/hosts/{host}/plugins/{plugin} en Nessus Essentials 10.x (recortada). */
    private static final String REDIS_PLUGIN = """
            {"outputs":[{"ports":{"6379 / tcp / redis_server":[{"hostname":"136.112.122.162"}]},
                         "severity":3,"plugin_output":"An unauthenticated INFO request returned redis_version:4.0.14"}],
             "info":{"plugindescription":{"severity":4,"pluginname":"Redis Server Unprotected by Password Authentication",
               "pluginattributes":{"synopsis":"A Redis server is not protected by password authentication.",
                 "description":"The Redis server running on the remote host is not protected by password authentication.",
                 "risk_information":{"risk_factor":"High","cvss_base_score":"7.5","cvss3_base_score":"9.8"},
                 "plugin_name":"Redis Server Unprotected by Password Authentication",
                 "see_also":["https://redis.io/commands/auth"],
                 "plugin_information":{"plugin_id":100634},
                 "solution":"Enable the 'requirepass' directive in the redis.conf configuration file."},
               "pluginid":"100634"}}}""";

    private static final String MYSQL_PLUGIN = """
            {"outputs":[{"ports":{"3306 / tcp / mysql":[{}],"33060 / tcp / mysqlx":[{}]},"plugin_output":"Version 5.7.20"}],
             "info":{"plugindescription":{"pluginid":"101234","pluginname":"MySQL 5.7.x < 5.7.21",
               "pluginattributes":{"plugin_name":"MySQL 5.7.x < 5.7.21","solution":"Upgrade MySQL.",
                 "risk_information":{"cvss3_base_score":"6.5"},
                 "ref_information":{"ref":[
                   {"name":"cve","values":{"value":["CVE-2018-2562","CVE-2018-2622"]}},
                   {"name":"bid","values":{"value":["102681"]}}]}}}}}""";

    @Test
    void pluginDetailsBecomeNessusCsvRowsTheParserUnderstands() throws Exception {
        List<List<String>> rows = new java.util.ArrayList<>();
        rows.addAll(NessusApiReportBuilder.rows("136.112.122.162", 4, null, JSON.readTree(REDIS_PLUGIN)));
        rows.addAll(NessusApiReportBuilder.rows("136.112.122.162", 2, null, JSON.readTree(MYSQL_PLUGIN)));
        String csv = NessusApiReportBuilder.toCsv(rows);

        NessusParserService parser = new NessusParserService();
        parser.minRisk = NessusFinding.Risk.MEDIUM;
        List<NessusFinding> findings = parser.parse(new ByteArrayInputStream(csv.getBytes()));

        assertEquals(3, findings.size(), "Redis + MySQL en dos puertos");
        NessusFinding redis = findings.get(0);
        assertEquals("100634", redis.pluginId);
        assertEquals("136.112.122.162", redis.hostIp);
        assertEquals(6379, redis.port);
        assertEquals("tcp", redis.protocol);
        assertEquals(NessusFinding.Risk.CRITICAL, redis.riskLevel, "la severidad del host manda, como en el CSV");
        assertEquals(new BigDecimal("9.8"), redis.cvssScore);
        assertTrue(redis.pluginOutput.contains("redis_version:4.0.14"));
        assertTrue(redis.seeAlso.contains("https://redis.io/commands/auth"));

        NessusFinding mysql = findings.get(1);
        assertEquals(3306, mysql.port);
        assertEquals(NessusFinding.Risk.MEDIUM, mysql.riskLevel);
        assertTrue(mysql.cveIds.containsAll(List.of("CVE-2018-2562", "CVE-2018-2622")));
        assertFalse(mysql.cveIds.contains("102681"));
        assertEquals(33060, findings.get(2).port);
    }

    @Test
    void onlyPluginsAtOrAboveTheMinimumRiskAreFetched() throws Exception {
        NessusClient nessus = mock(NessusClient.class);
        NessusApiReportBuilder builder = new NessusApiReportBuilder();
        builder.nessus = nessus;
        builder.minRisk = NessusFinding.Risk.MEDIUM;

        when(nessus.scanDetails(16L, 17L)).thenReturn(JSON.readTree(
                "{\"hosts\":[{\"host_id\":2,\"hostname\":\"136.112.122.162\"}]}"));
        when(nessus.hostDetails(16L, 2L, 17L)).thenReturn(JSON.readTree("""
                {"info":{"host-ip":"136.112.122.162"},"vulnerabilities":[
                  {"plugin_id":100634,"severity":4,"plugin_name":"Redis"},
                  {"plugin_id":10287,"severity":0,"plugin_name":"Traceroute Information"}]}"""));
        JsonNode redis = JSON.readTree(REDIS_PLUGIN);
        when(nessus.pluginDetails(16L, 2L, 100634L, 17L)).thenReturn(redis);

        String csv = new String(builder.buildCsv(16L, 17L));

        assertTrue(csv.startsWith("Plugin ID,CVE,"));
        assertTrue(csv.contains("100634"));
        verify(nessus, never()).pluginDetails(anyLong(), anyLong(), eq(10287L), any());
    }
}
