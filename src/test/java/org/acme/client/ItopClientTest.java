package org.acme.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ItopClientTest {
    private static final Set<String> ALLOWED = Set.of("functionalci", "person");

    @Test
    void assetTemplateOnlyAcceptsRealIpsAndPorts() {
        String template = "SELECT FunctionalCI WHERE description LIKE '%__IP__:__PORT__%'";
        assertEquals("SELECT FunctionalCI WHERE description LIKE '%10.128.0.10:6379%'",
                ItopClient.assetOql(template, "10.128.0.10", 6379));
        assertThrows(ItopClient.ItopException.class,
                () -> ItopClient.assetOql(template, "1' OR 1=1 OR '", 6379));
    }

    @Test
    void onlySelectOnAllowedClasses() {
        assertEquals("Person", ItopClient.validateOql("SELECT Person WHERE id = 12", ALLOWED));
        assertEquals("FunctionalCI", ItopClient.validateOql("  select FunctionalCI", ALLOWED));
        assertThrows(ItopClient.ItopException.class, () -> ItopClient.validateOql("SELECT User", ALLOWED));
        assertThrows(ItopClient.ItopException.class, () -> ItopClient.validateOql("DELETE Person", ALLOWED));
        assertThrows(ItopClient.ItopException.class, () -> ItopClient.validateOql(" ", ALLOWED));
    }

    @Test
    void summarizesAndCapsTheObjects() throws Exception {
        ItopClient client = new ItopClient();
        client.objectMapper = new ObjectMapper();
        StringBuilder objects = new StringBuilder();
        for (int i = 0; i < ItopClient.MAX_OBJECTS + 5; i++) {
            if (i > 0) objects.append(',');
            objects.append("\"FunctionalCI::").append(i).append("\":{\"class\":\"FunctionalCI\",\"key\":\"")
                    .append(i).append("\",\"fields\":{\"name\":\"Redis ").append(i).append("\"}}");
        }
        JsonNode response = client.objectMapper.readTree("{\"code\":0,\"objects\":{" + objects + "}}");

        JsonNode summary = client.summarize(response);

        assertEquals(ItopClient.MAX_OBJECTS + 5, summary.get("count").asInt());
        assertTrue(summary.get("truncated").asBoolean());
        assertEquals(ItopClient.MAX_OBJECTS, summary.get("objects").size());
        assertEquals("Redis 0", summary.get("objects").get(0).path("fields").path("name").asText());
    }
}
