package org.acme.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.acme.client.SlackNotifierClient.PostMessageRequest;
import org.acme.client.SlackNotifierClient.PostMessageResponse;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Contrato JSON externo; el transporte HTTP se verifica con Quarkus y un servidor local. */
class SlackNotifierClientTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void outgoingJsonUsesSlackFieldNamesAndBooleanValues() throws Exception {
        var message = new PostMessageRequest("CTEST", "Recomendación: habilitar autenticación.",
                true, false, false, "none", false);

        JsonNode json = mapper.readTree(mapper.writeValueAsBytes(message));

        assertEquals(7, json.size());
        assertEquals("CTEST", json.get("channel").textValue());
        assertEquals("Recomendación: habilitar autenticación.", json.get("text").textValue());
        assertTrue(json.get("mrkdwn").isBoolean());
        assertTrue(json.get("mrkdwn").booleanValue());
        assertTrue(json.get("unfurl_links").isBoolean());
        assertFalse(json.get("unfurl_links").booleanValue());
        assertFalse(json.get("unfurl_media").booleanValue());
        assertFalse(json.get("link_names").booleanValue());
        assertEquals("none", json.get("parse").textValue());
        assertFalse(json.has("unfurlLinks"));
        assertFalse(json.has("token"));
        assertFalse(json.has("authorization"));
    }

    @Test
    void readsSlackConfirmationWithUnknownFieldsAndRetainsLogicalErrors() throws Exception {
        PostMessageResponse delivered = mapper.readValue("""
                {"ok":true,"channel":"CTEST","ts":"123.456",
                 "message":{"text":"Alerta"},"response_metadata":{"warnings":[]}}
                """, PostMessageResponse.class);
        PostMessageResponse rejected = mapper.readValue("""
                {"ok":false,"error":"missing_scope","needed":"chat:write","provided":""}
                """, PostMessageResponse.class);

        assertTrue(delivered.ok());
        assertEquals("CTEST", delivered.channel());
        assertEquals("123.456", delivered.ts());
        assertFalse(rejected.ok());
        assertEquals("missing_scope", rejected.error());
        assertNull(rejected.channel());
        assertNull(rejected.ts());
    }
}
