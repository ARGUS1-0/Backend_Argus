package org.acme.messaging;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class EventSignerTest {
    private final EventSigner signer = new EventSigner(NessusKafkaProducerTest.KEY);
    private final byte[] payload = "{\"event_id\":\"1\"}".getBytes(StandardCharsets.UTF_8);

    @Test
    void signsWithHmacSha3_256AsLowercaseHex() {
        String signature = signer.sign(payload);
        assertEquals(64, signature.length());
        assertTrue(signature.matches("[0-9a-f]{64}"));
        assertEquals(signature, signer.sign(payload), "deterministic");
    }

    /**
     * Vector de una implementación independiente, para asegurar que otros consumidores (agente en Python) verifican igual:
     * {@code printf 'argus' | openssl dgst -sha3-256 -hmac 0123456789abcdef0123456789abcdef}
     * (equivale a {@code hmac.new(key, msg, hashlib.sha3_256).hexdigest()} en Python).
     */
    @Test
    void matchesOpenSslHmacSha3Vector() {
        EventSigner reference = new EventSigner("0123456789abcdef0123456789abcdef");
        assertEquals("8e4ec5b69587b3a7b64cbbb15f9cd57b3411e729193b1a3bcc0dbd67398d7910",
                reference.sign("argus".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void verifiesOwnSignatureAndRejectsTampering() {
        String signature = signer.sign(payload);
        assertTrue(signer.verify(payload, signature));
        assertTrue(signer.verify(payload, signature.toUpperCase()), "hex case-insensitive");

        byte[] tampered = "{\"event_id\":\"2\"}".getBytes(StandardCharsets.UTF_8);
        assertFalse(signer.verify(tampered, signature));
        assertFalse(new EventSigner("another-key-another-key-another-key").verify(payload, signature));
    }

    @Test
    void rejectsMissingOrMalformedSignature() {
        assertFalse(signer.verify(payload, null));
        assertFalse(signer.verify(payload, "not-hex"));
        assertFalse(signer.verify(payload, "abcd"));
        assertFalse(signer.verify(null, signer.sign(payload)));
    }

    @Test
    void requiresAtLeast32ByteKey() {
        assertThrows(IllegalStateException.class, () -> new EventSigner(null));
        assertThrows(IllegalStateException.class, () -> new EventSigner("short"));
    }
}
