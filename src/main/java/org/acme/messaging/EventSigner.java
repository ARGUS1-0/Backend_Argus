package org.acme.messaging;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * Firma y verifica los payloads STIX que viajan por Kafka con HMAC-SHA3-256.
 *
 * <p>La firma se calcula sobre los bytes exactos del value del registro, así que productor y consumidores
 * no dependen de cómo se serialice el JSON. La llave sale de {@code ARGUS_HMAC_KEY} (nunca del repo).
 */
@ApplicationScoped
public class EventSigner {
    /** Nombre JCA (disponible en el JDK desde la versión 16). */
    static final String JCA_ALGORITHM = "HmacSHA3-256";
    /** Valor del header {@link KafkaTopics#HEADER_SIGNATURE_ALG}. */
    public static final String ALGORITHM = "hmac-sha3-256";
    static final int MIN_KEY_BYTES = 32;

    private final SecretKeySpec key;

    @Inject
    public EventSigner(@ConfigProperty(name = "argus.kafka.hmac-key") String secret) {
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < MIN_KEY_BYTES) {
            throw new IllegalStateException(
                    "argus.kafka.hmac-key (ARGUS_HMAC_KEY) must be at least " + MIN_KEY_BYTES + " bytes");
        }
        this.key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), JCA_ALGORITHM);
    }

    /** @return la firma en hexadecimal (64 caracteres). */
    public String sign(byte[] payload) {
        return HexFormat.of().formatHex(mac(payload));
    }

    /** Comparación en tiempo constante; devuelve false si la firma falta o no es hexadecimal. */
    public boolean verify(byte[] payload, String signatureHex) {
        if (payload == null || signatureHex == null) return false;
        byte[] expected;
        try {
            expected = HexFormat.of().parseHex(signatureHex.trim());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        return MessageDigest.isEqual(mac(payload), expected);
    }

    private byte[] mac(byte[] payload) {
        try {
            // Mac no es thread-safe: una instancia por llamada.
            Mac mac = Mac.getInstance(JCA_ALGORITHM);
            mac.init(key);
            return mac.doFinal(payload);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA3-256 is not available in this JVM", ex);
        }
    }
}
