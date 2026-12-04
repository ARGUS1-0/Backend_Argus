package org.acme.security;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Optional;

/** Protects selected text columns while retaining read compatibility with existing plaintext rows. */
@ApplicationScoped
@Converter
public class FieldEncryption implements AttributeConverter<String, String> {
    private static final String PREFIX = "argus-gcm-v1:";
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    @Inject
    public FieldEncryption(@ConfigProperty(name = "argus.crypto.field-key-file") Optional<String> file) {
        this(file.filter(value -> !value.isBlank()).map(FieldEncryption::readKey).orElse(null));
    }

    FieldEncryption(byte[] keyBytes) {
        if (keyBytes != null && keyBytes.length != 32) {
            throw new IllegalStateException("The field encryption key must contain exactly 32 bytes");
        }
        key = keyBytes == null ? null : new SecretKeySpec(keyBytes, "AES");
    }

    private static byte[] readKey(String file) {
        try {
            return Base64.getDecoder().decode(Files.readString(Path.of(file)).trim());
        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalStateException("Cannot read the Base64 field encryption key", e);
        }
    }

    @Override
    public String convertToDatabaseColumn(String value) {
        if (value == null || key == null) return value;
        byte[] nonce = new byte[NONCE_BYTES];
        random.nextBytes(nonce);
        try {
            byte[] ciphertext = cipher(Cipher.ENCRYPT_MODE, nonce).doFinal(value.getBytes(StandardCharsets.UTF_8));
            byte[] encoded = ByteBuffer.allocate(nonce.length + ciphertext.length).put(nonce).put(ciphertext).array();
            return PREFIX + Base64.getEncoder().encodeToString(encoded);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot encrypt the analysis field", e);
        }
    }

    @Override
    public String convertToEntityAttribute(String value) {
        if (value == null || !value.startsWith(PREFIX)) return value;
        if (key == null) throw new IllegalStateException("A field encryption key is required to read this analysis");
        try {
            ByteBuffer data = ByteBuffer.wrap(Base64.getDecoder().decode(value.substring(PREFIX.length())));
            if (data.remaining() < NONCE_BYTES + TAG_BITS / 8) {
                throw new IllegalArgumentException("Invalid encrypted field length");
            }
            byte[] nonce = new byte[NONCE_BYTES];
            data.get(nonce);
            byte[] ciphertext = new byte[data.remaining()];
            data.get(ciphertext);
            return new String(cipher(Cipher.DECRYPT_MODE, nonce).doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("Encrypted analysis field failed authentication", e);
        }
    }

    private Cipher cipher(int mode, byte[] nonce) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, nonce));
        cipher.updateAAD(PREFIX.getBytes(StandardCharsets.US_ASCII));
        return cipher;
    }
}
