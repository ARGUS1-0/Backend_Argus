package org.acme.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.acme.domain.entity.Vulnerability;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class CryptoControlsTest {
    @TempDir
    Path tempDir;

    @Test
    void fieldCipherUsesFreshNoncesAndRejectsChanges() {
        FieldEncryption protection = new FieldEncryption(new byte[32]);
        String first = protection.convertToDatabaseColumn("Texto del análisis");
        String second = protection.convertToDatabaseColumn("Texto del análisis");
        assertNotEquals(first, second);
        assertFalse(first.contains("Texto"));
        assertEquals("Texto del análisis", protection.convertToEntityAttribute(first));
        assertEquals("texto anterior", protection.convertToEntityAttribute("texto anterior"));
        assertThrows(IllegalStateException.class, () -> new FieldEncryption((byte[]) null)
                .convertToEntityAttribute(first));

        int delimiter = first.indexOf(':') + 1;
        byte[] payload = Base64.getDecoder().decode(first.substring(delimiter));
        payload[payload.length - 1] ^= 1;
        String modified = first.substring(0, delimiter) + Base64.getEncoder().encodeToString(payload);
        assertThrows(IllegalStateException.class, () -> protection.convertToEntityAttribute(modified));
    }

    @Test
    void receiptBindsTheFindingAndTheAnalysis() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var pair = generator.generateKeyPair();
        AnalysisSigner signer = new AnalysisSigner(new ObjectMapper(), pair.getPrivate(), pair.getPublic());
        Vulnerability result = new Vulnerability();
        result.id = "finding-1";
        result.iaSeverityLabel = Vulnerability.Severity.HIGH;
        result.iaAction = Vulnerability.AgentAction.PATCH;
        result.iaJustification = "Control confirmado por el analista";
        result.iaAnalyzedAt = Instant.parse("2026-12-03T00:00:00Z");
        result.iaEvidenceSignature = signer.sign(result);
        assertTrue(signer.verify(result));
        result.iaJustification = "Resultado modificado";
        assertFalse(signer.verify(result));
    }

    @Test
    void sha256MatchesKnownBytesAndRejectsDifferentBytes() throws Exception {
        Path report = tempDir.resolve("report.csv");
        Files.writeString(report, "abc");
        byte[] digest = ReportDigest.sha256(report);
        String sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assertEquals(sha256, HexFormat.of().formatHex(digest));
        assertTrue(ReportDigest.matches(digest, sha256));
        assertFalse(ReportDigest.matches(digest, "not a digest"));
        Files.writeString(report, "abd");
        assertFalse(ReportDigest.matches(ReportDigest.sha256(report), sha256));
    }
}
