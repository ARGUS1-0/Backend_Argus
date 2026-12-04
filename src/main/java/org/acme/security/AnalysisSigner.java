package org.acme.security;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.acme.domain.entity.Vulnerability;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

/** Signs a versioned analysis receipt with the backend's own key. */
@ApplicationScoped
public class AnalysisSigner {
    private final ObjectMapper mapper;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final String keyId;

    @Inject
    public AnalysisSigner(ObjectMapper mapper,
            @ConfigProperty(name = "argus.crypto.signing-key-file") Optional<String> privatePath,
            @ConfigProperty(name = "argus.crypto.signing-public-key-file") Optional<String> publicPath) {
        this(mapper, privatePath.filter(p -> !p.isBlank()).map(AnalysisSigner::readPrivate).orElse(null),
                publicPath.filter(p -> !p.isBlank()).map(AnalysisSigner::readPublic).orElse(null));
    }

    AnalysisSigner(ObjectMapper mapper, PrivateKey privateKey, PublicKey publicKey) {
        this.mapper = mapper;
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        if ((privateKey == null) != (publicKey == null)) {
            throw new IllegalStateException("Both analysis signing key files must be configured");
        }
        try {
            keyId = publicKey == null ? null : HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded()));
            if (privateKey != null && !verifyBytes(new byte[0], signBytes(new byte[0]))) {
                throw new IllegalStateException("The analysis signing keys do not match");
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot initialize analysis signing", e);
        }
    }

    public String sign(Vulnerability analysis) {
        if (privateKey == null) return null;
        try {
            return "ecdsa-sha256-v1." + keyId + "." + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(signBytes(payload(analysis)));
        } catch (GeneralSecurityException | JsonProcessingException e) {
            throw new IllegalStateException("Cannot sign the analysis receipt", e);
        }
    }

    public boolean verify(Vulnerability analysis) {
        if (publicKey == null || analysis.iaEvidenceSignature == null || analysis.id == null
                || analysis.iaSeverityLabel == null || analysis.iaAction == null || analysis.iaAnalyzedAt == null) {
            return false;
        }
        String prefix = "ecdsa-sha256-v1." + keyId + ".";
        if (!analysis.iaEvidenceSignature.startsWith(prefix)) return false;
        try {
            return verifyBytes(payload(analysis),
                    Base64.getUrlDecoder().decode(analysis.iaEvidenceSignature.substring(prefix.length())));
        } catch (GeneralSecurityException | JsonProcessingException | IllegalArgumentException e) {
            return false;
        }
    }

    private byte[] payload(Vulnerability a) throws JsonProcessingException {
        return mapper.writeValueAsBytes(new Object[] {"argus-analysis-v1", a.id, a.iaSeverityLabel.name(),
                a.iaAction.name(), a.iaJustification, a.iaRecommendation, a.iaSlackTarget,
                a.iaAnalyzedAt.toString()});
    }

    private byte[] signBytes(byte[] payload) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(privateKey);
        signer.update(payload);
        return signer.sign();
    }

    private boolean verifyBytes(byte[] payload, byte[] signature) throws GeneralSecurityException {
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey);
        verifier.update(payload);
        return verifier.verify(signature);
    }

    private static PrivateKey readPrivate(String file) {
        try {
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(file))));
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Cannot load the analysis signing private key", e);
        }
    }

    private static PublicKey readPublic(String file) {
        try {
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(Path.of(file))));
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Cannot load the analysis signing public key", e);
        }
    }
}
