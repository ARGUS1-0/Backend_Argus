package org.acme.security;

import com.google.auth.oauth2.GoogleCredentials;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseAuthException;
import com.google.firebase.auth.FirebaseToken;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

/**
 * Verifica ID tokens de Firebase Authentication con el Admin SDK (firma, expiración, audiencia = proyecto).
 *
 * <p>Credenciales: el JSON de la cuenta de servicio en {@code FIREBASE_SERVICE_ACCOUNT_LOCATION}; si no está,
 * las Application Default Credentials (Cloud Run). Si no hay ninguna, los endpoints responden 503.
 */
@ApplicationScoped
public class FirebaseTokenVerifier implements TokenVerifier {
    private static final Logger LOG = Logger.getLogger(FirebaseTokenVerifier.class);
    private static final String APP_NAME = "argus-backend";

    @ConfigProperty(name = "firebase.credentials.path")
    Optional<String> credentialsPath;

    @ConfigProperty(name = "firebase.project-id")
    Optional<String> projectId;

    @ConfigProperty(name = "argus.auth.enabled", defaultValue = "true")
    boolean authEnabled;

    private volatile FirebaseAuth auth;

    /** Inicializa al arrancar para que un error de credenciales se vea en el log de inmediato. */
    void onStart(@Observes StartupEvent event) {
        if (!authEnabled) {
            LOG.warn("argus.auth.enabled=false: /api/* is NOT protected. Never use this outside local tests.");
            return;
        }
        try {
            firebaseAuth();
            LOG.info("Firebase token verification ready");
        } catch (VerifierUnavailableException ex) {
            LOG.errorf("Firebase is not configured, /api/* will answer 503: %s", ex.getMessage());
        }
    }

    @Override
    public AuthenticatedUser verify(String idToken) throws InvalidTokenException, VerifierUnavailableException {
        try {
            FirebaseToken token = firebaseAuth().verifyIdToken(idToken);
            return new AuthenticatedUser(token.getUid(), token.getEmail(), token.getName());
        } catch (FirebaseAuthException | IllegalArgumentException ex) {
            throw new InvalidTokenException("Invalid Firebase ID token", ex);
        }
    }

    private FirebaseAuth firebaseAuth() throws VerifierUnavailableException {
        FirebaseAuth current = auth;
        if (current != null) return current;
        synchronized (this) {
            if (auth == null) auth = FirebaseAuth.getInstance(initApp());
            return auth;
        }
    }

    private FirebaseApp initApp() throws VerifierUnavailableException {
        for (FirebaseApp app : FirebaseApp.getApps()) {
            if (APP_NAME.equals(app.getName())) return app;
        }
        try {
            FirebaseOptions.Builder options = FirebaseOptions.builder().setCredentials(credentials());
            projectId.filter(id -> !id.isBlank()).ifPresent(options::setProjectId);
            return FirebaseApp.initializeApp(options.build(), APP_NAME);
        } catch (IOException | IllegalStateException ex) {
            throw new VerifierUnavailableException(ex.getMessage(), ex);
        }
    }

    private GoogleCredentials credentials() throws IOException {
        Optional<String> path = credentialsPath.filter(p -> !p.isBlank());
        if (path.isPresent()) {
            Path file = Path.of(path.get());
            if (!Files.isRegularFile(file)) {
                throw new IOException("FIREBASE_SERVICE_ACCOUNT_LOCATION points to a missing file: " + file);
            }
            try (InputStream in = Files.newInputStream(file)) {
                return GoogleCredentials.fromStream(in);
            }
        }
        return GoogleCredentials.getApplicationDefault();
    }
}
