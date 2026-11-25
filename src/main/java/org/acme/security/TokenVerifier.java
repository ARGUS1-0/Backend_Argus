package org.acme.security;

/** Valida el ID token que manda el frontend en {@code Authorization: Bearer <token>}. */
public interface TokenVerifier {

    /** Usuario autenticado (uid de Firebase y claims básicos). */
    record AuthenticatedUser(String uid, String email, String name) {
    }

    /** El token es inválido, expiró o no pertenece a este proyecto: 401. */
    class InvalidTokenException extends Exception {
        public InvalidTokenException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** El backend no tiene credenciales para verificar tokens: 503 (error de configuración, no del usuario). */
    class VerifierUnavailableException extends Exception {
        public VerifierUnavailableException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    AuthenticatedUser verify(String idToken) throws InvalidTokenException, VerifierUnavailableException;
}
