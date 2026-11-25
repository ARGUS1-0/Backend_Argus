package org.acme.security;

import jakarta.enterprise.context.RequestScoped;

/**
 * Quién hace la petición actual. Lo llena {@link FirebaseAuthFilter}; los recursos REST lo inyectan para
 * auditar (p. ej. quién marcó un falso positivo).
 */
@RequestScoped
public class CurrentUser {
    /** Principal del agente de IA cuando se autentica con {@code X-Argus-Agent-Key}. */
    public static final TokenVerifier.AuthenticatedUser AGENT =
            new TokenVerifier.AuthenticatedUser("argus-agent", "argus-agent@service.argus.invalid", "Argus Agent");

    /** Solo con {@code argus.auth.enabled=false} (pruebas locales): no hay token que identifique al usuario. */
    public static final TokenVerifier.AuthenticatedUser LOCAL_DEV =
            new TokenVerifier.AuthenticatedUser("local-dev", "local-dev@argus.invalid", "Local dev (auth disabled)");

    private TokenVerifier.AuthenticatedUser user;

    void set(TokenVerifier.AuthenticatedUser user) {
        this.user = user;
    }

    public TokenVerifier.AuthenticatedUser get() {
        return user == null ? LOCAL_DEV : user;
    }

    public boolean isAgent() {
        return user == AGENT;
    }
}
