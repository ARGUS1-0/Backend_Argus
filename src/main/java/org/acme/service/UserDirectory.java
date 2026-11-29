package org.acme.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import org.acme.domain.entity.User;
import org.acme.security.TokenVerifier;

import java.util.Optional;

/**
 * Tabla {@code users}: la fila de un analista se crea la primera vez que hace una acción auditada, con los datos
 * del token de Firebase. El rol queda en SOC_ANALYST hasta que un administrador lo cambie en la BD.
 */
@ApplicationScoped
public class UserDirectory {
    static final String FALLBACK_EMAIL_DOMAIN = "@users.argus.invalid";

    @Inject
    EntityManager entityManager;

    public Optional<User> find(String uid) {
        return Optional.ofNullable(entityManager.find(User.class, uid));
    }

    @Transactional
    public User ensure(TokenVerifier.AuthenticatedUser principal) {
        User existing = entityManager.find(User.class, principal.uid());
        if (existing != null) return existing;

        User user = new User();
        user.firebaseUid = principal.uid();
        user.email = truncate(emailFor(principal), 255);
        user.fullName = truncate(firstNonBlank(principal.name(), user.email), 150);
        entityManager.persist(user);
        return user;
    }

    /** Autor de los cambios que hace Argus solo (cierre por re-escaneo, reapertura). No es un usuario de Firebase. */
    static final TokenVerifier.AuthenticatedUser SYSTEM =
            new TokenVerifier.AuthenticatedUser("argus-system", "system@argus.invalid", "Argus (automático)");

    /** La fila del usuario de sistema; se crea la primera vez. Debe llamarse dentro de una transacción. */
    public User system() {
        return ensure(SYSTEM);
    }

    /** users.email es UNIQUE y NOT NULL: sin email (o si ya lo usa otro uid) se usa uno sintético. */
    private String emailFor(TokenVerifier.AuthenticatedUser principal) {
        String email = principal.email();
        if (email == null || email.isBlank()) return principal.uid() + FALLBACK_EMAIL_DOMAIN;
        boolean taken = !entityManager.createQuery("select u.firebaseUid from User u where u.email = :email", String.class)
                .setParameter("email", email)
                .getResultList().isEmpty();
        return taken ? principal.uid() + FALLBACK_EMAIL_DOMAIN : email;
    }

    private static String firstNonBlank(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }

    private static String truncate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max);
    }
}
