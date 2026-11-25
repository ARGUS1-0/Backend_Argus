package org.acme.rest;

import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import org.acme.domain.entity.User;
import org.acme.rest.dto.CurrentUserResponse;
import org.acme.security.CurrentUser;
import org.acme.security.TokenVerifier;
import org.acme.service.UserDirectory;
import org.eclipse.microprofile.openapi.annotations.Operation;

/** Quién soy según el backend. Sirve al frontend para comprobar que el token y CORS funcionan. */
@Path("/api/v1/me")
@Produces(MediaType.APPLICATION_JSON)
public class MeResource {

    @Inject
    CurrentUser currentUser;

    @Inject
    UserDirectory users;

    @GET
    @Operation(summary = "Authenticated user (Firebase token) and its Argus role")
    public CurrentUserResponse me() {
        TokenVerifier.AuthenticatedUser user = currentUser.get();
        if (currentUser.isAgent()) return new CurrentUserResponse(user.uid(), user.email(), user.name(), "AGENT");
        String role = users.find(user.uid()).map(u -> u.role).orElse(User.Role.SOC_ANALYST).name();
        return new CurrentUserResponse(user.uid(), user.email(), user.name(), role);
    }
}
