package org.acme.rest;

import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.acme.agent.AgentException;
import org.acme.client.LyftTiException;
import org.acme.service.FeedException;
import org.acme.service.InvalidRequestException;
import org.acme.service.ScanException;
import org.jboss.resteasy.reactive.server.ServerExceptionMapper;

import java.util.Map;

/** Errores de la API siempre como {@code {"error": "..."}}, igual que FirebaseAuthFilter y el ingest. */
public class ApiExceptionMappers {

    @ServerExceptionMapper
    public Response invalidRequest(InvalidRequestException ex) {
        return error(Response.Status.BAD_REQUEST, ex.getMessage());
    }

    @ServerExceptionMapper
    public Response agent(AgentException ex) {
        return error(Response.Status.fromStatusCode(ex.kind().status), ex.getMessage());
    }

    @ServerExceptionMapper
    public Response scan(ScanException ex) {
        return error(Response.Status.fromStatusCode(ex.status()), ex.getMessage());
    }

    @ServerExceptionMapper
    public Response feed(FeedException ex) {
        return error(Response.Status.fromStatusCode(ex.status()), ex.getMessage());
    }

    @ServerExceptionMapper
    public Response lyftTi(LyftTiException ex) {
        Response response = error(Response.Status.fromStatusCode(ex.kind().status), ex.getMessage());
        if (ex.kind() == LyftTiException.Kind.RATE_LIMITED) {
            return Response.fromResponse(response).header("Retry-After", "60").build();
        }
        return response;
    }

    @ServerExceptionMapper
    public Response notFound(NotFoundException ex) {
        return error(Response.Status.NOT_FOUND, ex.getMessage());
    }

    private static Response error(Response.Status status, String message) {
        return Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .entity(Map.of("error", message == null ? status.getReasonPhrase() : message))
                .build();
    }
}
