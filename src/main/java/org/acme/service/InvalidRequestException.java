package org.acme.service;

/** Datos de entrada inválidos para una regla de negocio: la API responde 400 con {@code {"error": ...}}. */
public class InvalidRequestException extends RuntimeException {
    public InvalidRequestException(String message) {
        super(message);
    }
}
