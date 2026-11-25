package org.acme.messaging;

/** El mensaje nunca va a poder procesarse (firma, versión o formato inválidos): va directo a la DLQ, sin reintentos. */
public class InvalidEventException extends RuntimeException {
    public InvalidEventException(String message) {
        super(message);
    }

    public InvalidEventException(String message, Throwable cause) {
        super(message, cause);
    }
}
