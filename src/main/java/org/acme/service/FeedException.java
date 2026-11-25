package org.acme.service;

/** Error al leer un feed, con el código HTTP para la API (400 URL o contenido inválido, 503 descarga fallida). */
public class FeedException extends RuntimeException {
    private final int status;

    public FeedException(int status, String message) {
        super(message);
        this.status = status;
    }

    public int status() {
        return status;
    }
}
