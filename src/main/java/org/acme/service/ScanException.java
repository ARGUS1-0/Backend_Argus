package org.acme.service;

/** Error al lanzar un escaneo, con el código HTTP para la API (409 ya hay uno en curso, 503 sin configurar). */
public class ScanException extends RuntimeException {
    private final int status;

    public ScanException(int status, String message) {
        super(message);
        this.status = status;
    }

    public int status() {
        return status;
    }
}
