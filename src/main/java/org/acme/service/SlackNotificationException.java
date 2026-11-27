package org.acme.service;

/** Solo contiene mensajes seguros: nunca el token, cuerpo bruto o excepcion del proveedor. */
public class SlackNotificationException extends RuntimeException {
    private final int statusCode;
    private final String code;
    private final Integer retryAfterSeconds;

    public SlackNotificationException(int statusCode, String code, String message) {
        this(statusCode, code, message, null);
    }

    public SlackNotificationException(int statusCode, String code, String message, Integer retryAfterSeconds) {
        super(message);
        this.statusCode = statusCode;
        this.code = code;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public int statusCode() { return statusCode; }
    public String code() { return code; }
    public Integer retryAfterSeconds() { return retryAfterSeconds; }
}
