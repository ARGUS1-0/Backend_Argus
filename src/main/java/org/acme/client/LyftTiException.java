package org.acme.client;

/**
 * Error al hablar con la API de inteligencia de amenazas de Lyft. {@link Kind#status} es el código que devuelve
 * <em>nuestra</em> API: un 401 de Lyft se responde como 503, porque un 401 propio haría que el dashboard pidiera
 * volver a iniciar sesión.
 */
public class LyftTiException extends RuntimeException {
    public enum Kind {
        /** Falta LYFT_TI_API_URL o LYFT_TI_API_KEY. */
        NOT_CONFIGURED(503),
        /** La API respondió 401: la llave falta o está mal. No se reintenta hasta reiniciar el backend. */
        KEY_REJECTED(503),
        /** 400 o 414: parámetro inválido. */
        BAD_REQUEST(400),
        /** 404: ruta desconocida o CVE sin registro en NVD. */
        NOT_FOUND(404),
        /** 429 de Lyft, o nuestro propio límite de consultas en vivo. */
        RATE_LIMITED(429),
        /** 502 u otro código inesperado. */
        UPSTREAM(502),
        /** 503 de Lyft (búsquedas en vivo saturadas o archivo de datos faltante). */
        UNAVAILABLE(503),
        /** Timeout o no se pudo conectar (Tailscale, servicio caído). */
        UNREACHABLE(503);

        public final int status;

        Kind(int status) {
            this.status = status;
        }
    }

    private final Kind kind;
    private final int upstreamStatus;

    public LyftTiException(Kind kind, int upstreamStatus, String message) {
        super(message);
        this.kind = kind;
        this.upstreamStatus = upstreamStatus;
    }

    public LyftTiException(Kind kind, String message) {
        this(kind, 0, message);
    }

    public Kind kind() {
        return kind;
    }

    /** Código HTTP que respondió Lyft (0 si no hubo respuesta). */
    public int upstreamStatus() {
        return upstreamStatus;
    }
}
