package org.acme.agent;

/** Fallo del agente con el código HTTP que debe ver quien lo pidió desde la API. */
public class AgentException extends RuntimeException {
    public enum Kind {
        /** Sin ANTHROPIC_API_KEY: 503. */
        UNAVAILABLE(503),
        /** Ya hay un análisis en curso para ese hallazgo: 409. */
        BUSY(409),
        /** Claude o una herramienta fallaron, o el agente no entregó submit_analysis: 502. */
        FAILED(502);

        public final int status;

        Kind(int status) {
            this.status = status;
        }
    }

    private final Kind kind;

    public AgentException(Kind kind, String message) {
        super(message);
        this.kind = kind;
    }

    public AgentException(Kind kind, String message, Throwable cause) {
        super(message, cause);
        this.kind = kind;
    }

    public Kind kind() {
        return kind;
    }
}
