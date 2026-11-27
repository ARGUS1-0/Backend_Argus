-- Migración: copia local de la API de inteligencia de amenazas de Lyft (sección "Inteligencia de amenazas").
--
-- ti_decisions   una fila por (CVE, componente del inventario inferido). Llave única (item_id, component_id).
-- ti_components  los 106 componentes del inventario inferido de Lyft.
-- ti_sync_runs   cada descarga (solo cuando feed_built_at cambió), con el /summary y los /articles de esa copia.
--
-- LyftTiSyncService reemplaza ti_decisions y ti_components completas en una sola transacción. Con
-- DB_SCHEMA_STRATEGY=update (el valor por defecto) Hibernate crea estas tablas al arrancar y no hace falta correr
-- nada; este script es para bases administradas a mano. Correrlo con el backend detenido:
--
--   mysql -uargus -p argusdb < docs/migrations/2026-11-25_lyft_threat_intel.sql

CREATE TABLE IF NOT EXISTS ti_decisions (
    id                BIGINT       NOT NULL AUTO_INCREMENT,
    item_id           VARCHAR(32)  NOT NULL,
    component_id      VARCHAR(128) NOT NULL,
    result_type       VARCHAR(16),
    tier              VARCHAR(16),
    tier_label        VARCHAR(64),
    tier_rank         INT          NOT NULL,
    score             DOUBLE,
    kev               BIT          NOT NULL,
    needs_review      BIT          NOT NULL,
    published_date    DATE,
    cvss_v31          DOUBLE,
    epss_percentile   DOUBLE,
    component_name    VARCHAR(255),
    component_vendor  VARCHAR(255),
    component_product VARCHAR(255),
    cwe_ids           VARCHAR(1024),
    predicted_cwe     VARCHAR(32),
    description       TEXT,
    payload           JSON         NOT NULL,
    feed_built_at     VARCHAR(40)  NOT NULL,
    synced_at         DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ux_ti_decisions_item_component UNIQUE (item_id, component_id),
    INDEX ix_ti_decisions_rank (tier_rank, score),
    INDEX ix_ti_decisions_item (item_id),
    INDEX ix_ti_decisions_component (component_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE IF NOT EXISTS ti_components (
    id                   VARCHAR(128) NOT NULL,
    name                 VARCHAR(255),
    vendor               VARCHAR(255),
    product              VARCHAR(255),
    layer                VARCHAR(64),
    criticality          VARCHAR(32),
    exposure             VARCHAR(32),
    patch_responsibility VARCHAR(32),
    evidence             VARCHAR(32),
    status               VARCHAR(32),
    decisions_total      INT          NOT NULL,
    needs_review         INT          NOT NULL,
    payload              JSON         NOT NULL,
    feed_built_at        VARCHAR(40)  NOT NULL,
    synced_at            DATETIME(6)  NOT NULL,
    PRIMARY KEY (id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE IF NOT EXISTS ti_sync_runs (
    id               VARCHAR(36)   NOT NULL,
    status           VARCHAR(16)   NOT NULL,
    requested_by     VARCHAR(255),
    started_at       DATETIME(6)   NOT NULL,
    finished_at      DATETIME(6),
    feed_built_at    VARCHAR(40),
    epss_score_date  VARCHAR(16),
    newest_published VARCHAR(16),
    decisions        INT,
    distinct_cves    INT,
    components       INT,
    articles         INT,
    error            VARCHAR(1000),
    summary_json     JSON,
    articles_json    JSON,
    PRIMARY KEY (id),
    INDEX ix_ti_sync_runs_started (started_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
