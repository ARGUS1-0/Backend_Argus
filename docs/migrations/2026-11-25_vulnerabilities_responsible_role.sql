-- Migración: rol responsable de mitigar, decidido por el agente (rol_responsable en submit_analysis).
-- Va en el aviso de Slack de las vulnerabilidades CRÍTICAS. Con DB_SCHEMA_STRATEGY=update Hibernate agrega la
-- columna al arrancar y no hace falta correr nada; este script es para bases administradas a mano.
--
--   mysql -uargus -p argusdb < docs/migrations/2026-11-25_vulnerabilities_responsible_role.sql

ALTER TABLE vulnerabilities ADD COLUMN ia_responsible_role VARCHAR(150) NULL;
