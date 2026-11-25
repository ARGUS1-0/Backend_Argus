-- Migración: endpoints de escritura del SOC (PATCH /api/v1/vulnerabilities/{id}/status).
--
-- 1) alert_audits.action_taken agrega el valor STATUS_CHANGED. Hibernate (schema-management=update) NO modifica
--    columnas ENUM existentes, así que sin esto cualquier cambio de estado que no sea falso positivo falla.
-- 2) reviewed_at y users.created_at ahora los asigna la aplicación; se rellenan las filas viejas que quedaron NULL.
--
-- Las columnas nuevas (alert_audits.previous_value/new_value y vulnerabilities.ia_*) las agrega Hibernate al arrancar.
-- En bases nuevas no hace falta correr nada. Correrla con el backend detenido:
--
--   docker exec -i argus-mysql mysql -uargus -pargus_local argus_db < docs/migrations/2026-11-17_alert_audits_status_changed.sql

ALTER TABLE alert_audits
    MODIFY action_taken ENUM('MARKED_AS_FALSE_POSITIVE', 'ESCALATED_TO_JIRA', 'SEVERITY_CHANGED', 'STATUS_CHANGED') NOT NULL;

UPDATE alert_audits SET reviewed_at = UTC_TIMESTAMP(6) WHERE reviewed_at IS NULL;
UPDATE users SET created_at = UTC_TIMESTAMP(6) WHERE created_at IS NULL;
