-- Migración: alinear la tabla vulnerabilities con el dashboard (frontend).
--
-- 1) El estado MITIGATED pasa a llamarse RESOLVED (el frontend usa "resolved").
--    Hibernate (schema-management=update) NO modifica columnas ENUM existentes, por eso hace falta este script.
-- 2) created_at no tenía DEFAULT y quedaba NULL; ahora lo asigna la aplicación. Se rellenan las filas viejas.
--
-- Las columnas nuevas (scanner_risk, technology, solution) las agrega Hibernate solo al arrancar.
-- En bases nuevas no hace falta correr nada.
--
--   docker exec -i argus-mysql mysql -uargus -pargus_local argus_db < docs/migrations/2026-11-12_vulnerabilities_dashboard.sql

ALTER TABLE vulnerabilities
    MODIFY status ENUM('OPEN', 'IN_PROGRESS', 'MITIGATED', 'RESOLVED', 'FALSE_POSITIVE') NOT NULL;

UPDATE vulnerabilities SET status = 'RESOLVED' WHERE status = 'MITIGATED';

ALTER TABLE vulnerabilities
    MODIFY status ENUM('OPEN', 'IN_PROGRESS', 'RESOLVED', 'FALSE_POSITIVE') NOT NULL;

UPDATE vulnerabilities SET created_at = COALESCE(last_seen_at, UTC_TIMESTAMP(6)) WHERE created_at IS NULL;
