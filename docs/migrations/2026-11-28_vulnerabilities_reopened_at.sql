-- Cierre automático por re-escaneo, reaviso de regresiones y fecha de resolución en el dashboard.
-- Con DB_SCHEMA_STRATEGY=update (por defecto) Hibernate agrega las columnas solo. Este script es para bases
-- administradas a mano o con DB_SCHEMA_STRATEGY=none.
ALTER TABLE vulnerabilities ADD COLUMN reopened_at DATETIME(6) NULL;
ALTER TABLE vulnerabilities ADD COLUMN resolved_at DATETIME(6) NULL;

-- Hallazgos que ya estaban resueltos: la fecha sale de la última entrada "→ resolved" de la bitácora.
UPDATE vulnerabilities v
JOIN (SELECT vulnerability_id, MAX(reviewed_at) AS at
      FROM alert_audits WHERE new_value = 'resolved' GROUP BY vulnerability_id) a
  ON a.vulnerability_id = v.id
SET v.resolved_at = a.at
WHERE v.status = 'RESOLVED' AND v.resolved_at IS NULL;
