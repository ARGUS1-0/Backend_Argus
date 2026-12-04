-- Apply once before deploying with schema management set to validate or none.
ALTER TABLE vulnerabilities ADD COLUMN ia_evidence_signature VARCHAR(255) NULL;
