CREATE INDEX idx_audit_ts ON audit(ts);
CREATE INDEX idx_audit_decision ON audit(decision, action);
CREATE INDEX idx_audit_mandate ON audit(mandate_id, action, decision, ts);
