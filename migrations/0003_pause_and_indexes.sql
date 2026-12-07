ALTER TABLE mandates ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_audit_reason ON audit(reason, ts);
CREATE INDEX idx_approvals_status ON approvals(status, created_at);
