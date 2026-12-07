CREATE TABLE mandates (
  id TEXT PRIMARY KEY,
  agent TEXT NOT NULL,
  payload TEXT NOT NULL,
  max_amount INTEGER NOT NULL,
  spent INTEGER NOT NULL DEFAULT 0,
  revoked INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  mandate_id TEXT,
  agent TEXT,
  action TEXT NOT NULL,
  decision TEXT NOT NULL,
  reason TEXT,
  body TEXT NOT NULL,
  prev_hash TEXT NOT NULL UNIQUE,
  hash TEXT NOT NULL,
  sig TEXT NOT NULL,
  ts INTEGER NOT NULL
);

CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  mandate_id TEXT NOT NULL,
  merchant TEXT NOT NULL,
  amount INTEGER NOT NULL,
  note TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL,
  decided_at INTEGER
);
