BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS workspace (
  id INTEGER PRIMARY KEY CHECK (id=1), name TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('fixture','live'))
);
CREATE TABLE IF NOT EXISTS members (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','analyst','reviewer')),
  active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS invites (
  id TEXT PRIMARY KEY, secret TEXT UNIQUE NOT NULL, role TEXT NOT NULL, expires INTEGER NOT NULL,
  redeemed TEXT REFERENCES members(id), revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
  secret TEXT PRIMARY KEY, member TEXT NOT NULL REFERENCES members(id),
  scope TEXT NOT NULL CHECK(scope IN ('human','agent')), expires INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0, parent TEXT REFERENCES sessions(secret)
);
CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, label TEXT NOT NULL, active INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS cap_new_endpoint BEFORE INSERT ON endpoints
WHEN NEW.active=1 AND (SELECT count(*) FROM endpoints WHERE active=1)>=4
BEGIN SELECT RAISE(ABORT,'endpoint_limit'); END;
CREATE TRIGGER IF NOT EXISTS cap_restored_endpoint BEFORE UPDATE OF active ON endpoints
WHEN OLD.active=0 AND NEW.active=1 AND (SELECT count(*) FROM endpoints WHERE active=1)>=4
BEGIN SELECT RAISE(ABORT,'endpoint_limit'); END;
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY, endpoint TEXT NOT NULL REFERENCES endpoints(id), group_key TEXT,
  first TEXT NOT NULL, last TEXT NOT NULL, level INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'NEW',
  version INTEGER NOT NULL DEFAULT 1, evidence_version INTEGER NOT NULL DEFAULT 1,
  owner TEXT REFERENCES members(id), snapshot INTEGER
);
CREATE INDEX IF NOT EXISTS grouped_cases ON cases(endpoint,group_key,last);
CREATE INDEX IF NOT EXISTS recent_cases ON cases(endpoint,status,level,last);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), dataset TEXT NOT NULL, document TEXT NOT NULL,
  at TEXT NOT NULL, kind TEXT NOT NULL, fields TEXT NOT NULL, UNIQUE(case_id,dataset,document)
);
CREATE UNIQUE INDEX IF NOT EXISTS detected_source ON evidence(dataset,document)
WHERE kind='correlated detection';
CREATE INDEX IF NOT EXISTS case_evidence ON evidence(case_id, at, id);
CREATE TABLE IF NOT EXISTS drafts (
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), author TEXT NOT NULL REFERENCES members(id),
  body TEXT NOT NULL, evidence_version INTEGER NOT NULL, saved TEXT NOT NULL, submitted TEXT
);
CREATE INDEX IF NOT EXISTS case_drafts ON drafts(case_id,id);
CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY, draft INTEGER NOT NULL REFERENCES drafts(id), reviewer TEXT NOT NULL REFERENCES members(id),
  decision TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS comments (
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), author TEXT NOT NULL REFERENCES members(id),
  body TEXT NOT NULL, at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS case_comments ON comments(case_id,id);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY, actor TEXT REFERENCES members(id), action TEXT NOT NULL, target TEXT, at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS target_audit ON audit(target,seq);
CREATE TABLE IF NOT EXISTS monitor (
  id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL, success TEXT, window_start TEXT, window_end TEXT,
  next_sort TEXT, warning TEXT, scan_epoch INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO monitor(id,state) VALUES (1,'not_checked');
PRAGMA user_version=1;
COMMIT;
