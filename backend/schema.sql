-- D1 schema for the flare-guard intel backend.
-- Only behaviour patterns are stored. There is deliberately no column for an
-- IP address, a device id, a user name, a path or a file name.

CREATE TABLE IF NOT EXISTS patterns (
  pattern_hash TEXT PRIMARY KEY,          -- sha256 over rule|decoy_kind|chain|tags
  rule         TEXT NOT NULL,
  decoy_kind   TEXT,
  event        TEXT,
  chain        TEXT NOT NULL,             -- JSON array of public program names
  tags         TEXT NOT NULL,             -- JSON array
  max_severity TEXT NOT NULL,
  first_day    TEXT NOT NULL,             -- YYYY-MM-DD (day precision only)
  last_day     TEXT NOT NULL,
  reports      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS daily_reports (
  pattern_hash TEXT NOT NULL,
  day          TEXT NOT NULL,             -- YYYY-MM-DD
  reports      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (pattern_hash, day)
);

CREATE INDEX IF NOT EXISTS idx_patterns_last_day ON patterns (last_day);
