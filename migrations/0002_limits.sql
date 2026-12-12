-- Rate-limit counters. One atomic upsert per attempt, so parallel requests cannot slip past a limit
-- (KV, used before, is read-then-write and eventually consistent).
CREATE TABLE limits (
  key TEXT PRIMARY KEY,
  n INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
CREATE INDEX limits_reset ON limits (reset_at);
