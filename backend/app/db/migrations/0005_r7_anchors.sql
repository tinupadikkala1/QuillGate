-- Additive migration for R7: External C2SP Witness & OpenTimestamps Anchors (A7+ / E5)

CREATE TABLE IF NOT EXISTS external_anchors (
  id TEXT PRIMARY KEY,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  digest_hex TEXT NOT NULL,
  provider TEXT NOT NULL,
  receipt_b64u TEXT NOT NULL,
  status TEXT NOT NULL,
  meta_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
