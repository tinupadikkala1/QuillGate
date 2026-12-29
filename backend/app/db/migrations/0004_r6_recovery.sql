-- Additive migration for R6: Quantum-Safe Verifiable Secret-Shared Key Recovery (PQ-VSS-Lite)
-- Stores PUBLIC metadata only. Share bytes and recovery secrets are NEVER persisted.

CREATE TABLE IF NOT EXISTS recovery_sets (
  id TEXT PRIMARY KEY,
  institution_id TEXT NOT NULL REFERENCES institutions(id),
  label TEXT NOT NULL,
  threshold_t INTEGER NOT NULL,
  total_n INTEGER NOT NULL,
  secret_length_bytes INTEGER NOT NULL,
  secret_sha256_hex TEXT NOT NULL,
  merkle_root_hex TEXT NOT NULL,
  signing_key_id TEXT NOT NULL,
  signing_algorithm TEXT NOT NULL,
  signature_b64u TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
