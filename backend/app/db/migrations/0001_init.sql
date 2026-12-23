-- schema_migrations is created by the migrator itself, outside this file:
-- CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, checksum_hex TEXT NOT NULL, applied_at TEXT NOT NULL);

CREATE TABLE institutions (
  id                   TEXT PRIMARY KEY,
  slug                 TEXT NOT NULL UNIQUE CHECK (length(slug) BETWEEN 3 AND 40 AND slug NOT GLOB '*[^a-z0-9-]*'),
  name                 TEXT NOT NULL CHECK (length(name) BETWEEN 3 AND 120),
  institution_type     TEXT NOT NULL CHECK (institution_type IN ('college','university','hospital','government','platform','other')),
  contact_email        TEXT NOT NULL,
  officer_roles_json   TEXT NOT NULL DEFAULT '["Registrar","Dean","Controller"]',
  status               TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','suspended')),
  review_note          TEXT,
  created_at           TEXT NOT NULL,
  reviewed_at          TEXT,
  reviewed_by_user_id  TEXT
);

CREATE TABLE users (
  id                  TEXT PRIMARY KEY,
  institution_id      TEXT NOT NULL REFERENCES institutions(id),
  email               TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name        TEXT NOT NULL CHECK (length(display_name) BETWEEN 2 AND 80),
  password_hash       TEXT NOT NULL,
  role                TEXT NOT NULL CHECK (role IN ('platform_admin','inst_admin','officer','staff','auditor')),
  officer_role        TEXT,
  is_active           INTEGER NOT NULL DEFAULT 1,
  failed_login_count  INTEGER NOT NULL DEFAULT 0,
  locked_until        TEXT,
  created_at          TEXT NOT NULL,
  updated_at          TEXT NOT NULL,
  last_login_at       TEXT,
  CHECK ((role = 'officer' AND officer_role IS NOT NULL) OR (role <> 'officer'))
);
CREATE INDEX ix_users_institution ON users(institution_id, role);

CREATE TABLE sessions (
  id                  TEXT PRIMARY KEY,
  user_id             TEXT NOT NULL REFERENCES users(id),
  refresh_token_hash  TEXT NOT NULL UNIQUE,        -- SHA-256 hex of the opaque refresh token
  issued_at           TEXT NOT NULL,
  expires_at          TEXT NOT NULL,
  revoked_at          TEXT,
  user_agent          TEXT,
  ip_address          TEXT
);
CREATE INDEX ix_sessions_user ON sessions(user_id);

CREATE TABLE send_permissions (
  sender_institution_id     TEXT NOT NULL REFERENCES institutions(id),
  recipient_institution_id  TEXT NOT NULL REFERENCES institutions(id),
  allowed                   INTEGER NOT NULL CHECK (allowed IN (0,1)),
  updated_by_user_id        TEXT NOT NULL REFERENCES users(id),
  updated_at                TEXT NOT NULL,
  PRIMARY KEY (sender_institution_id, recipient_institution_id),
  CHECK (sender_institution_id <> recipient_institution_id)
);

CREATE TABLE keys (
  id                        TEXT PRIMARY KEY,
  institution_id            TEXT NOT NULL REFERENCES institutions(id),
  owner_user_id             TEXT REFERENCES users(id),      -- only for purpose 'officer_sig'
  purpose                   TEXT NOT NULL CHECK (purpose IN ('kem','sig','officer_sig','admin_sig','tlog_sig','archive_sig','witness_sig')),
  algorithm                 TEXT NOT NULL,                  -- logical name, e.g. 'ML-KEM-768' (section 5.0.2)
  liboqs_name               TEXT,                           -- concrete liboqs mechanism string used; NULL for classical
  family                    TEXT NOT NULL CHECK (family IN ('classical','lattice','code','hash')),
  public_key_b64u           TEXT NOT NULL,
  fingerprint_hex           TEXT NOT NULL,                  -- SHA-256( lp(algorithm) || public key ), lowercase hex
  key_file_path             TEXT NOT NULL,                  -- relative to KEYSTORE_DIR
  status                    TEXT NOT NULL CHECK (status IN ('active','retired','revoked','expired')),
  is_standby                INTEGER NOT NULL DEFAULT 0,     -- 1 = pre-provisioned for failover, not used by the active profile yet
  valid_from                TEXT NOT NULL,
  valid_until               TEXT NOT NULL,
  created_at                TEXT NOT NULL,
  created_by_user_id        TEXT REFERENCES users(id),
  retired_at                TEXT,
  supersedes_key_id         TEXT REFERENCES keys(id),
  directory_signature_b64u  TEXT NOT NULL,                  -- admin_sig over the immutable entry (label key-entry/v2)
  directory_signing_key_id  TEXT NOT NULL,
  tlog_leaf_index           INTEGER,                        -- index of the 'key_registered' entry in tlog_entries
  CHECK ((purpose = 'officer_sig' AND owner_user_id IS NOT NULL) OR (purpose <> 'officer_sig'))
);
CREATE UNIQUE INDEX ux_keys_fingerprint ON keys(fingerprint_hex);
CREATE INDEX ix_keys_inst_purpose ON keys(institution_id, purpose, algorithm, status);

CREATE TABLE revocations (
  id                  TEXT PRIMARY KEY,
  entity_type         TEXT NOT NULL CHECK (entity_type IN ('key','document')),
  entity_id           TEXT NOT NULL,
  reason              TEXT NOT NULL CHECK (reason IN ('key_compromise','superseded','affiliation_changed','cessation_of_operation','sender_withdrawn','error','other')),
  note                TEXT,
  effective_at        TEXT NOT NULL,                        -- keys: documents sent at or after this instant fail; <= revoked_at
  revoked_at          TEXT NOT NULL,
  revoked_by_user_id  TEXT NOT NULL REFERENCES users(id),
  UNIQUE (entity_type, entity_id)
);

CREATE TABLE key_status_lists (
  id               TEXT PRIMARY KEY,
  issued_at        TEXT NOT NULL,
  valid_until      TEXT NOT NULL,
  list_json        TEXT NOT NULL,                           -- canonical JSON that is signed (section E3)
  signature_b64u   TEXT NOT NULL,
  signing_key_id   TEXT NOT NULL REFERENCES keys(id),
  tlog_tree_size   INTEGER NOT NULL,
  tlog_root_hex    TEXT NOT NULL
);
CREATE INDEX ix_status_lists_issued ON key_status_lists(issued_at);

CREATE TABLE policies (
  version                   INTEGER PRIMARY KEY,            -- strictly increasing, gap-free
  effective_from            TEXT NOT NULL,
  created_by_user_id        TEXT NOT NULL REFERENCES users(id),
  allowed_profile_ids_json  TEXT NOT NULL,                  -- JSON array of profile ids allowed for NEW transfers
  default_profile_id        INTEGER NOT NULL,
  min_rank                  INTEGER NOT NULL,               -- smallest profile rank allowed
  emergency_mode            INTEGER NOT NULL DEFAULT 0,
  lowered_min_rank          INTEGER NOT NULL DEFAULT 0,     -- 1 when this version lowered min_rank (requires explicit confirmation)
  reason                    TEXT NOT NULL,
  document_json             TEXT NOT NULL,                  -- canonical JSON of all fields above (what is signed)
  signature_b64u            TEXT NOT NULL,                  -- admin_sig, label policy/v2
  signing_key_id            TEXT NOT NULL REFERENCES keys(id)
);

CREATE TABLE approval_policies (
  id                    TEXT PRIMARY KEY,
  institution_id        TEXT NOT NULL REFERENCES institutions(id),
  document_type         TEXT NOT NULL,
  threshold_t           INTEGER NOT NULL CHECK (threshold_t >= 1),
  allowed_roles_json    TEXT NOT NULL,                      -- JSON array of distinct officer_role strings; n = length
  is_active             INTEGER NOT NULL DEFAULT 1,
  version               INTEGER NOT NULL,
  created_at            TEXT NOT NULL,
  created_by_user_id    TEXT NOT NULL REFERENCES users(id),
  signature_b64u        TEXT NOT NULL,                      -- admin_sig, label approval-policy/v2, over canonical policy document
  signing_key_id        TEXT NOT NULL REFERENCES keys(id),
  UNIQUE (institution_id, document_type, version)
);

CREATE TABLE batches (
  id                    TEXT PRIMARY KEY,
  issuer_institution_id TEXT NOT NULL REFERENCES institutions(id),
  issuer_user_id        TEXT NOT NULL REFERENCES users(id),
  leaf_count            INTEGER NOT NULL CHECK (leaf_count >= 1),
  merkle_root_hex       TEXT NOT NULL,
  profile_id            INTEGER NOT NULL,
  policy_version        INTEGER NOT NULL,
  header_json           TEXT NOT NULL,                      -- canonical batch header (what is signed)
  signatures_json       TEXT NOT NULL,                      -- JSON array of {component_index, algorithm, key_id, signature_b64u}
  created_at            TEXT NOT NULL,
  signing_ms            REAL,                               -- measured time of the single signing operation
  naive_estimate_ms     REAL,                               -- measured median single-signature time x leaf_count (for the comparison chart)
  status                TEXT NOT NULL DEFAULT 'RUNNING' CHECK (status IN ('RUNNING','COMPLETED','PARTIAL','FAILED')),
  error_message         TEXT
);

CREATE TABLE documents (
  id                       TEXT PRIMARY KEY,                -- doc_id
  sender_institution_id    TEXT NOT NULL REFERENCES institutions(id),
  sender_user_id           TEXT NOT NULL REFERENCES users(id),
  kind                     TEXT NOT NULL DEFAULT 'file' CHECK (kind IN ('file','record')),
  document_type            TEXT NOT NULL CHECK (document_type IN ('degree_certificate','transcript','medical_report','financial_statement','circular','other')),
  title                    TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  original_filename        TEXT NOT NULL,
  mime_type                TEXT NOT NULL,
  size_bytes               INTEGER NOT NULL CHECK (size_bytes >= 0),
  sha256_hex               TEXT NOT NULL,                   -- SHA-256 of the plaintext
  status                   TEXT NOT NULL CHECK (status IN ('UPLOADED','AWAITING_APPROVAL','READY','SENT','REVOKED')),
  draft_path               TEXT,                            -- relative to DRAFT_STORAGE_DIR; NULL after send
  profile_id               INTEGER,
  policy_version           INTEGER,
  manifest_json            TEXT,                            -- canonical manifest text (signed)
  manifest_hash_hex        TEXT,                            -- SHA-256 of manifest_json bytes
  package_object_key       TEXT,
  package_size_bytes       INTEGER,
  package_sha256_hex       TEXT UNIQUE,                     -- replay protection for packages
  payload_sha256_hex       TEXT,                            -- SHA-256 of the payload section (receipt binds this)
  chunk_size               INTEGER,
  chunk_count              INTEGER,
  nonce_prefix_b64u        TEXT,
  batch_id                 TEXT REFERENCES batches(id),
  created_at               TEXT NOT NULL,
  prepared_at              TEXT,                            -- when the manifest was fixed (equals manifest.created_at)
  sent_at                  TEXT,                            -- server-attested time that selects the policy in force
  revoked_at               TEXT,
  revoke_reason            TEXT
);
CREATE INDEX ix_documents_sender ON documents(sender_institution_id, status, created_at);
CREATE INDEX ix_documents_batch ON documents(batch_id);

CREATE TABLE document_recipients (
  document_id              TEXT NOT NULL REFERENCES documents(id),
  recipient_institution_id TEXT NOT NULL REFERENCES institutions(id),
  recipient_key_ids_json   TEXT NOT NULL,                   -- KEM key ids used at send time, in component order
  status                   TEXT NOT NULL CHECK (status IN ('DELIVERED','ACCEPTED','REJECTED','VERIFIED','VERIFICATION_FAILED','VERIFIED_WITH_RECEIPT','REJECTED_WITH_RECEIPT')),
  delivered_at             TEXT NOT NULL,
  accepted_at              TEXT,
  rejected_at              TEXT,
  reject_reason            TEXT,
  last_verification_id     TEXT,
  last_downloaded_at       TEXT,                            -- server-attested download event (also in audit log)
  PRIMARY KEY (document_id, recipient_institution_id)
);
CREATE INDEX ix_recipients_inbox ON document_recipients(recipient_institution_id, status);

CREATE TABLE key_wraps (
  id                        TEXT PRIMARY KEY,
  document_id               TEXT NOT NULL REFERENCES documents(id),
  recipient_institution_id  TEXT NOT NULL REFERENCES institutions(id),
  is_sender_copy            INTEGER NOT NULL DEFAULT 0,     -- 1 = wrap of the DEK for the sender itself (allows adding recipients later)
  generation                INTEGER NOT NULL DEFAULT 1,     -- increments on migration
  profile_id                INTEGER NOT NULL,               -- profile used to build THIS wrap (may differ from documents.profile_id after migration)
  kem_key_ids_json          TEXT NOT NULL,                  -- JSON array, component order
  kem_algorithms_json       TEXT NOT NULL,
  kem_ciphertexts_json      TEXT NOT NULL,                  -- JSON array of b64u, component order
  wrap_nonce_b64u           TEXT NOT NULL,                  -- 12 bytes
  wrapped_dek_b64u          TEXT NOT NULL,                  -- 48 bytes (32-byte DEK + 16-byte tag)
  is_current                INTEGER NOT NULL DEFAULT 1,
  migration_id              TEXT,
  package_object_key        TEXT,                           -- NULL = the shared package of the document; set for a private re-encrypted copy (A4)
  payload_sha256_hex        TEXT,                           -- payload hash of that private copy (NULL when the shared package is used)
  created_at                TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_key_wraps_current ON key_wraps(document_id, recipient_institution_id, is_sender_copy) WHERE is_current = 1;

CREATE TABLE document_signatures (
  id                        TEXT PRIMARY KEY,
  document_id               TEXT NOT NULL REFERENCES documents(id),
  kind                      TEXT NOT NULL CHECK (kind IN ('origin','cosign','witness')),
  signer_institution_id     TEXT NOT NULL REFERENCES institutions(id),
  signer_user_id            TEXT REFERENCES users(id),
  signer_role_label         TEXT,                           -- officer_role for cosign
  component_index           INTEGER NOT NULL,               -- index in the profile's signature component list
  algorithm                 TEXT NOT NULL,
  key_id                    TEXT NOT NULL REFERENCES keys(id),
  signature_b64u            TEXT NOT NULL,
  signed_message_hash_hex   TEXT NOT NULL,                  -- SHA3-256 of the exact signed bytes
  migration_id              TEXT,
  created_at                TEXT NOT NULL
);
CREATE INDEX ix_docsig_doc ON document_signatures(document_id, kind);

CREATE TABLE approvals (
  id                  TEXT PRIMARY KEY,
  document_id         TEXT NOT NULL REFERENCES documents(id),
  approval_policy_id  TEXT NOT NULL REFERENCES approval_policies(id),
  officer_user_id     TEXT NOT NULL REFERENCES users(id),
  officer_role        TEXT NOT NULL,
  status              TEXT NOT NULL CHECK (status IN ('PENDING','SIGNED','REJECTED')),
  reject_reason       TEXT,
  requested_at        TEXT NOT NULL,
  requested_by_user_id TEXT NOT NULL REFERENCES users(id),
  decided_at          TEXT,
  UNIQUE (document_id, officer_user_id)
);

CREATE TABLE receipts (
  id                        TEXT PRIMARY KEY,
  document_id               TEXT NOT NULL REFERENCES documents(id),
  recipient_institution_id  TEXT NOT NULL REFERENCES institutions(id),
  signer_user_id            TEXT NOT NULL REFERENCES users(id),
  verdict                   TEXT NOT NULL CHECK (verdict IN ('verified','rejected','failed')),
  payload_sha256_hex        TEXT NOT NULL,
  receipt_json              TEXT NOT NULL,                  -- canonical receipt (what is signed)
  signatures_json           TEXT NOT NULL,                  -- JSON array of {component_index, algorithm, key_id, signature_b64u}
  created_at                TEXT NOT NULL,
  UNIQUE (document_id, recipient_institution_id)
);

CREATE TABLE verification_results (
  id                        TEXT PRIMARY KEY,
  document_id               TEXT NOT NULL REFERENCES documents(id),
  recipient_institution_id  TEXT NOT NULL REFERENCES institutions(id),
  verifier_user_id          TEXT NOT NULL REFERENCES users(id),
  performed_at              TEXT NOT NULL,
  overall                   TEXT NOT NULL CHECK (overall IN ('verified','failed')),
  checks_json               TEXT NOT NULL,                  -- ordered list of {id, name, status, detail} (section 5.0.12)
  report_json               TEXT NOT NULL,                  -- full human-readable report model (section C7)
  duration_ms               REAL NOT NULL
);
CREATE INDEX ix_verif_doc ON verification_results(document_id, performed_at);

CREATE TABLE audit_log (
  seq                     INTEGER PRIMARY KEY,              -- 1-based, gap-free
  id                      TEXT NOT NULL UNIQUE,
  ts                      TEXT NOT NULL,
  actor_user_id           TEXT,
  actor_institution_id    TEXT,
  event_type              TEXT NOT NULL,                    -- registry in section 5.0.14
  entity_type             TEXT,
  entity_id               TEXT,
  payload_json            TEXT NOT NULL,
  prev_hash_hex           TEXT NOT NULL,                    -- 64 zeros for seq 1
  entry_hash_hex          TEXT NOT NULL UNIQUE
);
CREATE INDEX ix_audit_actor_inst ON audit_log(actor_institution_id, seq);
CREATE INDEX ix_audit_event ON audit_log(event_type, seq);

CREATE TABLE structured_records (
  document_id            TEXT PRIMARY KEY REFERENCES documents(id),
  schema_id              TEXT NOT NULL,
  field_count            INTEGER NOT NULL CHECK (field_count BETWEEN 1 AND 64),
  merkle_root_hex        TEXT NOT NULL,
  header_json            TEXT NOT NULL,                     -- canonical record header (what is signed)
  signatures_json        TEXT NOT NULL,
  created_at             TEXT NOT NULL
);

CREATE TABLE disclosure_exports (
  id                     TEXT PRIMARY KEY,
  document_id            TEXT NOT NULL REFERENCES documents(id),
  exported_by_user_id    TEXT NOT NULL REFERENCES users(id),
  exporter_institution_id TEXT NOT NULL REFERENCES institutions(id),
  revealed_positions_json TEXT NOT NULL,
  hidden_count           INTEGER NOT NULL,
  verifier_name          TEXT,
  nonce_b64u             TEXT,
  context_signatures_json TEXT,                             -- NULL when no presentation context was signed
  bundle_sha256_hex      TEXT NOT NULL,
  created_at             TEXT NOT NULL
);

CREATE TABLE recipient_addenda (
  id               TEXT PRIMARY KEY,
  document_id      TEXT NOT NULL REFERENCES documents(id),
  addendum_json    TEXT NOT NULL,                           -- canonical addendum (what is signed), see A8
  signatures_json  TEXT NOT NULL,                           -- JSON array of {component_index, algorithm, key_id, signature_b64u}
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at       TEXT NOT NULL
);

CREATE TABLE batch_proofs (
  document_id     TEXT PRIMARY KEY REFERENCES documents(id),
  batch_id        TEXT NOT NULL REFERENCES batches(id),
  leaf_index      INTEGER NOT NULL,
  salt_b64u       TEXT NOT NULL,                            -- 16 random bytes
  path_json       TEXT NOT NULL,                            -- JSON array of hex sibling hashes, bottom-up
  UNIQUE (batch_id, leaf_index)
);

CREATE TABLE evidence_records (
  id                TEXT PRIMARY KEY,
  document_id       TEXT NOT NULL UNIQUE REFERENCES documents(id),
  record_json       TEXT NOT NULL,                          -- canonical evidence record (what is signed)
  record_hash_hex   TEXT NOT NULL,
  signature_b64u    TEXT NOT NULL,                          -- admin_sig (ML-DSA), label evidence/v2
  signing_key_id    TEXT NOT NULL REFERENCES keys(id),
  created_at        TEXT NOT NULL
);

CREATE TABLE archival_seals (
  id                TEXT PRIMARY KEY,
  document_id       TEXT NOT NULL REFERENCES documents(id),
  seq               INTEGER NOT NULL CHECK (seq >= 1),
  prev_seal_id      TEXT REFERENCES archival_seals(id),
  seal_json         TEXT NOT NULL,                          -- canonical seal body (what is signed)
  seal_hash_hex     TEXT NOT NULL,
  algorithm         TEXT NOT NULL,                          -- SLH-DSA-SHA2-128s
  key_id            TEXT NOT NULL REFERENCES keys(id),
  signature_b64u    TEXT NOT NULL,
  sealed_at         TEXT NOT NULL,
  created_by_user_id TEXT REFERENCES users(id),             -- NULL when created by the renewal worker
  UNIQUE (document_id, seq)
);

CREATE TABLE tlog_entries (
  seq             INTEGER PRIMARY KEY,                      -- 0-based leaf index, gap-free
  event_type      TEXT NOT NULL CHECK (event_type IN ('key_registered','key_rotated','key_revoked','key_expired')),
  institution_id  TEXT NOT NULL REFERENCES institutions(id),
  key_id          TEXT NOT NULL,
  event_json      TEXT NOT NULL,                            -- canonical event record (leaf entry)
  leaf_hash_hex   TEXT NOT NULL UNIQUE,
  created_at      TEXT NOT NULL
);

CREATE TABLE tlog_sth (
  tree_size            INTEGER PRIMARY KEY,
  root_hash_hex        TEXT NOT NULL,
  timestamp            TEXT NOT NULL,
  signature_b64u       TEXT NOT NULL,                       -- tlog_sig (ML-DSA), label sth/v2
  signing_key_id       TEXT NOT NULL REFERENCES keys(id),
  witness_signature_b64u TEXT,
  witness_key_id       TEXT
);

CREATE TABLE tlog_head_exchange (
  id                TEXT PRIMARY KEY,
  institution_id    TEXT NOT NULL REFERENCES institutions(id),
  tree_size         INTEGER NOT NULL,
  root_hash_hex     TEXT NOT NULL,
  sth_timestamp     TEXT NOT NULL,
  sth_signature_b64u TEXT NOT NULL,
  posted_at         TEXT NOT NULL,
  UNIQUE (institution_id, tree_size)
);

CREATE TABLE attack_simulations (
  id                         TEXT PRIMARY KEY,
  started_at                 TEXT NOT NULL,
  started_by_user_id         TEXT NOT NULL REFERENCES users(id),
  target_key_id              TEXT NOT NULL REFERENCES keys(id),
  original_public_key_b64u   TEXT NOT NULL,
  tampered_public_key_b64u   TEXT NOT NULL,
  restored_at                TEXT
);

CREATE TABLE envelope_migrations (
  id                 TEXT PRIMARY KEY,
  institution_id     TEXT NOT NULL REFERENCES institutions(id),
  started_by_user_id TEXT NOT NULL REFERENCES users(id),
  mode               TEXT NOT NULL CHECK (mode IN ('rewrap','reencrypt')),
  target_profile_id  INTEGER NOT NULL,
  status             TEXT NOT NULL CHECK (status IN ('RUNNING','COMPLETED','PARTIAL','FAILED')),
  started_at         TEXT NOT NULL,
  finished_at        TEXT,
  document_count     INTEGER NOT NULL,
  total_ms           REAL,
  total_bytes        INTEGER,
  report_json        TEXT
);

CREATE TABLE envelope_migration_items (
  id                TEXT PRIMARY KEY,
  migration_id      TEXT NOT NULL REFERENCES envelope_migrations(id),
  document_id       TEXT NOT NULL REFERENCES documents(id),
  old_wrap_id       TEXT NOT NULL REFERENCES key_wraps(id),
  new_wrap_id       TEXT REFERENCES key_wraps(id),
  status            TEXT NOT NULL CHECK (status IN ('PENDING','DONE','FAILED','SKIPPED')),
  error_code        TEXT,
  elapsed_ms        REAL,
  bytes_processed   INTEGER
);

CREATE TABLE offline_bundles (
  id                TEXT PRIMARY KEY,
  document_id       TEXT NOT NULL REFERENCES documents(id),
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  file_path         TEXT NOT NULL,                          -- relative to BUNDLE_STORAGE_DIR
  bundle_sha256_hex TEXT NOT NULL,
  status_list_id    TEXT NOT NULL REFERENCES key_status_lists(id),
  created_at        TEXT NOT NULL
);

CREATE TABLE benchmark_runs (
  id               TEXT PRIMARY KEY,
  started_at       TEXT NOT NULL,
  finished_at      TEXT,
  started_by_user_id TEXT NOT NULL REFERENCES users(id),
  status           TEXT NOT NULL CHECK (status IN ('RUNNING','COMPLETED','FAILED')),
  storage_mode     TEXT NOT NULL CHECK (storage_mode IN ('local','cloud')),
  system_json      TEXT NOT NULL,                           -- cpu, ram, os, python, liboqs version, governor
  settings_json    TEXT NOT NULL,                           -- runs, warmup, sizes, profile ids
  error_message    TEXT
);

CREATE TABLE benchmark_results (
  id            TEXT PRIMARY KEY,
  run_id        TEXT NOT NULL REFERENCES benchmark_runs(id),
  profile_id    INTEGER NOT NULL,                           -- 0 for rows that do not belong to a profile (category 'audit_epoch')
  category      TEXT NOT NULL CHECK (category IN ('size','primitive','e2e','step','merkle_batch','migration','chunking','audit_epoch')),
  metric        TEXT NOT NULL,                              -- e.g. 'kem_encaps', 'sign', 'package_bytes', 'e2e_total'
  size_bytes    INTEGER,                                    -- file size for e2e/step rows, batch size for merkle rows, log size N for audit_epoch rows, else NULL
  unit          TEXT NOT NULL CHECK (unit IN ('ms','bytes','count','ratio')),
  n             INTEGER NOT NULL,
  min_v         REAL, median_v REAL, mean_v REAL, p95_v REAL, max_v REAL, stdev_v REAL
);
CREATE INDEX ix_bench_results_run ON benchmark_results(run_id, category, profile_id);

CREATE TABLE security_test_runs (
  id            TEXT PRIMARY KEY,
  started_at    TEXT NOT NULL,
  finished_at   TEXT,
  started_by_user_id TEXT NOT NULL REFERENCES users(id),
  total         INTEGER NOT NULL DEFAULT 0,
  passed        INTEGER NOT NULL DEFAULT 0,
  failed        INTEGER NOT NULL DEFAULT 0,
  report_json   TEXT                                         -- list of {test_id, feature, name, expected, actual, verdict}
);

CREATE TABLE alerts (
  id                 TEXT PRIMARY KEY,
  institution_id     TEXT REFERENCES institutions(id),       -- NULL = platform-wide
  severity           TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
  kind               TEXT NOT NULL,                          -- e.g. 'TLOG_INCONSISTENCY','KEY_EXPIRING','AUDIT_CHAIN_BROKEN','SEAL_RENEWAL_DUE','AUDIT_SEAL_FORK','EXPOSURE_HIGH','FUZZ_FAILURE','RISK_MODEL_TAMPERED'
  message            TEXT NOT NULL,
  detail_json        TEXT NOT NULL DEFAULT '{}',
  created_at         TEXT NOT NULL,
  acknowledged_at    TEXT,
  acknowledged_by_user_id TEXT REFERENCES users(id)
);
CREATE INDEX ix_alerts_inst ON alerts(institution_id, acknowledged_at, created_at);

-- ===== A9: epoch-sealed audit log =====
CREATE TABLE audit_epochs (
  epoch_no            INTEGER PRIMARY KEY,                  -- 1-based, gap-free
  first_seq           INTEGER NOT NULL UNIQUE REFERENCES audit_log(seq),
  last_seq            INTEGER NOT NULL UNIQUE REFERENCES audit_log(seq),
  leaf_count          INTEGER NOT NULL,
  merkle_root_hex     TEXT NOT NULL,
  prev_epoch_root_hex TEXT NOT NULL,                        -- 64 zeros for epoch 1
  chain_head_hex      TEXT NOT NULL,                        -- entry_hash_hex of last_seq
  seal_json           TEXT NOT NULL,                        -- canonical seal body (exactly what is signed), 5.0.4 label audit-epoch/v2
  signature_b64u      TEXT NOT NULL,                        -- admin_sig (ML-DSA-65)
  signing_key_id      TEXT NOT NULL REFERENCES keys(id),
  trigger             TEXT NOT NULL CHECK (trigger IN ('worker','manual','bundle','startup')),
  sealed_at           TEXT NOT NULL,
  CHECK (last_seq >= first_seq AND leaf_count = last_seq - first_seq + 1)
);

-- ===== A10: risk-aware crypto-agility =====
CREATE TABLE risk_models (
  version             INTEGER PRIMARY KEY,                  -- 1-based, gap-free; the highest version is active
  model_json          TEXT NOT NULL,                        -- canonical model (includes `version`), integers only, validated by risk.validate_model
  signature_b64u      TEXT NOT NULL,                        -- admin_sig, label risk-model/v2
  signing_key_id      TEXT NOT NULL REFERENCES keys(id),
  created_by_user_id  TEXT REFERENCES users(id),
  note                TEXT,
  created_at          TEXT NOT NULL
);

CREATE TABLE risk_assessments (
  id                     TEXT PRIMARY KEY,
  document_id            TEXT NOT NULL UNIQUE REFERENCES documents(id),
  model_version          INTEGER NOT NULL REFERENCES risk_models(version),
  document_type          TEXT NOT NULL,
  shelf_life_years       INTEGER NOT NULL CHECK (shelf_life_years BETWEEN 1 AND 100),   -- effective X (default applied)
  urgency                TEXT NOT NULL CHECK (urgency IN ('normal','urgent')),
  size_bytes             INTEGER NOT NULL,
  tier                   INTEGER NOT NULL CHECK (tier IN (0,1,2)),
  recommended_profile_id INTEGER,                           -- NULL when no profile is compliant
  chosen_profile_id      INTEGER NOT NULL,
  compliant              INTEGER NOT NULL CHECK (compliant IN (0,1)),
  enforcement            TEXT NOT NULL CHECK (enforcement IN ('enforce','advise','off')),
  metrics_source         TEXT NOT NULL CHECK (metrics_source IN ('static','benchmark')),
  assessment_json        TEXT NOT NULL,                     -- the full risk.assess() result (stored inputs for R-POL-10)
  assessed_at            TEXT NOT NULL
);
CREATE INDEX ix_risk_assess_tier ON risk_assessments(tier, compliant);

-- ===== A11: adversarial package fuzzer (sandbox results only) =====
CREATE TABLE fuzz_runs (
  id                  TEXT PRIMARY KEY,
  started_at          TEXT NOT NULL,
  finished_at         TEXT,
  started_by_user_id  TEXT NOT NULL REFERENCES users(id),
  status              TEXT NOT NULL CHECK (status IN ('RUNNING','COMPLETED','FAILED')),
  scope               TEXT NOT NULL CHECK (scope IN ('quick','full')),
  seed                INTEGER NOT NULL,
  settings_json       TEXT NOT NULL,                        -- profile ids, operator ids, random_mutants, max_seconds
  total_cells         INTEGER NOT NULL DEFAULT 0,
  done_cells          INTEGER NOT NULL DEFAULT 0,
  mutants_total       INTEGER NOT NULL DEFAULT 0,
  failures            INTEGER NOT NULL DEFAULT 0,           -- cells with verdict accepted / accepted_silently / crashed
  nonconforming       INTEGER NOT NULL DEFAULT 0,           -- cells with verdict rejected_other_reason
  compliance_permille INTEGER,                              -- NULL until COMPLETED
  truncated           INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0,1)),
  report_json         TEXT,                                 -- NULL until COMPLETED; contains matrix, findings, limits and report_sha256_hex
  report_sha256_hex   TEXT,
  error_message       TEXT
);
