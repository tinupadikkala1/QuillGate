# QuillGate (PQDX v1.1.0) — Progress Log

This file tracks what has been completed (with commit hashes) and any optional future work against `MASTER_SPEC_v1.1.0.md`.

**Last updated:** 2026-12-29  
**Current test status:** 192 backend tests passing live on `liboqs 0.16.0` (0 skipped) · Live 7-profile A11 fuzzer **154/154 (`1000/1000`, 0 accepted)** · Static audit **75 files / 0 blocking** · Frontend `tsc --noEmit && vite build` clean

---

## Completed

- [x] **Repo rules & git workflow** (`ccb609d`) — Added `AGENTS.md` with commit-and-push rule.
- [x] **Phase 0–1: Core crypto, schema & offline CLI** (`a286018`)
  - Repo scaffold, `.gitignore`, `.env.example`, `.env.test`, `Makefile`, `README.md`, `docs/DEVIATIONS.md`.
  - Verbatim spec extractions: `backend/app/db/migrations/0001_init.sql`, `cloud/worker/schema/0001_init.sql`, `pqdx_core/{canonical,merkle,envelope_core,keyfile,audit_epoch,scoring,risk,fuzz_core}.py`, and 143 reference tests.
  - Implemented `pqdx_core/{algorithms,profiles,signing,manifest,package,policy_rules,cosign,batch,redaction,tlog,evidence,verify,bundle}.py` and `pqdx_verify` CLI.
  - Built native `liboqs 0.16.0` into `/home/user/_oqs`.
- [x] **Phase 2: FastAPI foundation & initial workbench UI** (`94f9a57`)
  - FastAPI app factory, config, SQLite async DAL (no ORM), local storage, audit service, key vault.
  - React + TypeScript + Vite + Tailwind UI shell (`AppShell`), `Dashboard`, `ProtectionModes` (`E1`), `RiskLab` (`A10`), `AssuranceLab` (`A11`), and Crypto Glossary.
- [x] **Phase 3–4: Auth, institutions, keys & matching UI** (`41e8d9d`)
  - Login/logout/refresh JWT auth, institution registration & approvals, trust pairs, key generation/unlock/signed directory (`C1`–`C3`).
  - UI pages: `LoginPage`, `KeysPage`, `InstitutionsPage`.
- [x] **Phase 5: Document exchange, verification & revocation** (`6b362be`)
  - Upload (with magic-byte check), prepare (with Mosca policy enforcement), encrypt & send, accept/reject, 12-check verify, decrypt download, revoke (`C4`–`C8`, `E4`, `A8` base).
  - UI pages: `NewDocumentPage`, `DocumentsPage` (Inbox/Outbox), `DocumentDetailPage`.
- [x] **Phase 6: Audit log, Merkle epoch seals, system info & live dashboard** (`a98744c`)
  - Hash-chained audit log (`C9`), JSONL export, A9 epoch sealing & `AP-01`…`AP-05` inclusion proofs, dashboard summary & alerts (`C13`), runtime system info (`C10`).
  - UI pages: `AuditLogPage`, `AuditSealsPage`, `SystemInfoPage`, live `Dashboard` cards + alert acknowledge.
- [x] **Phase 7: Offline evidence bundle export & verifier UI (`E3`)** (`dd10564`)
  - `GET /api/v1/public/trust-anchor`, `POST /api/v1/public/verify-bundle`, `GET /api/v1/documents/{doc_id}/bundle`.
  - UI: `OfflineVerifierPage` (`/verify`) + **Export Bundle (E3)** button on `DocumentDetailPage`.
- [x] **Phase 8: Policy center (`A1`) & key transparency log (`A7`)** (`54def51`)
  - `policy.py` & `tlog.py` routers + `PolicyCenterPage` (`/admin/policy`) and `TransparencyLogPage` (`/advanced/transparency`).
- [x] **Progress log** (`1c2b9db`) — Created `docs/PROGRESS.md`.
- [x] **E2: Parameter Lab** (`bf14bb2`) — `ParameterLabPage` (`/advanced/parameters`) with Recharts overhead & rank charts.
- [x] **Phase 9: Benchmarks (`C11`) & security self-tests (`C12`)** (`13e0ad8`)
  - `benchmarks.py` & `security_tests.py` routers + `BenchmarksPage` (`/advanced/benchmarks`) and `SecurityTestsPage` (`/advanced/security-tests`).
- [x] **Phase 10: Advanced Studio (`A2`–`A8`, `E4`–`E5`), Demo Center (`D1`) & Docs** (`68e813e`)
  - `advanced.py` router: archival seals status (`A2`), approval policies & receipts (`A3`), envelope inspector & chunk explorer (`A4`/`E4`), Merkle batch builder (`A5`), selective disclosure builder (`A6`), transparency attack simulations (`A7`), recipient addenda (`A8`), and cloud worker status (`E5`).
  - UI pages: `AdvancedStudioPage` (`/advanced/studio`) and `DemoCenterPage` (`/demo`).
  - Documentation suite: `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/USER_ADMIN_GUIDE.md`, `docs/DEMO_SCRIPT.md`, `docs/BENCHMARK_REPORT.md`, `docs/FUTURE_WORK.md`.
- [x] **Phase 11: Maintenance & auto-sealing worker** (`36092f6`) — `maintenance_worker.py`, `POST /api/v1/admin/maintenance/run`, and System Info maintenance card.
- [x] **Phase 12: TLog split-view gossip & restore** (`fe8c328`) — `GET/POST /api/v1/tlog/head-exchange` and `POST /api/v1/tlog/simulations/{id}/restore`.
- [x] **Phase 13: Cloudflare Worker scaffold (`E5`)** (`fdea6c5`) — `cloud/worker/{wrangler.toml,src/index.ts,README.md}`.
- [x] **Phase 14: A3 approval policies & receipts** (`7a9044b`) — `POST /api/v1/approvals/policies` and `POST /api/v1/documents/{id}/receipts`.
- [x] **Phase 15: Split-View Gossip Monitor UI (`A7`)** (`b810394`) — Interactive gossip/fork panel inside `TransparencyLogPage`.
- [x] **Phase 16: DocumentExtrasPanel (`A2`, `A3`, `A8`)** (`3cdd8bc`) — Receipts, archival seals, and broadcast addenda panel on `DocumentDetailPage`.
- [x] **Phase 17: Comparative analysis paper** (`c2858d5`) — Added `docs/COMPARATIVE_ANALYSIS.md`.
- [x] **Phase 18: Complete README** (`0ad2cc8`) — Updated `README.md` with full feature map, UI routes, CLI usage, and docs index.
- [x] **Fix 1: Auth guards & real asymmetric signatures for A3/A8** (`bc99c8c`) — Added `get_current_user`/institution spoofing/hex checks on `POST /tlog/head-exchange`, `require("key.admin")` on `POST /tlog/simulations/{sim_id}/restore`, `_assert_doc_access` across `seals`/`receipts`/`inspector`/`addenda`, and real `KeyVault` `sign_single`/`verify_single` on `A3` policies/receipts and `A8` addenda. Updated `TransparencyLogPage` and `DocumentExtrasPanel`.
- [x] **Fix 2: Live `liboqs 0.16.0` E2E test suite & ML-DSA-65 preference** (`09de7d3`) — Added `backend/tests/integration/test_liboqs_e2e.py` (auto-skips only if `liboqs.so` is absent) and updated `_get_unlocked_inst_sig_key` to prefer `ML-DSA-65` over classical fallback keys.
- [x] **Fix 3: A2 `SLH-DSA-SHA2-128s` archival seal chain & verification** (`50c861b`) — Added `POST /api/v1/documents/{doc_id}/seals` (chained `SLH-DSA-SHA2-128s` seals with fail-closed `503`), `GET /api/v1/documents/{doc_id}/seals/verify` (`validate_chain`), UI controls in `DocumentExtrasPanel`, and `test_phase15_archival_seals.py`.
- [x] **Fix 4: A11 22-operator adversarial fuzzer & live runner UI** (`d4e713b`) — Added `backend/app/services/fuzz_service.py`, `backend/app/routers/fuzz.py` (persisting runs to `fuzz_runs`), runner UI in `AssuranceLab.tsx`, and `test_phase16_fuzz_runner.py`.
- [x] **`HQC-3` mapping (Profiles 4 & 5) & `verify.py` header wrap fix** (`57d6292`) — Mapped logical `HQC-192` to `liboqs 0.16.0` NIST Category 3 `HQC-3` (`hqc@161cd4f`, documented in `docs/DEVIATIONS.md`), seeded standby `HQC-192`/`SLH-DSA-SHA2-128s` keys, toggled `is_standby` on `A1` emergency mode, expanded `test_liboqs_e2e.py` to all 7 profiles + emergency failover, and fixed the missing `ctx_witness` import and `generation == 1` `pkg.header["key_wraps"]` integrity check caught by the live fuzzer (**154/154, `1000/1000`, 0 mutants accepted**).
- [x] **Persisted & signed `A5` batches & `A6` selective disclosures** (`5345d65`) — Persisted and signed `batches` (`batch-header/v2`) and `structured_records`/`disclosure_exports` (`record-header/v2`) using unlocked institution keys (preferring `ML-DSA-65`), added `GET /batches/{id}`, `GET /disclosures`, and public `POST /disclosures/verify`, and updated `AdvancedStudioPage` + `test_phase10_advanced.py`.
- [x] **`A4` live envelope re-wrap migration & inspector fix** (`ed469b5`) — Fixed `kem_algorithms_json` in `GET /documents/{id}/inspector`, implemented `POST /api/v1/migrations/rewrap` with witness signing, loaded `witness_chain` and fixed `generation > 1` `sender_for_kek` in `document_service.py`, added UI controls/history in `AdvancedStudioPage`, and verified live `CLASSICAL` → `HYBRID` migration + witness tamper rejection in `test_phase17_rewrap_migration.py`.
- [x] **Local `witness_sig` co-signing of `tlog_sth`** (`4f6a851`) — Provisioned platform `witness_sig` key in `bootstrap_platform.py`, co-signed STHs (`sth-witness/v2`) in `key_service.py`, verified in `GET /tlog/sth` and `GET /tlog/verify` (plus `POST /tlog/sth/witness`), displayed *Local Witness Co-Sig* chip in `TransparencyLogPage`, and asserted live `ML-DSA-65` witness verification in `test_liboqs_e2e.py`.
- [x] **Automated `A2` `SLH-DSA-SHA2-128s` seal renewal worker & scheduler** (`04d746c`) — Extracted shared `archival_seal_service.py`, added due-seal renewal + optional periodic loop (`MAINTENANCE_INTERVAL_SECONDS`) to `maintenance_worker.py` and `main.py`, surfaced `seals_renewed` on `SystemInfoPage`, and verified live renewal in `test_phase15_archival_seals.py`.
- [x] **`KeyCustodyProvider` boundary & internal static security audit** (`9a26cd9`) — Added `KeyCustodyProvider` protocol / `LocalKeyfileCustody` (`key_custody.py`, `test_key_custody.py`), automated static hygiene checker (`backend/scripts/security_audit.py` — 62 files, 0 blocking findings), and `docs/INTERNAL_SECURITY_REVIEW.md`.
- [x] **`A4` full `reencrypt` migration mode** (`ff8d803`) — Added `mode='reencrypt'` (fresh DEK + chunk re-encryption into private copy tracked on `key_wraps.package_object_key` / `payload_sha256_hex`) and `/migrations/run` alias in `advanced.py`, private-copy loading in `document_service.py`, mode selector in `AdvancedStudioPage`, and live gen 2→3 `reencrypt` verification in `test_phase17_rewrap_migration.py`.
- [x] **`A6` `pad_to` dummy padding & `pqdx-disclosure/1` export** (`e14ac20`) — Exposed `pad_to` in `DisclosureIn` and `AdvancedStudioPage`, returned signed downloadable `pqdx-disclosure/1` JSON bundles, and verified padding/bundle format in `test_phase10_advanced.py`.
- [x] **`A8` sender-copy wrap & add recipient post-send** (`7b446d9`) — Stored `is_sender_copy=1` DEK wraps during `send_document`, loaded `recipient_addenda` into `VerifyContext.addenda` (`document_service.py`), allowed signed-addendum wraps in `verify.py` (`via_addendum`), added `POST /api/v1/documents/{doc_id}/recipients/add` (`advanced.py`), and verified live `HYBRID` post-send delivery + tamper rejection in `test_phase18_a8_post_send.py`.
- [x] **`A5` bulk encrypted-document Merkle batch dispatch** (`e8d0109`) — Added `POST /api/v1/batches/dispatch` (`advanced.py`) taking uploaded drafts, signing one Merkle root (`batch-header/v2`) across all manifests, encrypting and embedding `batch_proof` inside each `.pqdx`, and verified live `HYBRID` 3-doc dispatch + `CHK-08` batch verification in `test_phase19_a5_batch_dispatch.py`.
- [x] **`A3` interactive `t-of-n` officer co-signing workflow** (`1dfdc09`) — Enforced active `approval_policies` in `prepare_document` (`status='AWAITING_APPROVAL'`), added `GET /api/v1/documents/{doc_id}/approvals` and `POST /api/v1/documents/{doc_id}/approvals/sign` requiring dedicated `officer_sig` keys (`advanced.py`), allowed `platform_admin` to target an institution when creating approval policies, embedded flat `cosignatures` entries in `pkg.header` during `send_document` (`document_service.py`), and verified live `2-of-3` `HYBRID` co-signing + duplicate rejection + `CHK-09` pass in `test_phase20_a3_cosign.py`.
- [x] **`D1` one-click live Demo Center scenarios** (`371ce91`) — Wired `DemoCenterPage.tsx` to live backend endpoints (`/policy/current`, `/tlog/verify`, `/public/trust-anchor`, `/migrations`, `/batches`, `/disclosures`, `POST /security/run`, `POST /assurance/fuzz/run`) with per-card live runners, a **Run All 6 Live Checks** action, inline pass/fail summaries, and clean `tsc --noEmit && vite build`.

- [x] **Honest security demos** (`4a4b1ee`) — ProVerif model 01 has a real recipient and every base model proves it is not vacuous; `FZ-16` uses the real replay rule; the key-swap demo runs the real log check (`test_phase23_honest_results.py`).
- [x] **Complete offline evidence** (`cc1dcfb`) — `OFF-04` ties the signing key to the named sender; bundles carry receipts (`receipts.py`, all profile signatures) and batch proofs; Padmé hides the size in the package header; witnesses require a consistency proof (`scripts/witness_checkpoint.py`, `test_phase24_evidence_gaps.py`).
- [x] **Live numbers on screen** — The dashboard shows the last real fuzzer run, the header shows the active policy, and the Demo Center reads the real fuzzer result.
- [ ] **External witness in use** — The `witness-log` branch now has the consistency check too (`5c9d264`). No checkpoint recorded yet, because that needs a public URL.

---

## Remaining / Not Feasible for Academic Prototype
Everything implementable locally in this academic prototype is complete and verified live on `liboqs 0.16.0`. Remaining items in `docs/FUTURE_WORK.md`:
- Physical HSM / PKCS#11 / cloud KMS hardware behind `KeyCustodyProvider` — *not feasible / not required for prototype*.
- External third-party witness hosts for multi-org `tlog_sth` co-signing — *not feasible / not required for prototype* (local prototype `witness_sig` key already implemented).
- Literal `HQC-192` naming — *not feasible locally* (upstream NIST / `liboqs` dependency; mapped to `HQC-3`).
- Independent third-party cryptographic review, constant-time auditing, and side-channel testing — *not feasible / not required for prototype*.

---

- [x] **Phase 25: Cloudflare D1 + R2 backend (`E5`)** — `db/d1.py`, `storage/r2.py`, `cloud/` client and factory, the full Worker, `make cloud-setup`, `make cloud`, and the Cloud Status page. The same tests run against a fake Worker and against the real Worker code in Cloudflare's local simulator. Run on a real free Cloudflare account on 2027-01-02 with D1 and R2: a document was sent, verified and opened, and all integrity checks passed.

- [x] **Phase 26: Temporary public link** — `make share` serves the built website and the API from one address through a Cloudflare quick tunnel, only with the cloud database and its private passwords. Tested through a real public link. Permanent paid hosting is planned for after development; `FRONTEND_DIST_DIR` and `CLIENT_IP_HEADER` are ready for it.

- [x] **Phase 27: People page (`C2`)** — `/admin/users` and `PATCH /users/{id}`: institution administrators add, edit, deactivate and reactivate their own people; the platform administrator can do so for every institution. Unapproved institutions cannot add accounts, and the platform administrator account cannot be changed there. The whole path from registering an institution to a verified document was tested in Chrome.

## Planned M.Tech Research Extensions (`R1`–`R7`)

Full specification, architecture, wiring, CPU/RAM/disk budgets (≤ 1 MB file cap, ≤ \$20 / ₹2,000 budget, \$0 required), and verified IEEE/ACM/USENIX/PoPETs/IACR bibliography live in [`docs/MTECH_RESEARCH_EXTENSIONS_SPEC.md`](MTECH_RESEARCH_EXTENSIONS_SPEC.md).

- [x] **`R1` — Hybrid KEM Combiner Lab & Attack Simulator** (`9cd9510`) — Added `pqdx_core/combiners.py`, additive migration `0002_r1_combiners.sql`, `app/routers/combiners.py`, wired `prepare`/`send`/`verify`/`decrypt` with fail-closed `INVALID_COMBINER` (409), added `KemCombinerLab.tsx` tab in `ParameterLabPage` + combiner selector in `NewDocumentPage`, and verified live on `liboqs 0.16.0` in `test_r1_combiners.py` (`QSF` omits 1,088 B `ML-KEM-768` ct; `LAB-NaiveXOR` caught by `ATK-01..ATK-05` & blocked from real sends).
- [x] **`R2` — Stochastic Mosca Risk Engine, Knapsack Migration Optimizer & CycloneDX 1.6 CBOM** (`cbe0588`) — Added zero-float `pqdx_core/stochastic_risk.py` (CRQC CDF presets, EWE/CVaR-95, exact DP knapsack / greedy scheduler, Pareto frontier, CycloneDX 1.6 CBOM builder + offline `validate_cyclonedx_16_cbom` against vendored official `bom-1.6`/`spdx`/`jsf` schemas), `backend/scripts/cbom_scan.py` (CLI + in-memory ≤1 MB code scanner), `app/routers/risk_ext.py`, `StochasticRiskPanel.tsx` tab in `RiskLab`, and verified in `test_r2_stochastic_risk.py` (4/4 passed).
- [x] **`R3` — Padmé Length-Hiding Envelopes & Leakage Evaluator (`E4+`)** (`f76f078`) — Added `pqdx_core/padme.py` (authenticated `PDM1` inner frame, ≤12% overhead, mutual-information/Bayes leakage evaluator), migration `0003_r3_padme.sql`, optional `manifest.padding` validation (`manifest.py`), `app/routers/privacy_lab.py`, `PadmeLeakageLab.tsx` tab in `ParameterLabPage` + Padmé checkbox in `NewDocumentPage`, and verified live on `liboqs 0.16.0` in `test_r3_padme.py` (3/3 passed).
- [x] **`R4` — Machine-Checked Formal Protocol Verification (`ProVerif`) + Mutant Attack Traces** (`c8559db`, `983e65a`) — Added 8 modular `.pv` models (`formal/proverif/*.pv`, 4 base + 4 deliberate mutants) + `README.md`, allowlisted `proverif_service.py` (fails closed `503 PROVERIF_NOT_INSTALLED` if binary absent), `app/routers/formal.py`, `FormalVerificationPanel.tsx` tab in `AssuranceLab`, and **verified 8/8 models live on ProVerif 2.05** (compiled to `/home/user/.local/bin/proverif`; fixed TOCTOU trace caught in `03_tlog_equivocation.pv` via serialized slot commit + `set preciseActions = true.`); `test_r4_proverif.py` (2/2 passed live).
- [x] **`R5` — Hash-Based Privacy-Preserving Predicate Disclosure (`A6+`)** (`41e7e80`) — Added `pqdx_core/predicate_disclosure.py` (`pqdx-disclosure/2` salted threshold-predicate Merkle leaves, zero pairings/curves, dummy padding), `POST /api/v1/privacy/predicates/{issue,disclose,verify}` (`privacy_lab.py`), `PredicateDisclosurePanel.tsx` in `AdvancedStudioPage`, and verified live on `liboqs 0.16.0` (`ML-DSA-65`) in `test_r5_predicates.py` (0 exact-value leakage + tamper reject).
- [x] **`R6` — Quantum-Safe Verifiable Secret-Shared Key Recovery (`PQ-VSS-Lite`)** (`70079a5`) — Added `pqdx_core/pq_vss.py` (GF($2^8$) Shamir $(t,n)$ + salted SHA-256 Merkle share commitments), metadata-only migration `0004_r6_recovery.sql`, `app/routers/recovery.py` (`/keys/recovery/{sets,split,verify-share,reconstruct}`), `KeyRecoveryPanel.tsx` on `KeysPage`, and verified live on `liboqs 0.16.0` (`ML-DSA-65`) in `test_r6_pq_vss.py` (3/3 passed).
- [x] **`R7` — C2SP `tlog-witness` Interop, \$0 External GitHub/Worker Witness & OpenTimestamps Anchoring (`A7+`/`E5`)** (`b3c56cf`, branch `witness-log`: `1ff14ae`) — Added `pqdx_core/c2sp_witness.py` (C2SP checkpoint notes + rollback/fork guard), `ots_service.py` (fails closed `503 ANCHOR_UNREACHABLE`), migration `0005_r7_anchors.sql`, `.github/workflows/witness.yml` + `docs/EXTERNAL_WITNESS_SETUP.md`, witness/OTS routes in `tlog.py`, `ExternalWitnessPanel.tsx` on `TransparencyLogPage`, pushed isolated orphan branch **`witness-log`** (`1ff14ae`) with standalone `scripts/verify_checkpoint.py` (rollback & fork rejection verified), and verified in `test_r7_witness_ots.py` (3/3 passed).
