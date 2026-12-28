# QuillGate (PQDX v1.1.0) — Progress Log

This file tracks what has been completed (with commit hashes) and what is still left to build against `MASTER_SPEC_v1.1.0.md`. Update it after each meaningful unit of work.

**Last updated:** 2026-12-26  
**Latest commit on `origin/main`:** `54def51`  
**Current test status:** 161 backend tests passing · Frontend `tsc --noEmit && vite build` clean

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
  - Public health/config, profile registry, risk assessment (`A10`), assurance index & 22-operator fuzz catalogue (`A11`).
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
  - Fixed `admin_algorithm` passthrough in `verify_offline_bundle` for `OFF-12`.
  - UI: `OfflineVerifierPage` (`/verify`) with trust-anchor download, bundle + original-file upload, `OFF-01`…`OFF-12` grid, tamper check, and **Export Bundle (E3)** button on `DocumentDetailPage`.
- [x] **Phase 8: Policy center (`A1`) & key transparency log (`A7`)** (`54def51`)
  - `policy.py` router: current/history with live signature verification, version publishing with `LOWER MINIMUM PROFILE` guard, emergency mode endpoint.
  - `tlog.py` router: STH with live signature check, entries list, RFC 6962 inclusion & consistency proofs, full log verify.
  - UI pages: `PolicyCenterPage` (`/admin/policy`), `TransparencyLogPage` (`/advanced/transparency`).

---

## Left to Do

- [x] **E2: Parameter Lab** — Interactive profile comparison page (`/advanced/parameters`) with Recharts overhead & security-rank bar charts and document-size overhead ratio table.

### Core & Testing
- [x] **C11: Benchmarks runner & UI** — `benchmarks.py` router storing KEM/signature latency & overhead in `benchmark_runs` / `benchmark_results` + Recharts `BenchmarksPage` (`/advanced/benchmarks`).
- [x] **C12: Security test / mutation runner & UI** — `security_tests.py` router executing 12 deterministic negative/tamper tests (`AD-28`, AEAD bit-flip/reorder/truncation, context separation, Merkle roots) + `SecurityTestsPage` (`/advanced/security-tests`).

### Advanced & Extension Features
- [ ] **A2: Archival seals** — `SLH-DSA-SHA2-128s` seal creation, renewal, chain verification API + UI panel on document detail.
- [ ] **A3: Multi-officer approvals & signed receipts** — approval policy config, co-signing flow, recipient signed receipt generation + UI.
- [ ] **A4: Envelope Inspector & crypto-agility migration** — re-wrap / re-encrypt migration API + inspector UI.
- [ ] **A5: Batch issuance** — Merkle-batched signing of multiple documents in one operation + UI.
- [ ] **A6: Selective disclosure builder** — structured record creation, Merkle field redaction, presentation context binding + UI.
- [ ] **A7 (extra): Key transparency attack simulation** — tamper/restore simulation (`attack_simulations` table) and split-view detection UI.
- [ ] **A8 (extra): Broadcast add/remove addenda** — recipient addenda signing API + UI on sent documents.
- [ ] **E4 (extra): Chunk Explorer** — visual inspection of encrypted chunk framing & nonce derivation for a document.
- [ ] **E5: Cloud Worker proxy** — optional Cloudflare Worker/D1 integration + status UI.
- [ ] **D1: Demo Center** — one-click guided demo scenario runner UI.

### Documentation & Polish
- [ ] `docs/ARCHITECTURE.md`
- [ ] `docs/THREAT_MODEL.md`
- [ ] `docs/USER_ADMIN_GUIDE.md`
- [ ] `docs/DEMO_SCRIPT.md`
- [ ] `docs/BENCHMARK_REPORT.md`
- [ ] `docs/FUTURE_WORK.md`
