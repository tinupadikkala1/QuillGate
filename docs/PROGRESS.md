# QuillGate (PQDX v1.1.0) — Progress Log

This file tracks what has been completed (with commit hashes) and any optional future work against `MASTER_SPEC_v1.1.0.md`.

**Last updated:** 2026-12-28  
**Current test status:** 166 backend tests passing · Frontend `tsc --noEmit && vite build` clean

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

---

## Remaining / External Post-Prototype Items
All software phases in scope for the academic prototype are complete. External/production-only items (HSM/KMS custody, `HQC-192` naming in `liboqs`, live Cloudflare deployment credentials, external STH witnesses, and third-party audit) are tracked in `docs/FUTURE_WORK.md`.
