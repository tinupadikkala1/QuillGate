# MASTER_SPEC.md

# PQDX — Crypto-Agile Post-Quantum Secure Document Exchange and Verification Platform for Multiple Institutions

| Field | Value |
|---|---|
| Document version | 1.1.0 |
| Date | 2026-12-23 |
| Project type | MCA main project — academic research prototype |
| Status | Single Source of Truth. Build exactly what is written here. |
| Source documents | `PQ_Document_Exchange_Detailed_Abstract.pdf` (priority), the project chat history, `pqdx_benchmark.py` smoke-test results |
| Revision history | **1.1.0 (2026-12-23):** adds three features that were left out of 1.0.0 — **A9** epoch-sealed Merkle audit log, **A10** Mosca risk advisor + CBOM + Quantum Exposure Score, **A11** adversarial fuzzer + Deployment Index — each with a stated reason (section 5.5); adds decisions AD-21…AD-28, permissions `audit.seal`, `risk.view`, `risk.manage`, `cbom.export`, rules R-POL-9…11, check `OFF-12`, demo scenarios S17–S21, roadmap phases 17–19 (old 17–19 are now 20–22); **hardens the base64url/hex decoders of the verified reference code in 5.0.3** (strict canonical decoding, rule 10 of 7.2). **1.0.0 (2026-12-22):** first complete specification. |

## 0. How to Read and Use This Document

1. Read sections 1 to 9 in order. Section 5.0 (shared technical specifications) is normative for every feature in 5.1 onward.
2. Every feature has an ID (`C1`…`C13` core, `E1`…`E5` extensions, `A1`…`A11` advanced, `D1` demo center, `N1`/`N2` not implemented). Test IDs, checklist IDs and phase tasks in sections 8 and 9 refer to these IDs.
3. Words **MUST**, **MUST NOT**, **SHOULD** are used in the RFC 2119 sense.
4. Where this file contains source code (sections 5.0.3, 5.0.8, 5.0.9 and the features A9, A10, A11), that code is **verified reference code**. Copy it unchanged into the stated path. It has its own tests (section 8.1).
5. Any deviation from this document MUST be written to `docs/DEVIATIONS.md` with the reason. Never silently diverge.
6. **Example payloads.** In JSON examples a value written as `"…"` stands for a long hex/base64url string, and a value written as `"<description>"` stands for an object or list defined elsewhere in this file (the section is named in the description). Structural fields are always listed in full.
7. **No new cryptography.** All primitives (ML-KEM, ML-DSA, SLH-DSA, HQC, X25519, ECDSA, AES-256-GCM, HKDF, SHA-2, SHA-3, Argon2id) come from `liboqs-python` and `cryptography`/`argon2-cffi`. This project writes protocols, formats, state machines and verification procedures only.

---

## 1. Project Overview & Core Architecture

### 1.1 Project Vision & Problem Statement

Organisations such as colleges, universities, hospitals and government offices exchange sensitive documents (certificates, student records, medical reports, financial statements). The documents must stay confidential, must be provably sent by the claimed institution, and must show clearly if altered. RSA and elliptic-curve cryptography could be broken by a sufficiently powerful quantum computer, creating a "harvest now, decrypt later" risk for records that must stay private for decades, and a mirror-image "trust now, forge later" risk for signed records that must stay verifiable for decades.

PQDX is a web platform through which registered institutions send each other documents so that:

- only the intended recipient(s) can read them (confidentiality, ML-KEM key establishment + AES-256-GCM);
- the recipient can prove who sent them (ML-DSA signatures bound to an administrator-approved key directory);
- any modification is detected (GCM authentication, signed manifest, hash comparison);
- sending and receiving are provable (signed receipts, t-of-n co-signing);
- the trust anchor itself is auditable (key transparency log, hash-chained audit log);
- the same workflow runs under classical, hybrid, lattice, non-lattice and cross-family cryptographic profiles selected by a versioned policy (crypto-agility);
- the cost of post-quantum protection is measured honestly (benchmark module);
- the audit log can be sealed in signed Merkle epochs so a single logged event can be proved offline with a tiny proof (A9);
- the protection chosen for a document follows how long it must stay secret (Mosca risk advisor, live crypto inventory and exposure score, A10);
- the verifier is attacked systematically by a mutation fuzzer, and the best deployment profile is ranked from measured data (Assurance Lab, A11).

It is an **academic research prototype**: not independently certified, **not** claimed to be "quantum-proof", and unable to stop a recipient copying a document after legitimate decryption. Revocation blocks future access and verification; it cannot recall downloaded copies.

### 1.2 Architectural Decisions (resolved ambiguities)

| ID | Decision | Reason / contradiction resolved |
|---|---|---|
| AD-01 | Database = SQLite locally and Cloudflare D1 in the cloud extension, behind one asynchronous, SQL-only Data-Access Layer (DAL). **No ORM.** PostgreSQL (earlier chat suggestion) is **dropped**. | Chat later fixed D1; PDF extension 5 requires a config switch SQLite ↔ D1. |
| AD-02 | Object storage = local filesystem locally and Cloudflare R2 in the cloud extension. MinIO (earlier chat suggestion) is **dropped**. | Same as AD-01. |
| AD-03 | **Upload cap.** `MAX_UPLOAD_BYTES` defaults to **1,048,576 (1 MiB)** because the demo is a small-file prototype (latest chat). Chunked encryption (E4) is still fully implemented, with `CHUNK_SIZE_BYTES=262144` so even a 1 MiB file spans 4 chunks. Tests/benchmarks raise the cap to 26,214,400 via `.env.test`. | PDF lists chunked encryption for large files; chat fixed a ~1 MB demo cap. Both are honoured. |
| AD-04 | Private keys exist only in passphrase-protected key files (Argon2id + AES-256-GCM) under `KEYSTORE_DIR/<institution_slug>/`. After an explicit *unlock* the decrypted key lives in server process memory with a TTL. They are never in the database, logs, or source control. | PDF requirement; prototype simulates separate institutions on one machine. |
| AD-05 | Pure-Python FIPS 203 module and custom lattice mKEM are **not implemented** (N1, N2). The platform uses **liboqs only**. The pure-Python fallback inside `pqdx_benchmark.py` is a development aid and is **not** part of the platform. | PDF "Not Implemented" sections. |
| AD-06 | Hybrid key combiner = HKDF-SHA-256 over the concatenated shared secrets with ciphertexts and public keys bound in `info`. Labelled **experimental**, not a reviewed production design. | PDF extension 1 and A4. |
| AD-07 | The server builds the manifest at *prepare* time and fixes `created_at`; clients can never supply it. At *send* time the server requires `manifest.policy_version` to equal the policy version in force (else `409 POLICY_CHANGED`, approvals reset) and the manifest to be at most `MANIFEST_MAX_AGE_HOURS` old (else `409 MANIFEST_STALE`). Verification selects the policy in force by the server-attested `sent_at`. | Officers must sign a manifest that already exists, and backdating cannot bypass emergency mode (A1). |
| AD-08 | Batch-signed documents (A5) are single-recipient and **cannot** be combined with approval policies (A3) or broadcast (A8). The API returns `422 BATCH_FEATURE_CONFLICT`. | Keeps proof formats unambiguous. |
| AD-09 | Co-signatures and receipts use **all signature components of the document's profile** (e.g., both ECDSA and ML-DSA in `HYBRID`). Officers therefore need one key per signature algorithm of the profile. | One consistent rule; avoids per-feature algorithm exceptions. |
| AD-10 | Merkle trees use the RFC 6962 left-balanced structure with **SHA3-256** (not SHA-256) and prefixes `0x00` (leaf) / `0x01` (node). Documented intentional deviation. | PDF specifies SHA3-256. |
| AD-11 | The platform itself is the time source (limitation stated in A2). No external timestamp authority. | PDF limitation. |
| AD-12 | All timestamps are UTC ISO-8601 strings with microseconds and trailing `Z`: `2026-12-22T09:30:00.123456Z`. | Deterministic string ordering; works in SQLite and D1. |
| AD-13 | All binary values in the database are stored as **base64url without padding** `TEXT` columns whose names end in `_b64u`. Hashes are lowercase hex in columns ending `_hex`. | D1's HTTP API is text-oriented. |
| AD-14 | Single-process deployment (`uvicorn` with one worker). In-process `asyncio.Lock`s serialize audit-log and transparency-log appends; database `UNIQUE` constraints on sequence numbers protect against multi-process mistakes. | Prototype scope. |
| AD-15 | Signature policy for the directory: the administrator signs only **immutable** key-entry fields. Mutable status (active/revoked) is published via a signed, time-stamped **key-status list**. | PDF E3 and A2 need a verifiable status snapshot. |
| AD-16 | Cloud access uses a **Cloudflare Worker proxy** (`cloud/worker`) in front of D1 and R2, authenticated by a bearer token. FastAPI never talks to D1/R2 with account-wide credentials. | PDF: "authenticated API or Cloudflare Worker". |
| AD-17 | Algorithm availability is detected at startup from `oqs.get_enabled_kem_mechanisms()` / `get_enabled_sig_mechanisms()`. Profiles whose algorithms are missing are `enabled_by_build = 0` and every dependent UI control is disabled with an explanation. | PDF A1: "disables any profile that is missing". |
| AD-18 | `liboqs-python` MUST be pinned to `0.16.0.2` or newer. Before every PQ signature verification the code MUST also check exact public-key and signature lengths (defence in depth against truncated-key bypass bugs). | Known verification bug fixed in 0.16.0.2 (per chat). |
| AD-19 | Frontend is React + TypeScript + Vite + Tailwind CSS. Component libraries other than `lucide-react` (icons) and `recharts` (charts) are not used. | Keeps the UI small and fully specified. |
| AD-20 | The teacher-facing **Demo Center** (D1) is part of scope: guided scripted scenarios exist for every feature, each with a one-click attack/tamper demonstration. Demo-only endpoints exist only when `DEMO_MODE=true`. | User requirement: each feature has dedicated UI/UX that can be introduced to teachers. |
| AD-21 | The **C9 per-entry hash chain stays**; A9 adds epoch seals **on top of it** (the chain gives ordering and exact-position tamper detection, the Merkle epochs give O(log N) proofs). Epoch size and trigger are configurable (`AUDIT_EPOCH_MAX_EVENTS`, `AUDIT_EPOCH_MAX_MINUTES`). | Gemini contribution 1 proposed Merkle epochs; replacing the chain would lose cheap per-entry ordering and the 96 existing chain tests. |
| AD-22 | Epoch seals are signed with the existing platform key `admin_sig` (ML-DSA-65) under the label `audit-epoch/v2`; no new platform key and no blockchain. A seal copy held by an institution monitor or inside an offline bundle is the independent evidence against a platform that rewrites its own history. | Keeps the trust anchor of E3 unchanged; honest about the single-signer limitation. |
| AD-23 | Mosca assumptions (Z, Y, margin, shelf lives, sensitivities) are **institution/platform assumptions, never facts**: they live in signed, versioned `risk_models` rows editable by the platform administrator. The risk engine is a **governance control at prepare/send time** (R-POL-9…11) and does **not** change the signed manifest format or the verification checks. Tier thresholds and the NIST-category floor are prototype heuristics, not regulatory guidance. | Gemini contribution 2; avoids inventing regulatory claims and avoids a manifest-format change. |
| AD-24 | Gemini contribution 3 (composite binding / zero-re-encryption migration) is **not a new feature**: it is already delivered by A4 (context-bound hybrid envelope, wrap re-issue) and A1 (cross-family agility). | Avoids duplicating A4. |
| AD-25 | The adversarial fuzzer runs only in a **sandbox** (temporary keystore, in-memory database) in "cryptographic mode" (the simulated attacker also rewrites database hash/manifest rows so each cryptographic layer is tested alone). Like C12 it needs no `DEMO_MODE`; access needs `securitytest.run`. Results are reproducible from a seed. | Gemini contribution 4; trivial hash-row mismatches would otherwise hide cryptographic weaknesses. |
| AD-26 | The Deployment Index ranks **profiles** only. "Chunked encryption" is **not** a candidate (every package is chunked, E4); chunk size remains a benchmark study. Index scores are integers 0–1000 with log-scale normalisation of size and latency; measured data and static fallback values are never mixed within one ranking. | The Gemini candidate list contained "Chunked" as if it were an algorithm; fixed here. |
| AD-27 | The CBOM borrows the vocabulary of CycloneDX 1.6 (`cryptoProperties`) but is **not** a schema-valid CycloneDX document (`bomFormat` is `pqdx-cbom`); it contains public metadata only — never key material, titles or file names. | Honest labelling; avoids claiming a standard that was not validated. |
| AD-28 | **Strict decoding.** All protocol data MUST be decoded with `b64u_decode` / `hex_decode` of `pqdx_core.canonical` (canonical encodings only: no padding, whitespace, non-zero trailing bits or upper-case hex). `bytes.fromhex` and the `base64` module are forbidden for protocol data (rule 10 in 7.2). | Found while designing the A11 fuzzer: the lenient decoders of version 1.0.0 accepted non-canonical encodings (signature malleability class). |

### 1.3 Target Users & Roles (RBAC)

| Role code | Persona | Scope |
|---|---|---|
| `platform_admin` | Platform administrator | Approves institutions, manages crypto policy versions, signs directory/status lists, holds platform keys, seals audit epochs, publishes risk models, runs benchmarks, security tests and the fuzzer, uses demo tools. Belongs to the seeded institution `platform`. |
| `inst_admin` | Institution administrator | Manages own institution's users, keys, approval policies, send permissions requests, archive sealing, migration, monitor checks (key transparency and audit seals), CBOM export. |
| `officer` | Approving officer (Registrar, Dean, Controller, …) | Holds an `officer_role` label and own officer keys; signs approvals; otherwise read access to own institution's documents. |
| `staff` | Operational staff | Uploads, sends, batch-issues, issues structured records, accepts/verifies/downloads received documents, signs receipts. |
| `auditor` | Read-only auditor | Reads audit log and audit seals, transparency dashboard, risk/exposure and CBOM, benchmarks, document metadata (never plaintext). |
| *(public)* | Third-party verifier | Unauthenticated: public health, public key-status list, stateless bundle/proof verification endpoints. |

**Permission codes**

| Code | Meaning |
|---|---|
| `institution.register` | Register an institution (public) |
| `institution.review` | Approve / reject / suspend / reinstate institutions |
| `institution.view_all` | List all institutions |
| `send_permission.manage` | Set which institution may send to which |
| `user.manage_own` | Create/edit users of own institution |
| `user.manage_all` | Create/edit users of any institution |
| `key.view_directory` | Read directory entries and status lists |
| `key.manage_own` | Generate/rotate/revoke own institution keys |
| `key.unlock_own` | Unlock own key files with passphrase |
| `key.admin` | Issue directory signatures and status lists; manage platform keys |
| `doc.upload` | Create documents (upload) |
| `doc.send` | Encrypt, sign and send a document |
| `doc.view_box` | View own inbox/outbox metadata |
| `doc.recipient_actions` | Accept, reject, verify, download plaintext of received documents |
| `doc.revoke` | Revoke a document the institution sent |
| `approval.policy_manage` | Create/edit approval policies |
| `approval.sign` | Sign or reject as an officer |
| `receipt.sign` | Sign delivery/verification receipts |
| `policy.view` | View policy versions and profiles |
| `policy.manage` | Create policy versions, activate/lift emergency mode |
| `archive.view` | View evidence records and seal chains |
| `archive.seal` | Seal or renew archival seals |
| `bundle.export` | Export offline verification bundles |
| `migration.run` | Preview/run envelope migration |
| `batch.issue` | Issue Merkle-batch-signed documents |
| `record.issue` | Issue structured (redactable) records |
| `disclosure.export` | Build redacted proof bundles |
| `tlog.view` | View transparency log, proofs, heads |
| `tlog.monitor` | Run the institution monitor, post heads |
| `tlog.attack_sim` | Run/restore the key-swap attack simulation (demo) |
| `audit.view_own` | Read audit entries of own institution |
| `audit.view_all` | Read all audit entries |
| `audit.verify` | Run the audit chain and epoch-seal integrity checks |
| `audit.seal` | Seal the pending audit entries into a signed epoch now (A9) |
| `benchmark.view` | View benchmark results |
| `benchmark.run` | Start benchmark runs |
| `securitytest.run` | Run the adversarial security suite (C12) and the package fuzzer (A11) |
| `risk.view` | View risk assessments, the exposure score and risk models (A10) |
| `risk.manage` | Publish a new signed risk model version (A10) |
| `cbom.export` | Export the cryptographic bill of materials (A10) |
| `alerts.view_own` | See alerts for own institution |
| `admin.demo_tools` | Use demo-only endpoints (requires `DEMO_MODE=true`) |

**RBAC matrix** (✓ = allowed, — = denied; PA = platform_admin, IA = inst_admin, OF = officer, ST = staff, AU = auditor)

| Permission | PA | IA | OF | ST | AU |
|---|---|---|---|---|---|
| `institution.register` | public | public | public | public | public |
| `institution.review` | ✓ | — | — | — | — |
| `institution.view_all` | ✓ | — | — | — | — |
| `send_permission.manage` | ✓ | — | — | — | — |
| `user.manage_own` | ✓ | ✓ | — | — | — |
| `user.manage_all` | ✓ | — | — | — | — |
| `key.view_directory` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `key.manage_own` | ✓ | ✓ | — | — | — |
| `key.unlock_own` | ✓ | ✓ | ✓ (own officer keys only) | ✓ | — |
| `key.admin` | ✓ | — | — | — | — |
| `doc.upload` | — | ✓ | — | ✓ | — |
| `doc.send` | — | ✓ | — | ✓ | — |
| `doc.view_box` | ✓ (metadata, all) | ✓ | ✓ | ✓ | ✓ (metadata) |
| `doc.recipient_actions` | — | ✓ | — | ✓ | — |
| `doc.revoke` | ✓ | ✓ | — | ✓ | — |
| `approval.policy_manage` | — | ✓ | — | — | — |
| `approval.sign` | — | — | ✓ | — | — |
| `receipt.sign` | — | ✓ | — | ✓ | — |
| `policy.view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `policy.manage` | ✓ | — | — | — | — |
| `archive.view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `archive.seal` | ✓ | ✓ | — | — | — |
| `bundle.export` | ✓ | ✓ | — | ✓ | ✓ |
| `migration.run` | — | ✓ | — | — | — |
| `batch.issue` | — | ✓ | — | ✓ | — |
| `record.issue` | — | ✓ | — | ✓ | — |
| `disclosure.export` | — | ✓ | — | ✓ | — |
| `tlog.view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `tlog.monitor` | ✓ | ✓ | — | — | ✓ |
| `tlog.attack_sim` | ✓ | — | — | — | — |
| `audit.view_own` | ✓ | ✓ | — | — | ✓ |
| `audit.view_all` | ✓ | — | — | — | — |
| `audit.verify` | ✓ | ✓ | — | — | ✓ |
| `audit.seal` | ✓ | — | — | — | — |
| `benchmark.view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `benchmark.run` | ✓ | — | — | — | — |
| `securitytest.run` | ✓ | — | — | — | — |
| `risk.view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `risk.manage` | ✓ | — | — | — | — |
| `cbom.export` | ✓ | ✓ | — | — | ✓ |
| `alerts.view_own` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `admin.demo_tools` | ✓ | — | — | — | — |

**Enforcement rules**

- Permissions are checked **server-side on every operation** with the FastAPI dependency `require(permission)`. Frontend hiding is cosmetic only.
- An `inst_admin`/`staff`/`officer`/`auditor` can only touch rows whose `institution_id` equals their own (or documents where their institution is sender or a recipient). Violations return `403 FORBIDDEN_CROSS_INSTITUTION`.
- A user whose institution is not `approved` can log in but every non-read endpoint returns `403 INSTITUTION_NOT_APPROVED`.
- `officer` users additionally require a non-null `officer_role` that appears in their institution's `officer_roles_json`.

### 1.4 System Architecture

```mermaid
flowchart LR
  subgraph Browser
    UI[React SPA<br/>Vite + TS + Tailwind]
  end
  subgraph Backend[FastAPI backend - one process]
    API[Routers /api/v1]
    SVC[Services]
    CORE[pqdx_core<br/>canonical, merkle, envelope_core,<br/>audit_epoch, scoring, risk,<br/>fuzz_core, algorithms]
    KS[KeyVault<br/>keystore + unlock cache]
    WRK[Background workers<br/>renewal, status list, expiry,<br/>audit epoch sealer]
    DAL[DAL: Database + Storage interfaces]
  end
  subgraph Local
    SQLITE[(SQLite)]
    FS[(Local package storage)]
    KFILES[(keystore/ folders<br/>passphrase-protected key files)]
    MON[(institution monitor state<br/>keystore/<inst>/monitor/<br/>last_sth.json, last_audit_seal.json)]
  end
  subgraph Cloud[Cloudflare - extension E5]
    WORKER[Worker proxy<br/>bearer auth]
    D1[(D1)]
    R2[(R2 private bucket)]
  end
  CLI[pqdx-verify CLI<br/>offline verifier]
  UI -->|HTTPS REST + JWT| API
  API --> SVC --> CORE
  SVC --> KS --> KFILES
  SVC --> DAL
  WRK --> SVC
  DAL --> SQLITE
  DAL --> FS
  DAL -.->|DB_BACKEND=d1 / STORAGE_BACKEND=r2| WORKER --> D1
  WORKER --> R2
  SVC --> MON
  CLI --> CORE
```

ASCII equivalent:

```
 Browser (React SPA) ──HTTPS/JWT──► FastAPI routers ──► services ──► pqdx_core (pure crypto/protocol code)
                                         │                 │
                                         │                 ├─► KeyVault ──► keystore/<institution>/*.keyfile (Argon2id + AES-GCM)
                                         │                 ├─► monitor state  keystore/<institution>/monitor/last_sth.json, last_audit_seal.json
                                         │                 └─► DAL ──► SQLite  | local package dir
                                         │                            └─(config switch)─► Worker proxy ─► D1 | R2
                                         └─► background workers (seal renewal scan, status-list issuance, key-expiry sweep, audit epoch sealer)
 pqdx-verify CLI (offline) ──► pqdx_core only (no network, no database)
```

**Data flow for the central operation (send → verify):**

1. Sender uploads the file → server validates it and computes SHA-256. The unencrypted draft is kept **only on the local disk** in `DRAFT_STORAGE_DIR` (file mode `0600`, never uploaded to R2 or D1) and is deleted when the document is sent, revoked, or after `DRAFT_TTL_HOURS` (see C4).
2. Sender prepares the document (recipients, profile, retention period) → the risk engine (A10) recommends and enforces a profile → the server fixes the manifest. If an approval policy applies, officers co-sign the manifest hash. On send: policy check → recipient key lookup → origin signature(s) → KEM encapsulation per recipient → HKDF → DEK wrap → chunked AES-256-GCM → package stored → audit event → inbox entry.
3. Recipient accepts → verify (decapsulate, decrypt, key-status/transparency checks, signature, co-signature threshold, hash) → report → optional receipt.
4. Every step above appends an audit entry; the epoch sealer (A9) periodically signs the pending entries as a Merkle epoch, from which a short offline inclusion proof can be exported for any event.

### 1.5 Tech Stack & Versions

Versions are the **tested baseline**. If a pinned version is unavailable from the package index, use the nearest patch release of the same minor version and record it in `docs/DEVIATIONS.md`. Exception: `liboqs-python` MUST be `>=0.16.0.2` (AD-18).

**Runtime & OS**

| Item | Version |
|---|---|
| OS (developer machine) | Ubuntu 24.10, 64-bit (Intel Core i3-N305, 8 GB RAM) — also works in WSL2 |
| Python | 3.12.7 |
| Node.js | 22.x LTS (>= 22.12) with npm 10.x |
| SQLite | the version bundled with Python 3.12 (>= 3.45) |
| liboqs (C library) | built automatically by `liboqs-python` on first import (needs `cmake`, `git`, a C compiler, `libssl-dev`) |

**Backend (`backend/requirements.txt`)**

```text
fastapi==0.115.0
uvicorn[standard]==0.30.6
pydantic==2.9.2
pydantic-settings==2.5.2
email-validator==2.2.0
python-multipart==0.0.12
aiosqlite==0.20.0
httpx==0.27.2
boto3==1.35.0
cryptography==42.0.5
argon2-cffi==23.1.0
PyJWT==2.9.0
liboqs-python==0.16.0.2
reportlab==4.2.2
```

```text
# backend/requirements-dev.txt
-r requirements.txt
pytest==8.3.3
pytest-asyncio==0.24.0
hypothesis==6.112.1
locust==2.31.8
ruff==0.6.9
mypy==1.11.2
```

**Frontend (`frontend/package.json` pins)**

| Package | Version |
|---|---|
| react, react-dom | 18.3.1 |
| typescript | 5.6.3 |
| vite | 5.4.9 |
| @vitejs/plugin-react | 4.3.2 |
| tailwindcss, postcss, autoprefixer | 3.4.14, 8.4.47, 10.4.20 |
| react-router-dom | 6.27.0 |
| @tanstack/react-query | 5.59.16 |
| recharts | 2.13.0 |
| lucide-react | 0.454.0 |
| zod | 3.23.8 |
| vitest, @testing-library/react, @testing-library/user-event, jsdom | 2.1.3, 16.0.1, 14.5.2, 25.0.1 |
| @playwright/test | 1.48.1 |

**Cloud (extension E5 only)**

| Item | Version |
|---|---|
| wrangler | 3.84.0 |
| Worker language | TypeScript 5.6.3, compatibility_date `2024-10-01` |
| Services | Cloudflare D1 (SQLite-compatible), R2 (S3-compatible), Workers |

**Packages in the repository**

| Package | Path | Depends on | Purpose |
|---|---|---|---|
| `pqdx_core` | `backend/pqdx_core/` | `cryptography`, `liboqs-python` | Pure protocol/crypto code. No database, no web. Shared by the backend and the CLI. |
| `app` | `backend/app/` | `pqdx_core`, FastAPI | Web application, services, DAL. |
| `pqdx_verify` | `backend/pqdx_verify/` | `pqdx_core` only | Offline verification CLI (E3). |
| `frontend` | `frontend/` | — | React SPA. |
| `cloud/worker` | `cloud/worker/` | wrangler | Cloudflare Worker proxy (E5). |

Install the Python packages in editable mode: `pip install -e backend` (the `pyproject.toml` in section 2 declares `pqdx_core`, `app` and `pqdx_verify` as packages and the console script `pqdx-verify`).

---

## 2. Repository & Directory Structure

Create this tree exactly. Directories marked *(gitignored)* MUST appear in `.gitignore`.

```text
pqdx/
├── MASTER_SPEC.md                      # this file
├── README.md                           # 1-page quick start (copy of section 3.3)
├── Makefile                            # make setup | dev | test | bench | demo | lint
├── .gitignore
├── .env.example                        # section 3.1
├── .env.test                           # test overrides (MAX_UPLOAD_BYTES=26214400, DB in tmp dir)
├── docker-compose.yml                  # optional: backend + frontend containers
├── docs/
│   ├── DEVIATIONS.md                   # every deviation from this spec, with reason
│   ├── ARCHITECTURE.md                 # copy of section 1.4 + threat model
│   ├── THREAT_MODEL.md                 # assets, attackers, mitigations, limitations
│   ├── USER_ADMIN_GUIDE.md             # user and administrator guide (deliverable)
│   ├── DEMO_SCRIPT.md                  # teacher demo script generated from section 5 (D1)
│   └── BENCHMARK_REPORT.md             # filled after running benchmarks
├── backend/
│   ├── pyproject.toml                  # packages: pqdx_core, app, pqdx_verify; script: pqdx-verify
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   ├── pqdx_core/                      # PURE protocol code - no DB, no FastAPI imports
│   │   ├── __init__.py
│   │   ├── canonical.py                # VERBATIM from 5.0.3 (strict b64u_decode / hex_decode, AD-28)
│   │   ├── merkle.py                   # VERBATIM from 5.0.8
│   │   ├── envelope_core.py            # VERBATIM from 5.0.9
│   │   ├── algorithms.py               # algorithm registry + liboqs/cryptography adapters (5.0.2)
│   │   ├── profiles.py                 # profile registry (5.0.5)
│   │   ├── manifest.py                 # manifest builder/validator (5.0.6)
│   │   ├── package.py                  # package v2 build/parse (5.0.7)
│   │   ├── signing.py                  # composite sign/verify over profile components (5.0.4)
│   │   ├── keyfile.py                  # key file encrypt/decrypt (5.0.10)
│   │   ├── policy_rules.py             # in-force policy + downgrade rules (5.0.11)
│   │   ├── cosign.py                   # t-of-n threshold evaluation (A3)
│   │   ├── batch.py                    # Merkle batch signing proofs (A5)
│   │   ├── redaction.py                # salted-leaf records + disclosure bundles (A6)
│   │   ├── tlog.py                     # STH format, inclusion/consistency helpers (A7)
│   │   ├── evidence.py                 # evidence record + seal chain validation (A2)
│   │   ├── bundle.py                   # offline bundle build + verify (E3)
│   │   ├── audit_epoch.py              # VERBATIM from A9: epoch seals, event proofs, seal chain, seal monitor progress
│   │   ├── scoring.py                  # VERBATIM from A10: algorithm facts, weights, log-scale scoring, Pareto front
│   │   ├── risk.py                     # VERBATIM from A10: Mosca tiers, advisor, exposure score, CBOM builder
│   │   ├── fuzz_core.py                # VERBATIM from A11: operator catalogue, mutation helpers, verdicts, matrix
│   │   └── verify.py                   # full package verification algorithm (5.0.12)
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                     # create_app(), lifespan (startup checks, workers)
│   │   ├── config.py                   # Settings (pydantic-settings), section 3.1
│   │   ├── deps.py                     # get_db, get_storage, current_user, require(permission)
│   │   ├── core/
│   │   │   ├── clock.py                # utc_now(), utc_now_iso(); injectable for tests
│   │   │   ├── ids.py                  # new_id() -> str(uuid4)
│   │   │   ├── errors.py               # ApiError + registry from 5.0.13
│   │   │   ├── logging.py              # JSON logging, secret redaction
│   │   │   ├── ratelimit.py            # sliding-window limiter
│   │   │   ├── security.py             # password hashing, JWT, refresh tokens
│   │   │   └── permissions.py          # permission codes + role matrix from 1.3
│   │   ├── db/
│   │   │   ├── base.py                 # Database protocol, Stmt dataclass
│   │   │   ├── sqlite.py               # aiosqlite implementation
│   │   │   ├── d1.py                   # Worker-proxy implementation (E5)
│   │   │   ├── factory.py              # get_database(settings)
│   │   │   ├── migrator.py             # applies migrations/*.sql in order
│   │   │   └── migrations/
│   │   │       └── 0001_init.sql       # section 4.2 (verbatim)
│   │   ├── storage/
│   │   │   ├── base.py                 # ObjectStorage protocol
│   │   │   ├── local.py
│   │   │   ├── r2.py                   # Worker-proxy implementation (E5)
│   │   │   └── factory.py
│   │   ├── repositories/               # one module per aggregate: SQL only
│   │   │   ├── institutions.py  users.py  sessions.py  send_permissions.py  keys.py
│   │   │   ├── status_lists.py  policies.py  approval_policies.py  documents.py
│   │   │   ├── recipients.py  key_wraps.py  signatures.py  approvals.py  receipts.py
│   │   │   ├── verifications.py  audit.py  batches.py  records.py  evidence.py
│   │   │   ├── seals.py  tlog.py  migrations_repo.py  bundles.py  benchmarks.py
│   │   │   └── security_tests.py  alerts.py  revocations.py  attack_sims.py
│   │   │   audit_epochs.py  risk.py  fuzz.py
│   │   ├── services/
│   │   │   ├── auth_service.py  institution_service.py  user_service.py
│   │   │   ├── key_vault.py            # unlock cache + key file access
│   │   │   ├── key_service.py          # generate/rotate/revoke + directory signing
│   │   │   ├── directory_service.py    # directory entries + status lists
│   │   │   ├── document_service.py     # upload, drafts, listing
│   │   │   ├── send_service.py         # the send pipeline
│   │   │   ├── transfer_service.py     # accept/reject/state machine
│   │   │   ├── verify_service.py       # recipient verification + report
│   │   │   ├── approval_service.py  receipt_service.py  policy_service.py
│   │   │   ├── archive_service.py  migration_service.py  batch_service.py
│   │   │   ├── record_service.py  disclosure_service.py
│   │   │   ├── transparency_service.py # log engine
│   │   │   ├── monitor_service.py      # institution-side monitor
│   │   │   ├── audit_service.py  benchmark_service.py  security_test_service.py
│   │   │   ├── alert_service.py  bundle_service.py  report_service.py  demo_service.py
│   │   │   ├── audit_epoch_service.py  audit_seal_monitor.py      # A9
│   │   │   ├── risk_service.py  cbom_service.py                    # A10
│   │   │   ├── fuzz_service.py  index_service.py                   # A11
│   │   ├── routers/                    # one file per tag in section 6
│   │   │   ├── auth.py  institutions.py  users.py  keys.py  documents.py
│   │   │   ├── approvals.py  receipts.py  policy.py  archive.py  bundles.py
│   │   │   ├── migration.py  batches.py  records.py  transparency.py  audit.py
│   │   │   ├── benchmarks.py  security_tests.py  alerts.py  dashboard.py
│   │   │   ├── risk.py  assurance.py   # A10 (risk, cbom) and A11 (fuzz, index); audit/epochs lives in audit.py
│   │   │   ├── public.py  admin.py
│   │   ├── schemas/                    # Pydantic models, names from section 6.2
│   │   └── workers/
│   │       ├── scheduler.py            # asyncio loop that runs the four workers
│   │       ├── renewal_worker.py       # seal renewal scan (A2)
│   │       ├── status_list_worker.py   # reissues key-status list (E3)
│   │       ├── expiry_worker.py        # marks expired keys, raises alerts (C3)
│   │       └── epoch_worker.py         # seals pending audit entries into epochs (A9); also runs the daily exposure alert check (A10)
│   ├── pqdx_verify/                    # offline CLI (E3)
│   │   ├── __init__.py
│   │   └── cli.py                      # argparse entry point, section E3
│   ├── scripts/
│   │   ├── bootstrap_platform.py       # creates platform institution, admin, platform keys
│   │   ├── seed_demo.py                # section 4.4
│   │   ├── pqdx_benchmark.py           # the already-tested smoke test (kept as a standalone tool)
│   │   └── run_dev.sh
│   └── tests/
│       ├── conftest.py
│       ├── ref/test_ref.py             # VERBATIM reference tests (section 8.1)
│       ├── ref/test_ref_assurance.py   # VERBATIM reference tests of A9, A10, A11 (section 8.1)
│       ├── unit/                       # section 8.2
│       ├── integration/                # section 8.3
│       ├── security/                   # section 8.4 (adversarial)
│       └── load/locustfile.py          # section 8.6
├── frontend/
│   ├── package.json  tsconfig.json  vite.config.ts  tailwind.config.ts  postcss.config.js  index.html
│   ├── playwright.config.ts
│   ├── e2e/                            # Playwright specs, one per feature (section 8.5)
│   └── src/
│       ├── main.tsx  App.tsx  routes.tsx
│       ├── api/                        # client.ts (fetch wrapper), one module per router
│       ├── auth/                       # AuthContext, RequireRole, token refresh
│       ├── components/
│       │   ├── ui/                     # Button, Card, Badge, Chip, Modal, Toast, Tabs, ProgressBar, Skeleton, EmptyState, ErrorState, CodeBlock, CopyButton, Stepper, ConfirmDialog
│       │   ├── layout/                 # AppShell, Sidebar, Topbar, AdvancedSecurityNav
│       │   ├── charts/                 # BarCompare, LineSeries, SizeTimeChart, ScatterBubble, RadarMini, DonutGauge
│       │   └── crypto/                 # MerkleTree (SVG), ProofChecklist, ChainTimeline, EnvelopeHeader, RedactedField, EpochTimeline, MoscaGauge, ExposureGauge, ComplianceMatrix, ByteDiff
│       ├── pages/
│       │   ├── auth/ (Login, RegisterInstitution)
│       │   ├── dashboard/ (Dashboard)
│       │   ├── admin/ (Institutions, SendPermissions, Users, PolicyCenter, Benchmarks, SecurityTests, SystemInfo)
│       │   ├── keys/ (KeyDirectory, MyKeys, GenerateKey)
│       │   ├── documents/ (Outbox, Inbox, UploadWizard, SendDialog, DocumentDetail, VerificationReport)
│       │   ├── advanced/ (PolicyCenter, Archive, Approvals, EnvelopeInspector, MigrationWizard, BatchIssue, DisclosureBuilder, KeyTransparency, AuditSeals, RiskAdvisor, CryptoInventory, AssuranceLab)
│       │   ├── audit/ (AuditLog)
│       │   └── demo/ (DemoCenter)
│       ├── hooks/  lib/  styles/
│       └── types/                      # TypeScript types mirroring section 6.2 schemas
├── cloud/
│   └── worker/                         # Cloudflare Worker proxy (E5)
│       ├── wrangler.toml
│       ├── package.json  tsconfig.json
│       ├── schema/0001_init.sql        # identical copy of backend migration
│       └── src/index.ts
├── keystore/        (gitignored)       # keystore/<institution_slug>/{keys,officers/<user_id>,monitor}/
├── data/            (gitignored)       # data/pqdx.sqlite3, data/packages/, data/drafts/, data/bundles/
└── logs/            (gitignored)
```

**Rules**

- `pqdx_core` MUST NOT import from `app`, FastAPI, Pydantic settings or any database module.
- `repositories/*` contain SQL strings and nothing else (no business logic). `services/*` contain business logic and call repositories and `pqdx_core`. `routers/*` only parse requests, call one service method, and shape responses.
- Every router function declares its permission with `Depends(require("<permission.code>"))`.

---

## 3. Environment & Configuration

### 3.1 `.env.example`

Copy to `.env`. Types: `str`, `int`, `bool` (`true`/`false`), `url`, `path`, `csv`. "Req" = required.

```dotenv
# ---------- General ----------
APP_ENV=dev                         # str  | dev, test or demo | Req | selects logging verbosity and safety checks
DEMO_MODE=true                      # bool | Req | enables /admin/demo/* endpoints and Demo Center actions
LOG_LEVEL=INFO                      # str  | Opt | DEBUG, INFO, WARNING, ERROR
API_HOST=127.0.0.1                  # str  | Opt
API_PORT=8000                       # int  | Opt
FRONTEND_ORIGIN=http://localhost:5173   # url | Req | the only CORS-allowed origin

# ---------- Secrets (bootstrap) ----------
SECRET_KEY=change-me-with-64-random-hex-chars   # str | Req | HS256 JWT secret, MUST be >= 32 bytes; generate: python -c "import secrets;print(secrets.token_hex(32))"
PLATFORM_ADMIN_EMAIL=admin@pqdx.local           # str | Req (first run) | email of the seeded platform_admin
PLATFORM_ADMIN_PASSWORD=ChangeMe-Admin-2026!    # str | Req (first run) | >= 12 chars; used only by bootstrap_platform.py
PLATFORM_KEY_PASSPHRASE=change-me-platform-key-passphrase  # str | Req | passphrase of the platform key files (admin_sig, tlog_sig, archive_sig); unlocked at startup

# ---------- Auth ----------
ACCESS_TOKEN_TTL_MINUTES=15         # int | Opt
REFRESH_TOKEN_TTL_DAYS=7            # int | Opt
PASSWORD_MIN_LENGTH=12              # int | Opt
LOGIN_MAX_FAILURES=5                # int | Opt | consecutive failures before lock
LOGIN_LOCK_MINUTES=15               # int | Opt
RATE_LIMIT_LOGIN_PER_MIN=10         # int | Opt | per IP
RATE_LIMIT_DEFAULT_PER_MIN=120      # int | Opt | per authenticated user per minute
RATE_LIMIT_HEAVY_PER_MIN=10         # int | Opt | send, batch, migration, benchmark, security tests

# ---------- Storage and database ----------
DB_BACKEND=sqlite                   # str  | Req | sqlite or d1
SQLITE_PATH=./data/pqdx.sqlite3     # path | Req when DB_BACKEND=sqlite
STORAGE_BACKEND=local               # str  | Req | local or r2
LOCAL_STORAGE_DIR=./data/packages   # path | Req when STORAGE_BACKEND=local
DRAFT_STORAGE_DIR=./data/drafts     # path | Req | unencrypted drafts, local only, files created with mode 0600, deleted at send/revoke/TTL
DRAFT_TTL_HOURS=24                  # int | Opt | a sweeper deletes drafts older than this
BUNDLE_STORAGE_DIR=./data/bundles   # path | Req | exported offline bundles (always local)
KEYSTORE_DIR=./keystore             # path | Req | root of per-institution key folders

# ---------- Cryptography ----------
KEY_UNLOCK_TTL_SECONDS=900          # int | Opt | decrypted keys are dropped from memory after this
KEY_DEFAULT_VALIDITY_DAYS=365       # int | Opt | valid_until for new institution keys
ARCHIVE_KEY_VALIDITY_DAYS=1825      # int | Opt | valid_until for the platform archive_sig key (5 years)
CHUNK_SIZE_BYTES=262144             # int | Opt | AES-GCM chunk size (256 KiB)
ARGON2_TIME_COST=3                  # int | Opt | key file KDF
ARGON2_MEMORY_KIB=65536             # int | Opt | key file KDF (64 MiB)
ARGON2_PARALLELISM=1                # int | Opt
STATUS_LIST_VALIDITY_HOURS=24       # int | Opt | validity window of the signed key-status list
SEAL_RENEWAL_WINDOW_DAYS=90         # int | Opt | a seal is "renewal due" when its key expires within this window
TLOG_WITNESS_ENABLED=false          # bool | Opt | second ML-DSA cosignature on tree heads (witness key under keystore/witness/)

# ---------- Documents ----------
MAX_UPLOAD_BYTES=1048576            # int | Opt | 1 MiB demo cap (AD-03)
ALLOWED_EXTENSIONS=pdf,txt,png,jpg,jpeg,json,csv   # csv | Opt
ALLOWED_MIME_TYPES=application/pdf,text/plain,image/png,image/jpeg,application/json,text/csv   # csv | Opt
MAX_RECIPIENTS_PER_DOCUMENT=20      # int | Opt
MAX_BATCH_DOCUMENTS=200             # int | Opt
MAX_BATCH_TOTAL_BYTES=26214400      # int | Opt
MAX_RECORD_FIELDS=64                # int | Opt
MANIFEST_MAX_AGE_HOURS=72           # int | Opt | a prepared manifest older than this cannot be sent (409 MANIFEST_STALE)

# ---------- Benchmarks ----------
BENCH_DEFAULT_RUNS=30               # int | Opt
BENCH_DEFAULT_SIZES=102400,1048576  # csv of int | Opt
AUDIT_BENCH_SIZES=1000,5000,10000,50000   # csv of int | Opt | log sizes of the A9 benchmark category (each 100..200000)

# ---------- Audit epochs, risk engine and assurance lab (A9, A10, A11) ----------
AUDIT_EPOCH_MAX_EVENTS=100          # int | Opt | seal when this many unsealed audit entries are pending (1..10000)
AUDIT_EPOCH_MAX_MINUTES=10          # int | Opt | seal when the oldest unsealed entry is this old; 0 disables the time trigger
AUDIT_PROOF_MAX_EVENTS=10           # int | Opt | maximum audit proofs per offline bundle / per document proof listing (1..50)
RISK_ENFORCEMENT=enforce            # str  | Opt | enforce (default), advise or off; see R-POL-9 in 5.0.11
FUZZ_RANDOM_MUTANTS=200             # int | Opt | random bit-flip mutants per profile for operator FZ-18 (1..2000)
FUZZ_MAX_SECONDS=120                # int | Opt | wall-clock budget of one fuzz run (10..1800)
FUZZ_DEFAULT_SEED=20261223          # int | Opt | seed used when a run does not supply one

# ---------- Cloud extension E5 (required only if DB_BACKEND=d1 or STORAGE_BACKEND=r2) ----------
CLOUD_WORKER_URL=https://pqdx-proxy.<your-subdomain>.workers.dev   # url | Req for cloud | Worker base URL
CLOUD_WORKER_TOKEN=                 # str | Req for cloud | bearer token (>= 32 random bytes) shared with the Worker secret
CLOUD_REQUEST_TIMEOUT_SECONDS=15    # int | Opt
CLOUD_MAX_RETRIES=3                 # int | Opt | exponential backoff 0.5s, 1s, 2s
```

`frontend/.env`:

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1   # url | Req
VITE_DEMO_MODE=true                              # bool | Opt | shows the Demo Center nav item
```

`.env.test` overrides: `APP_ENV=test`, `DEMO_MODE=true`, `SQLITE_PATH=` a pytest tmp path, `MAX_UPLOAD_BYTES=26214400`, `ARGON2_TIME_COST=1`, `ARGON2_MEMORY_KIB=8192` (fast tests), `KEYSTORE_DIR`, `LOCAL_STORAGE_DIR`, `DRAFT_STORAGE_DIR`, `BUNDLE_STORAGE_DIR` = tmp paths, `RISK_ENFORCEMENT=off` (ordinary tests keep the policy default profile; the A10 tests switch to `enforce` with the fixture `risk_enforcement`), `AUDIT_EPOCH_MAX_MINUTES=0` (tests seal explicitly), `AUDIT_BENCH_SIZES=1000,5000`, `FUZZ_RANDOM_MUTANTS=20`, `FUZZ_MAX_SECONDS=60`.

**Settings validation (`app/config.py`)** — the application MUST refuse to start (exit code 2, message naming the variable) when:

1. `SECRET_KEY` is shorter than 32 bytes or equals the example value while `APP_ENV != test`;
2. `DB_BACKEND=d1` or `STORAGE_BACKEND=r2` and `CLOUD_WORKER_URL`/`CLOUD_WORKER_TOKEN` is empty;
3. `MAX_UPLOAD_BYTES` < 1 or > 104,857,600;
4. `CHUNK_SIZE_BYTES` < 4096 or > 8,388,608;
5. any directory variable points to a path outside the repository root while `APP_ENV=demo` (prevents accidents);
6. `liboqs-python` is missing or its version string is lower than `0.16.0.2`;
7. `AUDIT_EPOCH_MAX_EVENTS` is outside 1–10,000, `AUDIT_EPOCH_MAX_MINUTES` is negative or above 1,440, `AUDIT_PROOF_MAX_EVENTS` is outside 1–50, `FUZZ_RANDOM_MUTANTS` is outside 1–2,000, `FUZZ_MAX_SECONDS` is outside 10–1,800, any size in `AUDIT_BENCH_SIZES` is outside 100–200,000, or `RISK_ENFORCEMENT` is not one of `enforce`, `advise`, `off`.

### 3.2 Startup sequence (`lifespan`)

1. Load and validate settings.
2. Detect algorithm availability (AD-17); log the enabled list; build the profile registry flags.
3. Create directories (`0700` for keystore, `0750` others).
4. Open the database; run migrations (`app/db/migrator.py`).
5. Verify the platform institution and the three platform keys exist (else exit with the instruction `python scripts/bootstrap_platform.py`).
6. Unlock platform keys using `PLATFORM_KEY_PASSPHRASE` into the in-memory `KeyVault` (never expires).
7. Verify the audit chain tail (last 100 entries); on failure start anyway but create alert `AUDIT_CHAIN_BROKEN` (severity `critical`).
8. If audit epochs exist, verify the signature and the chain link of the latest seal against the stored rows (A9); a failure starts the application anyway but raises the `critical` alert `AUDIT_CHAIN_BROKEN`. Then catch up on any sealing backlog (`AuditEpochService.seal("startup")` until fewer than `AUDIT_EPOCH_MAX_EVENTS` entries are pending).
9. Start the scheduler (four workers: renewal A2, status list E3, expiry C3, epoch sealer A9; the epoch worker also runs the daily exposure check of A10).

### 3.3 Step-by-step local setup (Ubuntu 24.10 / WSL2)

```bash
# 1. System packages (Ubuntu 24.10 reached end of life in 2025: if `apt update` fails with
#    "no longer has a Release file", point apt at old-releases first:
#    sudo sed -i 's|http://\(.*\.\)\?archive.ubuntu.com|http://old-releases.ubuntu.com|g; s|http://security.ubuntu.com|http://old-releases.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources )
sudo apt update
sudo apt install -y build-essential cmake git ninja-build libssl-dev python3-venv python3-pip curl

# 2. Node 22 LTS (via nvm)
curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
source ~/.nvm/nvm.sh && nvm install 22 && nvm use 22

# 3. Clone / create the repository, then backend
cd pqdx/backend
python3 -m venv ../.venv && source ../.venv/bin/activate
pip install --upgrade pip
pip install -r requirements-dev.txt
pip install -e .
# First import compiles liboqs into ~/_oqs (takes several minutes). Verify:
python -c "import oqs; print(oqs.oqs_version(), oqs.oqs_python_version()); print('ML-KEM-768' in oqs.get_enabled_kem_mechanisms(), 'ML-DSA-65' in oqs.get_enabled_sig_mechanisms())"
# Must print: <version> <version> / True True

# 4. Configuration
cp ../.env.example ../.env       # then edit SECRET_KEY and the three PLATFORM_* values
cd .. && mkdir -p data/packages data/drafts data/bundles keystore logs

# 5. Initialize
python backend/scripts/bootstrap_platform.py   # migrates DB, creates platform institution, admin user, platform keys
python backend/scripts/seed_demo.py            # optional: demo institutions, users, keys, sample documents (section 4.4)

# 6. Run backend (terminal 1)
cd backend && uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --reload

# 7. Run frontend (terminal 2)
cd frontend && npm install && npm run dev      # http://localhost:5173

# 8. Verify the build
cd backend && pytest -q                         # all tests green
cd ../frontend && npm run test && npx playwright install chromium && npm run e2e
```

**Optional performance setting** while benchmarking: `echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor` (restore `powersave` afterwards). Record the governor in every benchmark run.

**Makefile targets**: `setup` (steps 3-5), `dev` (runs both servers), `test` (backend + frontend unit), `e2e`, `bench` (CLI benchmark run), `demo` (seed + open Demo Center URL), `lint` (`ruff check`, `mypy backend/app backend/pqdx_core`, `npm run lint`).

---

## 4. Database Design & Data Layer

### 4.1 Entity-Relationship Overview

```mermaid
erDiagram
  institutions ||--o{ users : employs
  institutions ||--o{ keys : owns
  institutions ||--o{ send_permissions : "sender / recipient"
  institutions ||--o{ approval_policies : defines
  users ||--o{ keys : "owns officer keys"
  users ||--o{ sessions : has
  keys ||--o{ document_signatures : "signs with"
  keys ||--o{ tlog_entries : "registered/rotated/revoked events"
  documents ||--o{ document_recipients : "sent to"
  documents ||--o{ key_wraps : "DEK wrapped for"
  documents ||--o{ document_signatures : "origin / cosign / witness"
  documents ||--o{ approvals : requires
  documents ||--o{ receipts : acknowledged-by
  documents ||--o{ verification_results : verified-as
  documents ||--o| batch_proofs : "belongs to batch"
  batches ||--o{ batch_proofs : contains
  documents ||--o| structured_records : "is record"
  documents ||--o{ disclosure_exports : "redacted exports"
  documents ||--o| evidence_records : has
  documents ||--o{ archival_seals : "seal chain"
  envelope_migrations ||--o{ envelope_migration_items : lists
  tlog_entries ||--o{ tlog_sth : "tree heads"
  audit_log ||--o{ audit_epochs : "sealed into seq ranges (A9)"
  risk_models ||--o{ risk_assessments : "assessed under (A10)"
  documents ||--o| risk_assessments : "has one"
  users ||--o{ fuzz_runs : "starts (A11)"
  policies ||--o{ documents : "policy_version"
```

Narrative:

- An **institution** has **users** and **keys**. Keys are never deleted; status changes are recorded (`active`, `retired`, `revoked`, `expired`) so old documents stay verifiable.
- A **document** is created by a sender user. Sending creates one encrypted package object (storage) plus one **document_recipients** row and one current **key_wraps** row per recipient (and one extra wrap for the sender's own copy, `is_sender_copy=1`).
- Signatures (`origin`, `cosign`, `witness`) live in **document_signatures**, one row per signature component.
- Every security event is appended to the hash-chained **audit_log**. Every key lifecycle event is additionally appended to the **tlog_entries** Merkle log.
- **audit_epochs** (A9) holds one signed seal per contiguous range of audit sequence numbers; it never replaces the audit chain and is append-only. **risk_models** (A10) holds signed, versioned Mosca assumptions; **risk_assessments** keeps the single current assessment of each document. **fuzz_runs** (A11) stores the sandbox fuzzer's reports (no real data).

### 4.2 Complete Schema — `backend/app/db/migrations/0001_init.sql`

Conventions: ids are `TEXT` UUID-v4 strings with hyphens; timestamps follow AD-12; booleans are `INTEGER` 0/1; binary data follows AD-13; JSON columns end in `_json` and hold **canonical JSON** (`canonical_json`) when they are signed or hashed, ordinary JSON otherwise. Foreign keys are enforced (`PRAGMA foreign_keys=ON` for SQLite; D1 enforces them by default).

```sql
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
```

**Document types** (fixed registry, enforced by the `CHECK` above): `degree_certificate`, `transcript`, `medical_report`, `financial_statement`, `circular`, `other`.

### 4.3 Migration & Seeding Strategy

**Migrator (`app/db/migrator.py`)**

1. Ensure `schema_migrations` exists.
2. List `app/db/migrations/*.sql` sorted by file name (`NNNN_name.sql`).
3. For each file not yet recorded: compute SHA-256 of the file; execute all statements (split on `;` at line ends, ignoring semicolons inside string literals — the files in this project contain none) as **one atomic batch**; insert `(version, checksum_hex, applied_at)`.
4. If a recorded file's checksum differs from the file on disk → abort startup with `MIGRATION_CHECKSUM_MISMATCH`. Migration files are immutable once applied; schema changes require a new numbered file.
5. For D1, the same SQL is applied through the Worker `/d1/batch` endpoint, and `cloud/worker/schema/0001_init.sql` MUST be byte-identical to `0001_init.sql` (a test compares SHA-256).

**Bootstrap (`scripts/bootstrap_platform.py`)** — idempotent; safe to re-run:

1. Run the migrator.
2. Insert institution `slug=platform`, `name="PQDX Platform"`, `institution_type=platform`, `status=approved` (fixed id `00000000-0000-4000-8000-000000000001`).
3. Insert the `platform_admin` user from `PLATFORM_ADMIN_EMAIL`/`PASSWORD` (Argon2id hash).
4. Generate three platform key files under `keystore/platform/keys/` using `PLATFORM_KEY_PASSPHRASE`: `admin_sig` = ML-DSA-65, `tlog_sig` = ML-DSA-65, `archive_sig` = SLH-DSA-SHA2-128s (skipped with a warning if unavailable: feature A2 is then flagged unavailable). If `TLOG_WITNESS_ENABLED=true` also `witness_sig` = ML-DSA-65 under `keystore/witness/keys/`. Platform keys are registered in `keys` and in the transparency log exactly like institution keys (the first log entries).
5. Insert policy version 1: `allowed_profile_ids` = ids of all profiles with `enabled_by_build=1` **except** 4 and 5 are listed only when enabled; `default_profile_id=2`; `min_rank=10`; `emergency_mode=0`; `effective_from=now`; signed with `admin_sig`.
6. Issue the first key-status list and tree head.
7. Insert risk model version 1 = `DEFAULT_MODEL` of `risk.py` (A10), signed with `admin_sig` (label `risk-model/v2`).
8. Append audit events `platform.bootstrapped`. (No audit epoch is sealed at bootstrap; the epoch worker seals when its trigger fires.)

**Demo seed (`scripts/seed_demo.py`)** — idempotent (skips existing slugs/emails). Requires `DEMO_MODE=true`. All demo user passwords are `Demo-Pass-2026!`; all demo key-file passphrases are `demo-key-passphrase`.

| Institution (slug) | Type | Users (email → role) |
|---|---|---|
| `college-a` "Government College A" | college | `admin@college-a.test` inst_admin; `staff@college-a.test` staff; `registrar@college-a.test` officer (Registrar); `dean@college-a.test` officer (Dean); `controller@college-a.test` officer (Controller); `auditor@college-a.test` auditor |
| `hospital-b` "City Hospital B" | hospital | `admin@hospital-b.test` inst_admin; `staff@hospital-b.test` staff; `auditor@hospital-b.test` auditor |
| `university-c` "State University C" | university | `admin@university-c.test` inst_admin; `staff@university-c.test` staff; officers `registrar@university-c.test` (Registrar), `controller@university-c.test` (Controller) |

Steps:

1. Create the institutions as `approved` and the users above.
2. Create send permissions: all ordered pairs among the three demo institutions = allowed.
3. For each institution generate keys (all registered in the directory and the transparency log): `kem` for X25519, ML-KEM-512/768/1024; `sig` for ECDSA-P256, ML-DSA-44/65/87; plus standby keys (`is_standby=1`) for HQC-192 (`kem`) and SLH-DSA-SHA2-128s (`sig`) when enabled by the build. Officer users additionally get `officer_sig` keys for ECDSA-P256, ML-DSA-65, ML-DSA-87 (so approvals also work for the profiles the risk engine recommends for long-lived documents, A10) and a standby SLH-DSA-SHA2-128s.
4. Approval policy for `college-a`: `document_type=degree_certificate`, `threshold_t=2`, roles `["Registrar","Dean","Controller"]`.
5. Create five small sample documents (each <= 20 KB: one `.txt` circular and four minimal PDFs generated with `reportlab`) and send two of them (`college-a` → `hospital-b` circular under profile 2; `university-c` → `college-a` transcript under profile 3) so inbox/outbox are never empty in the demo.
6. Create one structured record document (`transcript` for a student with 7 fields: `student_name`, `roll_number`, `programme`, `subject_marks`, `final_grade`, `credits`, `status`) in `university-c` and send it to `college-a` under profile 3 (`HYBRID`; a transcript has a 50-year shelf life, so the risk engine does not accept profile 2 for it, A10), for the Disclosure Builder demo.
7. Create **legacy classical documents** for the Risk Advisor and CBOM demos (A10): three additional documents sent under profile 1 (`CLASSICAL`) with the enforcement override `off` and a `risk_assessments` row (`enforcement='off'`, `compliant=0`): a `medical_report` (`college-a` → `hospital-b`, shelf life 30), a `transcript` (`university-c` → `college-a`, shelf life 50) and a `financial_statement` (`college-a` → `university-c`, shelf life 10). They are sent *now* (no back-dating, so every verification check stays valid); with the default risk model their exposure is already at the cap, so the Quantum Exposure Score is non-zero out of the box.
8. Run one benchmark smoke run (`runs=10`, sizes `102400`, all enabled profiles, `include_audit=true`) so the Benchmarks page, the Deployment Index and the advisor have measured data.
9. Append audit event `demo.seeded`, then seal the pending audit entries once (`AuditEpochService.seal("startup")`) so the Audit Seals page is not empty.

**Test database**: every integration test gets a fresh SQLite file from a pytest fixture, migrated from `0001_init.sql`, with the platform bootstrapped using fast Argon2 parameters (`.env.test`).

### 4.4 Data-Access Layer contract

```python
# backend/app/db/base.py
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

@dataclass(frozen=True)
class Stmt:
    sql: str                       # a single SQL statement using ? placeholders only
    params: tuple[Any, ...] = ()

class Database(Protocol):
    async def fetch_one(self, sql: str, params: Sequence[Any] = ()) -> dict | None: ...
    async def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict]: ...
    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int: ...      # returns affected row count
    async def batch(self, statements: Sequence[Stmt]) -> None: ...                 # ATOMIC: all or nothing
    async def close(self) -> None: ...
```

Rules:

- Only `?` placeholders; **never** string-format values into SQL (enforced by a unit test that greps `repositories/` for f-strings containing `SELECT|INSERT|UPDATE|DELETE`).
- All multi-statement writes use `batch()`. There is no `begin/commit` API (D1 has none). Read-then-write sequences that need consistency use a unique-constraint retry loop (see C9 audit append).
- Rows are returned as `dict` with column names as keys. Booleans come back as `int`.
- `D1Database` sends `{"statements":[{"sql": <string>, "params": <list>}]}` to `POST {CLOUD_WORKER_URL}/d1/batch` (writes, atomic) or `/d1/query` (single read) with `Authorization: Bearer {CLOUD_WORKER_TOKEN}`, timeout `CLOUD_REQUEST_TIMEOUT_SECONDS`, retries per `CLOUD_MAX_RETRIES` on network errors and HTTP 502/503/504 only.

```python
# backend/app/storage/base.py
from typing import AsyncIterator, Protocol

class ObjectStorage(Protocol):
    async def put(self, key: str, data: bytes) -> None: ...
    async def put_stream(self, key: str, chunks: AsyncIterator[bytes]) -> int: ...   # returns bytes written; memory stays O(chunk)
    async def get_stream(self, key: str, block_size: int = 65536) -> AsyncIterator[bytes]: ...
    async def get(self, key: str) -> bytes: ...
    async def get_range(self, key: str, start: int, length: int) -> bytes: ...
    async def exists(self, key: str) -> bool: ...
    async def delete(self, key: str) -> None: ...
    async def size(self, key: str) -> int: ...
```

Object keys: `packages/{sender_institution_id}/{document_id}.pqdx` (packages), never anything else. Only encrypted packages are ever written to R2.

---

## 5. Comprehensive Feature Specifications

### 5.0 Shared Technical Specifications (normative for all features)

#### 5.0.1 Conventions

- **IDs**: `new_id()` returns `str(uuid.uuid4())`. `doc_id` is a `documents.id`.
- **Time**: `utc_now_iso()` returns `datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")`. Every service obtains time only from `app.core.clock` so tests can freeze it.
- **Lists**: every list endpoint accepts `limit` (default 25, max 100), `offset` (default 0), `sort` (field name, prefix `-` for descending) and returns `{"items": <list>, "total": <int>, "limit": <int>, "offset": <int>}`.
- **Text limits**: titles 1–200 chars, names 3–120, free-text reasons 3–500. All input strings are stripped; control characters (except `\n`) are rejected with `422`.
- **Hex vs base64url**: hashes are lowercase hex (`*_hex`); keys, ciphertexts and signatures are base64url without padding (`*_b64u`).
- **Rate-limit classes**: `login` (`RATE_LIMIT_LOGIN_PER_MIN`, per IP), `default` (`RATE_LIMIT_DEFAULT_PER_MIN`, per user), `heavy` (`RATE_LIMIT_HEAVY_PER_MIN`, per user) applied to: send, batch issue, migration run, benchmark run, security-test run, record issue.

#### 5.0.2 Algorithm registry (`pqdx_core/algorithms.py`)

Logical algorithm names used everywhere (database, manifests, API):

| Logical name | Kind | Backend | Family | Notes |
|---|---|---|---|---|
| `X25519` | kem | `cryptography` | classical | public key 32 B, secret 32 B (raw), ciphertext = ephemeral public key 32 B, shared secret 32 B |
| `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024` | kem | liboqs | lattice | FIPS 203 |
| `HQC-192` | kem | liboqs | code | optional (A1); availability depends on build |
| `ECDSA-P256` | sig | `cryptography` | classical | public key = X9.62 uncompressed point (65 B); secret key = 32-byte big-endian scalar; signature = ASN.1 DER of ECDSA with SHA-256 (<= 72 B) |
| `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` | sig | liboqs | lattice | FIPS 204 |
| `SLH-DSA-SHA2-128s` | sig | liboqs | hash | FIPS 205, "small signature" parameter set; optional (A1, A2) |

**liboqs name resolution.** For every liboqs-backed algorithm the registry holds an ordered list of acceptable mechanism strings; the first one present in `oqs.get_enabled_kem_mechanisms()` / `oqs.get_enabled_sig_mechanisms()` is used and stored in `keys.liboqs_name`.

```python
LIBOQS_CANDIDATES = {
    "ML-KEM-512": ["ML-KEM-512"], "ML-KEM-768": ["ML-KEM-768"], "ML-KEM-1024": ["ML-KEM-1024"],
    "ML-DSA-44": ["ML-DSA-44"], "ML-DSA-65": ["ML-DSA-65"], "ML-DSA-87": ["ML-DSA-87"],
    "HQC-192": ["HQC-192"],
    "SLH-DSA-SHA2-128s": ["SLH-DSA-SHA2-128s", "SLH_DSA_PURE_SHA2_128S"],
}
```

**Pre-standard names (`Kyber512/768/1024`, `Dilithium2/3/5`, `SPHINCS+-*`) MUST NEVER be accepted.** They are not interoperable with the FIPS algorithms. If only a pre-standard name exists, the algorithm is *unavailable*.

**Lengths.** For liboqs algorithms the exact lengths come from the mechanism's `details` dictionary at startup (`length_public_key`, `length_secret_key`, `length_ciphertext`, `length_shared_secret`, `length_signature`). A startup self-test asserts for the two baseline algorithms: ML-KEM-768 = (public 1184, secret 2400, ciphertext 1088, shared secret 32) and ML-DSA-65 = (public 1952, secret 4032, signature 3309); mismatch aborts startup.

**Adapter interfaces**

```python
class KemAlgorithm(Protocol):
    name: str; family: str
    public_key_len: int; secret_key_len: int; ciphertext_len: int; shared_secret_len: int
    def keygen(self) -> tuple[bytes, bytes]: ...                       # (public_key, secret_key)
    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]: ...    # (ciphertext, shared_secret)
    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes: ...

class SigAlgorithm(Protocol):
    name: str; family: str
    public_key_len: int; secret_key_len: int; signature_len: int | None   # None only for ECDSA-P256 (variable DER)
    max_signature_len: int
    def keygen(self) -> tuple[bytes, bytes]: ...
    def sign(self, secret_key: bytes, message: bytes) -> bytes: ...
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...   # never raises; False on any problem
```

**Rules (MUST)**

1. A **new** `oqs.KeyEncapsulation` / `oqs.Signature` object is created for every operation. The objects are not thread-safe and are never shared or stored globally.
2. Operations run through `await asyncio.to_thread(...)` so the event loop is not blocked.
3. Before `verify`, `encaps` and `decaps`, check `len(public_key)`, `len(ciphertext)`, `len(signature)` against the exact expected lengths (ECDSA: `8 <= len <= 72` and valid DER). A length mismatch returns `False` (verify) or raises `CryptoInputError` (encaps/decaps) **without calling the library**. (AD-18.)
4. Secret keys exist as `bytes` only inside `KeyVault` and the call stack of one operation; they are never logged, serialized, or placed in exceptions.
5. ML-KEM decapsulation of a wrong/modified ciphertext returns a pseudo-random secret by design (implicit rejection). Therefore **a wrong key or ciphertext is always detected downstream by the AES-GCM tag check**, never by the KEM call.

#### 5.0.3 Canonical encodings — `backend/pqdx_core/canonical.py` (verified reference code, copy unchanged)

Rules: every signed or hashed JSON object is serialized **only** with `canonical_json`. Floats are forbidden in signed data (use integers, strings). Binary values inside JSON are base64url strings. Lengths are prefixed with 4-byte big-endian integers (`lp`).

**Strict decoding (AD-28, revision 1.1.0).** `b64u_decode` accepts only the canonical unpadded base64url form (alphabet `A–Z a–z 0–9 - _`, no `=`, no whitespace or line breaks, no length ≡ 1 mod 4, and zero trailing bits — decoding then re-encoding MUST reproduce the input exactly); `hex_decode` accepts only lower-case hexadecimal of even length (optionally of an exact byte length). Both raise `ValueError` otherwise. This closes a malleability class (several different strings decoding to the same bytes) that the adversarial fuzzer (A11, operator FZ-19) is designed to catch. Every decoder call on protocol data in the platform MUST use these two functions (rule 10 of 7.2).

```python
"""backend/pqdx_core/canonical.py - deterministic encodings shared by backend, CLI verifier and tests."""
import base64
import hashlib
import json
import re
import struct
from typing import Any

SIGNING_PREFIX = b"PQDX-SIG\x00"


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64U_RE = re.compile(r"[A-Za-z0-9_-]*")
_HEX_RE = re.compile(r"(?:[0-9a-f]{2})*")


def b64u_decode(text: str) -> bytes:
    """STRICT base64url without padding: only the URL-safe alphabet, no padding characters, no whitespace and
    only the canonical encoding of the bytes (non-zero trailing bits are rejected). Raises ValueError otherwise.
    Strictness is a security property: two different strings must never decode to the same signed bytes."""
    if not isinstance(text, str) or len(text) % 4 == 1 or _B64U_RE.fullmatch(text) is None:
        raise ValueError("invalid base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u_encode(data) != text:
        raise ValueError("non-canonical base64url")
    return data


def hex_decode(text: str, length: int | None = None) -> bytes:
    """STRICT lowercase hex (even length, digits 0-9a-f only, no whitespace, no prefix). `length` = required byte length.
    Never use bytes.fromhex on protocol data: it accepts upper case and whitespace, which makes encodings malleable."""
    if not isinstance(text, str) or _HEX_RE.fullmatch(text) is None:
        raise ValueError("invalid hex")
    data = bytes.fromhex(text)
    if length is not None and len(data) != length:
        raise ValueError("unexpected hex length")
    return data


def _reject_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise ValueError("floats are not allowed in canonical JSON")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _reject_floats(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _reject_floats(v)


def canonical_json(obj: Any) -> bytes:
    """UTF-8, keys sorted, no whitespace, no floats, no NaN. The ONLY serializer allowed for signed data."""
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def u16(n: int) -> bytes:
    return struct.pack(">H", n)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(data: bytes) -> bytes:
    """4-byte big-endian length prefix followed by data."""
    return u32(len(data)) + data


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def build_signed_message(label: bytes, ctx: bytes, message: bytes) -> bytes:
    """Domain-separated message that every signature component signs: PREFIX || u16(len(label)) || label || u32(len(ctx)) || ctx || SHA3-256(message)."""
    return SIGNING_PREFIX + u16(len(label)) + label + u32(len(ctx)) + ctx + sha3_256(message)
```

#### 5.0.4 Domain-separated signing, labels and contexts

**Signed bytes.** Every signature component signs `build_signed_message(label, ctx, message)` (section 5.0.3): `PQDX-SIG\0 || u16(len(label)) || label || u32(len(ctx)) || ctx || SHA3-256(message)`. `message` is always the canonical JSON bytes of the object being signed.

| Label | Signed object (`message`) | Signed by | `ctx` bytes |
|---|---|---|---|
| `manifest/v2` | canonical manifest | sender institution `sig` keys (all profile components) | `u16(profile_id) ‖ u32(policy_version) ‖ lp(doc_id)` |
| `cosign/v2` | canonical manifest | officer `officer_sig` keys (all profile components) | `lp(approval_policy_id) ‖ lp(officer_role) ‖ lp(officer_user_id) ‖ u16(profile_id) ‖ lp(doc_id)` |
| `receipt/v2` | canonical receipt | recipient institution `sig` keys | `u16(profile_id) ‖ lp(doc_id) ‖ lp(recipient_institution_id)` |
| `batch-header/v2` | canonical batch header | issuer `sig` keys | `u16(profile_id) ‖ u32(policy_version) ‖ lp(batch_id)` |
| `record-header/v2` | canonical record header | issuer `sig` keys | `u16(profile_id) ‖ lp(doc_id) ‖ lp(schema_id)` |
| `presentation/v2` | canonical presentation context | exporting institution `sig` keys | `u16(profile_id) ‖ lp(doc_id) ‖ lp(verifier_name)` |
| `witness/v2` | canonical witness body | migrating institution `sig` keys | `u16(target_profile_id) ‖ lp(doc_id) ‖ u32(generation)` |
| `addendum/v2` | canonical recipient addendum | sender institution `sig` keys | `u16(profile_id) ‖ lp(doc_id)` |
| `evidence/v2` | canonical evidence record | platform `admin_sig` | `lp(doc_id)` |
| `seal/v2` | canonical seal body | platform `archive_sig` | `lp(doc_id) ‖ u32(seq)` |
| `sth/v2` | canonical tree-head body | platform `tlog_sig` (and optional `witness_sig`) | `lp(b"pqdx-tlog")` |
| `key-entry/v2` | canonical directory entry | platform `admin_sig` | `lp(key_id)` |
| `status-list/v2` | canonical key-status list | platform `admin_sig` | `lp(b"pqdx-status-list")` |
| `policy/v2` | canonical policy document | platform `admin_sig` | `u32(version)` |
| `approval-policy/v2` | canonical approval-policy document | platform `admin_sig` | `lp(approval_policy_id)` |
| `audit-epoch/v2` | canonical audit epoch seal body (A9) | platform `admin_sig` | `u32(epoch_no)` |
| `risk-model/v2` | canonical risk model (A10) | platform `admin_sig` | `u32(version)` |

**Composite signing (`pqdx_core/signing.py`)**

```python
@dataclass(frozen=True)
class SigComponent:
    component_index: int
    algorithm: str
    key_id: str
    signature_b64u: str

def sign_components(profile, secret_keys: list[tuple[str, bytes]], label: bytes, ctx: bytes, message: bytes) -> list[SigComponent]:
    """secret_keys[i] = (key_id, secret_key) for profile.sig[i]. Signs the SAME signed bytes with every component."""

def verify_components(profile, public_keys: list[tuple[str, bytes]], components: list[SigComponent],
                      label: bytes, ctx: bytes, message: bytes) -> tuple[bool, str]:
    """Returns (ok, reason). ok only if: len(components) == len(profile.sig); components[i].component_index == i;
    components[i].algorithm == profile.sig[i]; components[i].key_id == public_keys[i][0]; EVERY component verifies.
    reason is one of: 'ok','component_count','component_order','algorithm_mismatch','key_mismatch','signature_invalid:<i>'."""
```

A hybrid or dual profile document is accepted **only if every component verifies**; a missing component is a failure (`component_count`), which is what defeats signature stripping. The profile id is inside `ctx`, so a component cannot be moved to a different profile.

Platform-signed objects (last nine rows) use a single algorithm: `ML-DSA-65` for `admin_sig`, `tlog_sig`, `witness_sig`; `SLH-DSA-SHA2-128s` for `archive_sig`. Known limitation (documented in the report): platform signatures stay ML-DSA-65 during lattice-emergency mode in v1.

#### 5.0.5 Profile registry (`pqdx_core/profiles.py`)

| id | name | kem components (fixed order) | sig components (fixed order) | rank | category |
|---|---|---|---|---|---|
| 1 | `CLASSICAL` | `X25519` | `ECDSA-P256` | 10 | classical baseline |
| 2 | `LATTICE` | `ML-KEM-768` | `ML-DSA-65` | 30 | default PQC |
| 3 | `HYBRID` | `X25519`, `ML-KEM-768` | `ECDSA-P256`, `ML-DSA-65` | 40 | hybrid (E1) |
| 4 | `NONLATTICE` | `HQC-192` | `SLH-DSA-SHA2-128s` | 50 | emergency (A1) |
| 5 | `CROSS_DUAL` | `ML-KEM-768`, `HQC-192` | `ML-DSA-65`, `SLH-DSA-SHA2-128s` | 60 | cross-family (A1) |
| 6 | `LATTICE_L1` | `ML-KEM-512` | `ML-DSA-44` | 20 | parameter comparison (E2) |
| 7 | `LATTICE_L5` | `ML-KEM-1024` | `ML-DSA-87` | 35 | parameter comparison (E2) |

- AEAD is always `AES-256-GCM`, KDF always `HKDF-SHA256`, hash for documents `SHA-256`, hash for Merkle/signature pre-hash `SHA3-256`.
- `enabled_by_build` = every component algorithm is available. Profiles 4 and 5 may be disabled. A disabled profile is never selectable, never in policies, and the UI shows it greyed out with the tooltip "Not available in this liboqs build".
- **Key coverage**: a profile is *usable by sender S for recipient R* iff S has an `active`, in-validity `sig` key for each sig component and R has an `active`, in-validity `kem` key for each KEM component. `GET /policy/readiness` reports coverage per institution per profile.

#### 5.0.6 Manifest (`pqdx_core/manifest.py`)

The manifest is a JSON object serialized with `canonical_json`. `manifest_hash = SHA-256(canonical bytes)`.

```json
{
  "v": 2,
  "doc_id": "0b6f3c52-3a0f-4c2b-a2f2-7e0d5a1c9e11",
  "kind": "file",
  "document_type": "financial_statement",
  "title": "Annual Financial Statement FY2025-26",
  "filename": "financial_statement_fy2526.pdf",
  "mime_type": "application/pdf",
  "size_bytes": 48211,
  "sha256_hex": "1a19868d3b6b3f57f523b3202b9ae40155dc1491b3727c608f573acc615d9a0c",
  "created_at": "2026-12-22T09:30:00.123456Z",
  "sender": {"institution_id": "<sender institution id>", "key_ids": ["<sig key id for component 0>", "<sig key id for component 1, only for two-component profiles>"]},
  "recipients": [{"institution_id": "…", "kem_key_ids": ["<kem key id for component 0>", "…"]}],
  "profile": {"id": 2, "name": "LATTICE"},
  "policy_version": 1,
  "algs": {"kem": ["ML-KEM-768"], "sig": ["ML-DSA-65"], "kdf": "HKDF-SHA256", "aead": "AES-256-GCM", "hash": "SHA-256"},
  "payload": {"format": "pqdx-chunked-v2", "chunk_size": 262144, "chunk_count": 1, "nonce_prefix_b64u": "AAAAAA"},
  "approval": null,
  "batch": null,
  "record": null
}
```

Field rules:

- `recipients` is sorted ascending by `institution_id`; it lists real recipients only (never the sender's own copy). 1 to `MAX_RECIPIENTS_PER_DOCUMENT` entries. Every recipient institution is `approved` and allowed by `send_permissions`.
- `approval` = `null` or `{"policy_id": str, "threshold_t": int, "allowed_roles": [sorted unique strings]}`.
- `batch` = `null` or `{"batch_id": str, "leaf_index": int}` (both known before hashing, so there is no circularity).
- `record` = `null` or `{"schema_id": str, "root_hex": str, "field_count": int}` (kind `record` only).
- `payload.chunk_count = max(1, ceil(size_bytes / chunk_size))`.
- `created_at` is set by the server at **prepare** time. The manifest is immutable after prepare.
- The builder rejects unknown keys and wrong types (`ManifestInvalid`). Floats are impossible by construction.

#### 5.0.7 Package format v2 (`pqdx_core/package.py`)

One immutable object per sent document, stored under `packages/{sender_institution_id}/{doc_id}.pqdx`.

```text
offset      size  field
0           5     magic = ASCII "PQDX2"
5           1     format_version = 0x02
6           2     profile_id          (uint16, big-endian)
8           4     policy_version      (uint32)
12          4     header_len  = H     (uint32)
16          H     header              (canonical JSON, UTF-8)
16+H        8     payload_len = P     (uint64)
24+H        P     payload             (sequence of chunk records, see below)
```

`header` JSON (canonical):

```json
{
  "manifest": "<the manifest object, exactly as signed>",
  "signatures": [ {"kind":"origin","component_index":0,"algorithm":"ML-DSA-65","key_id":"…","signature_b64u":"…"} ],
  "cosignatures": [ {"kind":"cosign","component_index":0,"algorithm":"ML-DSA-65","key_id":"…","officer_user_id":"…","officer_role":"Registrar","approval_policy_id":"…","signature_b64u":"…"} ],
  "key_wraps": [ {"recipient_institution_id":"…","kem_key_ids":["…"],"kem_algorithms":["ML-KEM-768"],"kem_ciphertexts_b64u":["…"],"wrap_nonce_b64u":"…","wrapped_dek_b64u":"…"} ],
  "batch_proof": null,
  "record_header": null
}
```

- The header `manifest` object, re-serialized with `canonical_json`, MUST be byte-identical to `documents.manifest_json`.
- `key_wraps` in the package are the **original** wraps (generation 1). After a migration (A4) the authoritative wrap is the current `key_wraps` row in the database; the package object is never modified.
- `payload` = concatenation of chunk records `u32(len(ct)) ‖ ct` where `ct` is the AES-256-GCM ciphertext-with-tag of one chunk (section 5.0.9). `payload_sha256_hex = SHA-256(payload bytes)`.
- Parsing rules: reject if magic/version differ, `header_len > 4 MiB`, `payload_len != remaining bytes`, header JSON not canonical (re-serialization differs), `profile_id`/`policy_version` differ from the manifest values.

#### 5.0.8 Merkle engine — `backend/pqdx_core/merkle.py` (verified reference code, copy unchanged)

RFC 6962 structure, SHA3-256, prefixes `0x00` leaf / `0x01` node. Used by A5 (batch), A6 (redaction), A7 (key transparency). An inclusion proof only proves "this leaf is at this index in a tree of this size with this root"; **the (tree_size, root) pair MUST come from a signed object** (batch header, record header, or signed tree head).

```python
"""backend/pqdx_core/merkle.py - RFC 6962-style Merkle tree (left-balanced) with SHA3-256 and 0x00/0x01 domain prefixes.
Shared by batch signing (Feature 5), selective redaction (Feature 6) and key transparency (Feature 7)."""
import hashlib
from typing import List

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def _h(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def leaf_hash(entry: bytes) -> bytes:
    return _h(LEAF_PREFIX + entry)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(NODE_PREFIX + left + right)


EMPTY_ROOT = _h(b"")


def _split(n: int) -> int:
    """Largest power of two strictly smaller than n (n >= 2)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def root_from_leaf_hashes(lh: List[bytes]) -> bytes:
    n = len(lh)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return lh[0]
    k = _split(n)
    return node_hash(root_from_leaf_hashes(lh[:k]), root_from_leaf_hashes(lh[k:]))


def audit_path(index: int, lh: List[bytes]) -> List[bytes]:
    """Inclusion proof for leaf `index` in the tree over leaf hashes `lh` (RFC 6962 section 2.1.1)."""
    n = len(lh)
    if not 0 <= index < n:
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return audit_path(index, lh[:k]) + [root_from_leaf_hashes(lh[k:])]
    return audit_path(index - k, lh[k:]) + [root_from_leaf_hashes(lh[:k])]


def verify_inclusion(leaf: bytes, index: int, tree_size: int, path: List[bytes], root: bytes) -> bool:
    """`leaf` is the already-prefixed leaf hash. RFC 9162 section 2.1.3.2."""
    if tree_size <= 0 or not 0 <= index < tree_size:
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = node_hash(p, r)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _subproof(m: int, lh: List[bytes], complete: bool) -> List[bytes]:
    n = len(lh)
    if m == n:
        return [] if complete else [root_from_leaf_hashes(lh)]
    k = _split(n)
    if m <= k:
        return _subproof(m, lh[:k], complete) + [root_from_leaf_hashes(lh[k:])]
    return _subproof(m - k, lh[k:], False) + [root_from_leaf_hashes(lh[:k])]


def consistency_proof(first: int, lh: List[bytes]) -> List[bytes]:
    """Proof that the tree of the first `first` leaves is a prefix of the tree over all of `lh` (RFC 6962 section 2.1.2)."""
    n = len(lh)
    if not 0 < first <= n:
        raise ValueError("first must satisfy 0 < first <= tree size")
    return _subproof(first, lh, True)


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes, proof: List[bytes]) -> bool:
    """RFC 9162 section 2.1.4.2. A first tree of size 0 is not accepted here; callers skip the check on first contact."""
    if first <= 0 or first > second:
        return False
    if first == second:
        return proof == [] and first_root == second_root
    if not proof:
        return False
    path = list(proof)
    if first & (first - 1) == 0:  # first is a power of two
        path.insert(0, first_root)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root
```

#### 5.0.9 Key derivation, DEK wrapping and chunked AEAD — `backend/pqdx_core/envelope_core.py` (verified reference code, copy unchanged)

Rules built on this module:

1. **Two-level keys.** Each document gets a random 32-byte DEK (`os.urandom(32)`) and a random 4-byte `nonce_prefix`. The payload is encrypted with the DEK. For every recipient (and once for the sender's own copy) the DEK is wrapped with a KEK derived from that recipient's KEM output(s).
2. **KEK input order.** `shared_secrets`, `kem_ciphertexts`, `recipient_kem_public_keys` are lists in the profile's KEM component order. Classical component first for `HYBRID`; `ML-KEM-768` first for `CROSS_DUAL`.
3. `profile_name` passed to `derive_kek` is the name of the profile used for **that wrap** (after migration this can differ from the document's profile).
4. `recipient_key_id` passed to `derive_kek` is the `kem_key_ids[0]` of the wrap.
5. The DEK wrap nonce is 12 random bytes, stored in `wrap_nonce_b64u`.
6. `manifest_hash` passed to chunk functions is the 32-byte SHA-256 of the canonical manifest, binding every chunk to the signed manifest.
7. Nonce uniqueness: the DEK is unique per document and `(nonce_prefix, chunk_index)` is unique per chunk, so no (key, nonce) pair repeats.

```python
"""backend/pqdx_core/envelope_core.py - KEK derivation, DEK wrapping and the chunked AES-256-GCM payload format (package format v2)."""
import struct
from typing import Iterable, Iterator, List, Sequence, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canonical import lp, sha256, u64

HKDF_SALT_PREFIX = b"PQDX2/hkdf-salt/"


def derive_kek(shared_secrets: Sequence[bytes], profile_name: str, doc_id: str, sender_id: str, recipient_id: str,
               recipient_key_id: str, kem_ciphertexts: Sequence[bytes], recipient_kem_public_keys: Sequence[bytes]) -> bytes:
    """Transcript-bound combiner. `shared_secrets`, `kem_ciphertexts`, `recipient_kem_public_keys` are in the profile's fixed component order."""
    ikm = b"".join(shared_secrets)
    salt = sha256(HKDF_SALT_PREFIX + profile_name.encode())
    info = (lp(b"PQDX2/kek") + lp(profile_name.encode()) + lp(doc_id.encode()) + lp(sender_id.encode()) +
            lp(recipient_id.encode()) + lp(recipient_key_id.encode()) +
            lp(b"".join(lp(c) for c in kem_ciphertexts)) + lp(b"".join(lp(k) for k in recipient_kem_public_keys)))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _wrap_aad(doc_id: str, recipient_id: str) -> bytes:
    return lp(b"PQDX2/wrap") + lp(doc_id.encode()) + lp(recipient_id.encode())


def wrap_dek(kek: bytes, dek: bytes, doc_id: str, recipient_id: str, nonce: bytes) -> bytes:
    """Returns 48 bytes (32-byte DEK + 16-byte tag). `nonce` is 12 random bytes supplied by the caller and stored next to the wrap."""
    if len(dek) != 32 or len(nonce) != 12:
        raise ValueError("DEK must be 32 bytes and nonce 12 bytes")
    return AESGCM(kek).encrypt(nonce, dek, _wrap_aad(doc_id, recipient_id))


def unwrap_dek(kek: bytes, wrapped: bytes, doc_id: str, recipient_id: str, nonce: bytes) -> bytes:
    return AESGCM(kek).decrypt(nonce, wrapped, _wrap_aad(doc_id, recipient_id))


def _chunk_aad(doc_id: str, manifest_hash: bytes, index: int, is_last: bool) -> bytes:
    return lp(b"PQDX2/chunk") + lp(doc_id.encode()) + lp(manifest_hash) + u64(index) + (b"\x01" if is_last else b"\x00")


def _chunk_nonce(nonce_prefix: bytes, index: int) -> bytes:
    if len(nonce_prefix) != 4:
        raise ValueError("nonce prefix must be 4 bytes")
    return nonce_prefix + u64(index)


def split_plaintext(data: bytes, chunk_size: int) -> List[bytes]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if not data:
        return [b""]
    return [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)]


def encrypt_chunks(dek: bytes, nonce_prefix: bytes, doc_id: str, manifest_hash: bytes, chunks: Iterable[bytes]) -> Iterator[bytes]:
    """Yields payload records `u32(len(ct)) || ct`. Uses one-chunk lookahead so the last chunk is flagged. `chunks` must yield at least one item."""
    aes = AESGCM(dek)
    it = iter(chunks)
    try:
        current = next(it)
    except StopIteration:
        raise ValueError("at least one chunk (possibly empty) is required")
    index = 0
    while True:
        try:
            nxt = next(it)
            is_last = False
        except StopIteration:
            nxt, is_last = None, True
        ct = aes.encrypt(_chunk_nonce(nonce_prefix, index), current, _chunk_aad(doc_id, manifest_hash, index, is_last))
        yield struct.pack(">I", len(ct)) + ct
        if is_last:
            return
        current, index = nxt, index + 1


def iter_records(payload: bytes) -> Iterator[Tuple[bytes, bool]]:
    """Yields (ciphertext, is_last). Raises ValueError on a malformed or truncated record."""
    off, total = 0, len(payload)
    if total == 0:
        raise ValueError("empty payload")
    while off < total:
        if off + 4 > total:
            raise ValueError("truncated record header")
        (n,) = struct.unpack(">I", payload[off:off + 4])
        if n < 16 or off + 4 + n > total:
            raise ValueError("truncated or invalid record")
        ct = payload[off + 4:off + 4 + n]
        off += 4 + n
        yield ct, off == total


def decrypt_chunks(dek: bytes, nonce_prefix: bytes, doc_id: str, manifest_hash: bytes, payload: bytes,
                   expected_chunk_count: int) -> Iterator[bytes]:
    """Yields plaintext chunks. Raises InvalidTag (tampering, reorder, duplicate, truncation) or ValueError (structure, wrong chunk count)."""
    aes = AESGCM(dek)
    count = 0
    for index, (ct, is_last) in enumerate(iter_records(payload)):
        yield aes.decrypt(_chunk_nonce(nonce_prefix, index), ct, _chunk_aad(doc_id, manifest_hash, index, is_last))
        count = index + 1
    if count != expected_chunk_count:
        raise ValueError(f"chunk count {count} != expected {expected_chunk_count}")
```

#### 5.0.10 Key files, `KeyVault` and unlock rules

**Key file** (`pqdx_core/keyfile.py`, verified reference code, copy unchanged). Stored at `KEYSTORE_DIR/<institution_slug>/keys/<key_id>.keyfile.json` (officer keys: `KEYSTORE_DIR/<institution_slug>/officers/<user_id>/<key_id>.keyfile.json`; platform keys: `KEYSTORE_DIR/platform/keys/`; witness: `KEYSTORE_DIR/witness/keys/`). Directories are created `0700`, files `0600`; on every read the vault refuses a file whose mode allows group/other access (`KEYFILE_PERMISSIONS`).

```python
"""backend/pqdx_core/keyfile.py - passphrase-protected key files (Argon2id + AES-256-GCM)."""
import os
from typing import Any, Dict

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .canonical import b64u_decode, b64u_encode

FORMAT = "pqdx-keyfile/1"
MIN_PASSPHRASE_LEN = 12
MAX_MEMORY_KIB = 262144   # refuse key files that ask for more memory than this (denial-of-service guard)
MAX_TIME_COST = 10


class KeyfileError(Exception):
    """Malformed or unsupported key file."""


class InvalidPassphrase(Exception):
    """Wrong passphrase or tampered key file (indistinguishable by design)."""


def _derive(passphrase: str, salt: bytes, time_cost: int, memory_kib: int, parallelism: int) -> bytes:
    return hash_secret_raw(secret=passphrase.encode("utf-8"), salt=salt, time_cost=time_cost,
                           memory_cost=memory_kib, parallelism=parallelism, hash_len=32, type=Type.ID)


def _aad(key_id: str, algorithm: str, purpose: str) -> bytes:
    return f"{FORMAT}|{key_id}|{algorithm}|{purpose}".encode("utf-8")


def encrypt_keyfile(secret_key: bytes, passphrase: str, key_id: str, algorithm: str, purpose: str, *,
                    time_cost: int = 3, memory_kib: int = 65536, parallelism: int = 1) -> Dict[str, Any]:
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValueError(f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive(passphrase, salt, time_cost, memory_kib, parallelism)
    ciphertext = AESGCM(key).encrypt(nonce, secret_key, _aad(key_id, algorithm, purpose))
    return {
        "format": FORMAT, "key_id": key_id, "algorithm": algorithm, "purpose": purpose,
        "kdf": {"name": "argon2id", "time_cost": time_cost, "memory_kib": memory_kib,
                "parallelism": parallelism, "salt_b64u": b64u_encode(salt)},
        "cipher": {"name": "AES-256-GCM", "nonce_b64u": b64u_encode(nonce)},
        "ciphertext_b64u": b64u_encode(ciphertext),
    }


def decrypt_keyfile(doc: Dict[str, Any], passphrase: str) -> bytes:
    try:
        if doc["format"] != FORMAT or doc["kdf"]["name"] != "argon2id" or doc["cipher"]["name"] != "AES-256-GCM":
            raise KeyfileError("unsupported key file format")
        kdf = doc["kdf"]
        time_cost, memory_kib, parallelism = int(kdf["time_cost"]), int(kdf["memory_kib"]), int(kdf["parallelism"])
        if not (1 <= time_cost <= MAX_TIME_COST and 8192 <= memory_kib <= MAX_MEMORY_KIB and 1 <= parallelism <= 8):
            raise KeyfileError("key file KDF parameters out of accepted range")
        salt, nonce = b64u_decode(kdf["salt_b64u"]), b64u_decode(doc["cipher"]["nonce_b64u"])
        ciphertext = b64u_decode(doc["ciphertext_b64u"])
        aad = _aad(doc["key_id"], doc["algorithm"], doc["purpose"])
    except (KeyError, TypeError, ValueError) as exc:
        raise KeyfileError(f"malformed key file: {exc}") from exc
    key = _derive(passphrase, salt, time_cost, memory_kib, parallelism)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise InvalidPassphrase("wrong passphrase or modified key file") from exc
```

**Passphrases**: minimum 12 characters; never stored, never logged; supplied only in `POST /keys/unlock`, `POST /keys/generate`, and `POST /keys/{id}/rotate`.

**`KeyVault` (`app/services/key_vault.py`)**

```python
class KeyVault:
    async def unlock(self, user: User, key_ids: list[str], passphrase: str) -> UnlockResult  # returns expires_at per key
    async def lock(self, user: User, key_ids: list[str] | None) -> None                       # None = all keys of this user
    async def get_secret(self, user_scope: str, key_id: str) -> bytes                          # raises KeyLockedError([key_id])
    def unlocked_key_ids(self, user: User) -> dict[str, str]                                   # key_id -> expires_at
```

- Cache: `dict[(scope, key_id)] -> (secret_key_bytes, expires_at)`, `scope = user.id` for institution/officer keys and `"platform"` for platform keys (no expiry).
- Authorization: a user may unlock a key only if (a) the key's `institution_id` equals the user's institution and the user's role has `key.unlock_own`, and (b) for `officer_sig` keys, `owner_user_id == user.id`.
- TTL = `KEY_UNLOCK_TTL_SECONDS`; expiry is checked on every `get_secret`; an expired entry is deleted and `KeyLockedError` raised. A background sweep runs every 60 s.
- Brute-force guard: more than 5 failed unlocks for the same `(user, key_id)` within 10 minutes → `429 KEY_UNLOCK_THROTTLED` for the next 10 minutes.
- Any crypto service that needs a secret key and finds it missing raises `KeyLockedError`, which the error handler maps to `409 KEY_LOCKED` with `details.key_ids`. The frontend responds by opening the *Unlock keys* dialog (section 6 UI rules), then retries the original request automatically.
- Honest limitation (to be written in the report): Python cannot guarantee memory zeroization; unlocked keys live in process memory until TTL.

**Fingerprint**: `fingerprint_hex = sha256(lp(algorithm.encode()) + public_key).hex()`. Display format in the UI: 8 groups of 8 hex characters separated by spaces (first 64 hex chars), plus a copy button.

**Directory entry (signed object, label `key-entry/v2`)**: canonical JSON of `{"key_id","institution_id","owner_user_id"|null,"purpose","algorithm","public_key_b64u","fingerprint_hex","valid_from","valid_until","supersedes_key_id"|null}`. Status is **not** part of it (AD-15).

#### 5.0.11 Policy rules (`pqdx_core/policy_rules.py`)

```python
@dataclass(frozen=True)
class Policy:
    version: int; effective_from: str; allowed_profile_ids: tuple[int, ...]
    default_profile_id: int; min_rank: int; emergency_mode: bool

def policy_in_force(policies: list[Policy], at_iso: str) -> Policy:
    """The policy with the greatest version whose effective_from <= at_iso. Raises PolicyError if none."""

def profile_allowed(policy: Policy, profile_id: int) -> bool:
    return profile_id in policy.allowed_profile_ids and PROFILES[profile_id].rank >= policy.min_rank

def validate_new_policy(prev: Policy, new: Policy, *, enabled_profile_ids: set[int],
                        allow_lowering: bool, confirm_text: str | None) -> None   # raises PolicyError(code)
```

Rules (violations raise `PolicyError` mapped to the error codes in 5.0.13):

| Rule | Statement | Error code |
|---|---|---|
| R-POL-1 | `new.version == prev.version + 1`; versions never repeat or decrease. | `POLICY_VERSION_ORDER` |
| R-POL-2 | `new.allowed_profile_ids` is non-empty, a subset of `enabled_profile_ids`, and every member has `rank >= new.min_rank`. | `POLICY_PROFILE_NOT_ALLOWED` |
| R-POL-3 | `new.default_profile_id` is in `new.allowed_profile_ids`. | `POLICY_PROFILE_NOT_ALLOWED` |
| R-POL-4 | `new.min_rank >= prev.min_rank` unless `allow_lowering` is true **and** `confirm_text == "LOWER MINIMUM PROFILE"`; a lowering sets `lowered_min_rank=1`, raises audit event `policy.min_rank_lowered` and a `critical` alert. | `POLICY_LOWERING_FORBIDDEN` |
| R-POL-5 | Emergency activation (`emergency_mode=1`) requires profile 4 enabled, `allowed = [4,5]` (5 only if enabled), `min_rank = 50`, `default = 4`, and `confirm_text == "ACTIVATE LATTICE EMERGENCY MODE"`. | `EMERGENCY_NOT_READY` / `POLICY_CONFIRMATION_REQUIRED` |
| R-POL-6 | Lifting emergency mode is a *lowering* under R-POL-4 and needs `confirm_text == "LOWER MINIMUM PROFILE"`. | `POLICY_LOWERING_FORBIDDEN` |
| R-POL-7 | **Send time**: the document's `manifest.policy_version` MUST equal the current version, and its profile MUST satisfy `profile_allowed`. | `POLICY_CHANGED` / `POLICY_PROFILE_NOT_ALLOWED` |
| R-POL-8 | **Verification time**: with `T = documents.sent_at`, `manifest.policy_version == policy_in_force(T).version` and `profile_allowed(policy_in_force(T), manifest.profile.id)`. Failing → check `CHK-04 policy` = `fail` (downgrade attempt). | — |
| R-POL-9 | **Risk rule, prepare time** (A10; C5 prepare, A5 batch creation, A6 record issue, A4 migration target): the chosen profile MUST be in `candidates` of `risk.assess(...)` for the document type, shelf life and the policy in force. Behaviour by `RISK_ENFORCEMENT`: `enforce` rejects, `advise` accepts and records `compliant=0` with a warning, `off` skips the rule. | `RISK_POLICY_VIOLATION` |
| R-POL-10 | **Risk rule, send time**: the assessment is recomputed from the stored inputs (`risk_assessments`) with the **current** risk model and policy; the chosen profile MUST still be a candidate (`enforce` mode). | `RISK_POLICY_VIOLATION` with `details.reprepare=true` |
| R-POL-11 | If `risk.assess` returns no candidate, prepare fails instead of choosing a weaker profile (`enforce` mode). | `RISK_NO_COMPLIANT_PROFILE` |

R-POL-9…11 are sender-side governance controls (AD-23): they use the same `policy_in_force` as R-POL-7 and never alter the signed manifest, `CHK-04` or any verification check.

Standby keys: when a policy version with `emergency_mode=1` is created, the service sets `is_standby = 0` on every `active` key whose algorithm belongs to profiles 4/5; when emergency is lifted it sets `is_standby = 1` on HQC/SLH-DSA keys again.

#### 5.0.12 Package verification algorithm (`pqdx_core/verify.py` + `verify_service.py`)

Input: package bytes, verifying institution context (`recipient_institution_id`, unlocked recipient KEM secret keys), directory snapshot (keys, revocations, signed status list), policies, document status, monitor result. Output: a `Report` with an ordered list of checks. Every check is `{id, name, status, detail}` with `status ∈ {pass, fail, warn, skipped, not_applicable}`.

| Check id | Name | Pass condition | Otherwise |
|---|---|---|---|
| `CHK-01` | `structure` | Package parses (5.0.7); manifest schema valid; header manifest equals stored manifest bytes; `payload_sha256_hex` equals stored value. | `fail` — stop everything else (`skipped`). |
| `CHK-02` | `recipient` | The verifying institution is in `manifest.recipients`, or in a valid recipient addendum (A8), or is the sender verifying its own copy. | `fail` |
| `CHK-03` | `document_not_revoked` | `documents.status != 'REVOKED'` and no `revocations` row for the document. | `fail` (also blocks plaintext download) |
| `CHK-04` | `policy` | R-POL-8 holds. | `fail` |
| `CHK-05` | `issuer_key_trusted` | For each `manifest.sender.key_ids[i]`: key exists; fingerprint recomputes; `directory_signature_b64u` verifies under the platform `admin_sig` key; algorithm equals `profile.sig[i]`; `valid_from <= T <= valid_until` with `T = sent_at`; if a revocation exists then `T < revocation.effective_at`; the sender institution status is `approved` (or was at `T`). If a revocation exists with `effective_at > T` the check is `warn` with detail `revoked_after_send`. | `fail` |
| `CHK-06` | `key_transparency` | The monitor of the verifying institution reports inclusion of every sender key's `key_registered` entry and consistency from its stored head (A7). First contact (no stored head) → `warn` "first contact, head stored". | `fail` on any proof failure; `not_applicable` if the transparency log feature is disabled |
| `CHK-07` | `decrypt` | The current `key_wraps` row for the recipient unwraps the DEK and every chunk authenticates; chunk count and plaintext length equal the manifest. If the wrap `generation > 1`, the chain of `witness/v2` signatures from generation 2 up to the current generation also verifies (A4). | `fail` — `CHK-08`..`CHK-11` become `skipped` except signature checks that do not need plaintext (`CHK-08`, `CHK-09`, which run on the manifest) |
| `CHK-08` | `signature` | Origin signatures: `verify_components` OK under `manifest/v2`; **or**, if `manifest.batch` is set, the batch proof (A5) verifies. | `fail` |
| `CHK-09` | `cosignatures` | If `manifest.approval` is null → `not_applicable`. Else the threshold rule of A3 holds. | `fail` |
| `CHK-10` | `hash` | `SHA-256(plaintext) == manifest.sha256_hex` and `len(plaintext) == manifest.size_bytes`. | `fail` (or `skipped` if `CHK-07` failed) |
| `CHK-11` | `structured_content` | If `manifest.batch` → inclusion path and header signature verified (already part of `CHK-08`, reported here with proof size). If `manifest.record` → record header signature verifies and the Merkle root recomputed from the decrypted record equals `record.root_hex`. Else `not_applicable`. | `fail` |
| `CHK-12` | `archive` | If seals exist the chain validates (A2); else `not_applicable`. | `fail` |

`overall = "verified"` iff no check has status `fail`. `warn` never changes `overall`. The report model (`report_json`) additionally contains: document metadata, profile and algorithm names, sizes, per-step timings in ms, key fingerprints (grouped), `sent_at`, policy version, the receipt state, and a plain-language summary sentence built from the checks (examples are given in C7).

#### 5.0.13 Error contract and code registry

Every error response uses this envelope (HTTP status in the header):

```json
{"error": {"code": "KEY_LOCKED", "message": "Unlock your key to continue.", "details": {"key_ids": ["7a2e1c90-5b3d-4f6a-9c11-2d8e4b7f0a33"]}, "request_id": "b7e2c1d0-3a44-4c3f-8c4c-77f2a6f7e0aa"}}
```

`request_id` is generated per request, returned in the `X-Request-Id` header, and written to logs and audit payloads. Messages are user-safe (no stack traces, no SQL, no secrets).

| Code | HTTP | Meaning |
|---|---|---|
| `BAD_REQUEST` | 400 | Body is not parseable (invalid JSON or multipart) |
| `VALIDATION_ERROR` | 422 | Request body/params failed validation (`details.fields` = list of `{loc, msg}`) |
| `UNAUTHENTICATED` | 401 | Missing/invalid/expired access token |
| `INVALID_CREDENTIALS` | 401 | Wrong email or password |
| `ACCOUNT_LOCKED` | 423 | Too many failed logins (`details.locked_until`) |
| `FORBIDDEN` | 403 | Role lacks the permission |
| `FORBIDDEN_CROSS_INSTITUTION` | 403 | Row belongs to another institution |
| `INSTITUTION_NOT_APPROVED` | 403 | Institution is pending, rejected or suspended |
| `SEND_NOT_PERMITTED` | 403 | `send_permissions` denies sender → recipient |
| `NOT_FOUND` | 404 | Entity does not exist or is not visible |
| `CONFLICT` | 409 | Unique constraint / duplicate |
| `INVALID_STATE` | 409 | State machine transition not allowed (`details.from`, `details.to`) |
| `KEY_LOCKED` | 409 | Required private key not unlocked (`details.key_ids`) |
| `INVALID_PASSPHRASE` | 403 | Wrong passphrase or modified key file |
| `KEY_UNLOCK_THROTTLED` | 429 | Too many failed unlock attempts |
| `KEYFILE_PERMISSIONS` | 500 | Key file mode too open |
| `KEY_NOT_USABLE` | 409 | Key not active, not yet valid, expired or revoked |
| `KEY_COVERAGE_MISSING` | 409 | Sender or recipient lacks a key for the profile (`details.missing`) |
| `STANDBY_KEYS_MISSING` | 409 | Emergency profile requires standby keys that are absent |
| `PROFILE_NOT_AVAILABLE` | 409 | Profile disabled by this liboqs build |
| `POLICY_PROFILE_NOT_ALLOWED` | 409 | Profile not allowed by the policy |
| `POLICY_CHANGED` | 409 | Policy version changed after prepare; re-prepare required |
| `POLICY_VERSION_ORDER` | 409 | New policy version is not previous + 1 |
| `POLICY_LOWERING_FORBIDDEN` | 409 | Lowering minimum profile without explicit confirmation |
| `POLICY_CONFIRMATION_REQUIRED` | 422 | Missing/incorrect confirmation text |
| `EMERGENCY_NOT_READY` | 409 | No institution can fail over |
| `MANIFEST_STALE` | 409 | Prepared manifest older than `MANIFEST_MAX_AGE_HOURS` |
| `APPROVALS_INCOMPLETE` | 409 | Threshold not met (`details.signed`, `details.required`) |
| `APPROVAL_NOT_ALLOWED` | 403 | Officer role not in policy / officer already decided |
| `FILE_TOO_LARGE` | 413 | Above `MAX_UPLOAD_BYTES` |
| `FILE_TYPE_NOT_ALLOWED` | 415 | Extension, MIME type or magic bytes not allowed |
| `FILE_EMPTY` | 422 | Zero-byte upload when a non-empty file is required |
| `TOO_MANY_RECIPIENTS` | 422 | Above `MAX_RECIPIENTS_PER_DOCUMENT` |
| `BATCH_TOO_LARGE` | 413 | Above `MAX_BATCH_DOCUMENTS` or `MAX_BATCH_TOTAL_BYTES` |
| `BATCH_FEATURE_CONFLICT` | 422 | Batch combined with approval/broadcast (AD-08) |
| `RECORD_INVALID` | 422 | Structured record fields invalid |
| `PACKAGE_INVALID` | 422 | Package parse failure |
| `PACKAGE_REPLAY` | 409 | Package hash or document id already processed |
| `DOCUMENT_REVOKED` | 409 | Document has been revoked |
| `VERIFICATION_REQUIRED` | 409 | Plaintext download/receipt requires a successful verification |
| `ARCHIVE_UNAVAILABLE` | 409 | SLH-DSA archive key/algorithm unavailable |
| `SEAL_CHAIN_INVALID` | 409 | Cannot seal because the existing chain is broken |
| `MIGRATION_NOT_ALLOWED` | 409 | Not the key owner, or document not migratable |
| `TLOG_VERIFICATION_FAILED` | 409 | Transparency proof failed (`details.kind`) |
| `NOTHING_TO_SEAL` | 409 | No unsealed audit entries are pending (A9) |
| `EVENT_NOT_SEALED` | 409 | The requested audit entry is not yet inside a sealed epoch (A9) |
| `AUDIT_CHAIN_INVALID` | 409 | Sealing or proof building refused because the stored audit rows fail verification (`details.reason`, `details.first_bad_seq`) (A9) |
| `RISK_POLICY_VIOLATION` | 409 | Chosen profile is not acceptable for the document's Mosca tier (`details.reason`, `details.tier`, `details.candidates`; `details.reprepare` at send time) (A10) |
| `RISK_NO_COMPLIANT_PROFILE` | 409 | No enabled profile satisfies both the Mosca tier and the active policy (A10) |
| `RISK_MODEL_INVALID` | 422 | A submitted risk model is incomplete or out of range (`details.message`) (A10) |
| `DEMO_MODE_DISABLED` | 404 | Demo endpoint called while `DEMO_MODE=false` |
| `RATE_LIMITED` | 429 | Rate limit exceeded (`Retry-After` header) |
| `CLOUD_UNAVAILABLE` | 503 | Worker proxy unreachable after retries |
| `INTERNAL_ERROR` | 500 | Unhandled error (details only in logs) |

#### 5.0.14 Audit log: hash chain and event registry

**Chain definition.** Entry `seq = n` (starting at 1):

```text
entry_hash_hex = SHA-256( canonical_json({
    "seq": n, "id": id, "ts": ts,
    "actor_user_id": actor_user_id, "actor_institution_id": actor_institution_id,
    "event_type": event_type, "entity_type": entity_type, "entity_id": entity_id,
    "payload": <payload_json parsed>, "prev_hash_hex": prev_hash_hex }) ).hex()
prev_hash_hex  = entry_hash_hex of seq n-1   (64 × "0" for n = 1)
```

**Append algorithm (`AuditService.append`)** — executed inside one `asyncio.Lock`:

1. `last = SELECT seq, entry_hash_hex FROM audit_log ORDER BY seq DESC LIMIT 1`.
2. Compute the new entry from `last` (seq = last.seq + 1).
3. `INSERT`. On `UNIQUE` violation (another process) retry from step 1, maximum 5 attempts, then raise `INTERNAL_ERROR`.

**Integrity check (`verify_chain(from_seq, to_seq)`)**: recompute each hash and compare `prev_hash_hex` links; returns `{ok, checked, first_bad_seq|null, reason|null}`.

**Event registry** (`event_type` values; payloads contain ids, never secrets or plaintext):

| Group | Event types |
|---|---|
| Auth | `auth.login_success`, `auth.login_failed`, `auth.account_locked`, `auth.logout`, `auth.password_changed` |
| Institutions | `institution.registered`, `institution.approved`, `institution.rejected`, `institution.suspended`, `institution.reinstated`, `send_permission.changed` |
| Users | `user.created`, `user.updated`, `user.deactivated` |
| Keys | `key.generated`, `key.rotated`, `key.revoked`, `key.expired`, `key.unlocked`, `key.unlock_failed`, `key.locked`, `directory.status_list_issued` |
| Documents | `document.uploaded`, `document.prepared`, `document.approval_requested`, `document.sent`, `document.delivered`, `document.accepted`, `document.rejected`, `document.downloaded_ciphertext`, `document.downloaded_plaintext`, `document.bundle_exported`, `document.recipient_added`, `document.recipient_removed`, `document.verified`, `document.verification_failed`, `document.revoked`, `document.replay_blocked`, `document.access_denied` |
| Approvals/receipts | `approval.signed`, `approval.rejected`, `approval.policy_created`, `approval.policy_deactivated`, `receipt.signed` |
| Policy | `policy.version_created`, `policy.emergency_activated`, `policy.emergency_lifted`, `policy.min_rank_lowered` |
| Archive | `archive.evidence_created`, `archive.sealed`, `archive.renewed`, `archive.chain_broken_detected` |
| Migration | `migration.started`, `migration.item_done`, `migration.completed`, `migration.failed` |
| Batch/record | `batch.issued`, `record.issued`, `disclosure.exported` |
| Audit seals (A9) | `audit.epoch_sealed`, `audit.epoch_monitor_ok`, `audit.epoch_monitor_failed`, `audit.epoch_proof_exported` |
| Risk (A10) | `risk.assessed`, `risk.model_created`, `cbom.exported` |
| Assurance (A11) | `fuzz.started`, `fuzz.completed` |
| Transparency | `tlog.entry_appended`, `tlog.sth_signed`, `tlog.monitor_ok`, `tlog.monitor_failed`, `tlog.head_posted`, `tlog.split_view_detected`, `tlog.attack_simulation_started`, `tlog.attack_simulation_restored` |
| System | `platform.bootstrapped`, `demo.seeded`, `benchmark.started`, `benchmark.completed`, `securitytest.completed`, `cloud.unavailable`, `audit.integrity_checked` |

Every state-changing endpoint appends at least one event; every denied action (`FORBIDDEN*`, `SEND_NOT_PERMITTED`, `KEY_UNLOCK_THROTTLED`, `PACKAGE_REPLAY`) appends `document.access_denied` or the matching `*_failed` event.

#### 5.0.15 State machines

**Document (`documents.status`)**

| From | To | Trigger | Guard |
|---|---|---|---|
| (new) | `UPLOADED` | upload | file valid |
| `UPLOADED` | `AWAITING_APPROVAL` | prepare | an active approval policy exists for `(sender institution, document_type)` |
| `UPLOADED` | `READY` | prepare | no approval policy applies |
| `AWAITING_APPROVAL` | `READY` | last required officer signs | threshold met |
| `AWAITING_APPROVAL` | `UPLOADED` | re-prepare (`POST /prepare` again) | clears manifest and approvals |
| `READY` | `UPLOADED` | re-prepare | clears manifest and approvals |
| `READY` | `SENT` | send | R-POL-7, key coverage, manifest age, recipient permissions |
| `SENT` | `REVOKED` | revoke | sender institution or platform admin |
| `UPLOADED`/`AWAITING_APPROVAL`/`READY` | `REVOKED` | revoke (withdraw before sending) | — |

**Recipient (`document_recipients.status`)**

| From | To | Trigger |
|---|---|---|
| `DELIVERED` | `ACCEPTED` | `POST /accept` |
| `DELIVERED` | `REJECTED` | `POST /reject` (reason required) |
| `ACCEPTED` | `VERIFIED` | verify, `overall=verified` |
| `ACCEPTED` | `VERIFICATION_FAILED` | verify, `overall=failed` |
| `VERIFICATION_FAILED` | `VERIFIED` / `VERIFICATION_FAILED` | re-run verify |
| `VERIFIED` | `VERIFIED_WITH_RECEIPT` | receipt with verdict `verified` |
| `VERIFICATION_FAILED` | `REJECTED_WITH_RECEIPT` | receipt with verdict `failed` |
| `REJECTED` | `REJECTED_WITH_RECEIPT` | receipt with verdict `rejected` |

Any other transition → `409 INVALID_STATE`. Re-verification of a `VERIFIED` or `*_WITH_RECEIPT` document is allowed but does not change the status.

**Approval (`approvals.status`)**: `PENDING → SIGNED` or `PENDING → REJECTED`; terminal. A rejection by any officer sets the document back to `UPLOADED` and writes alert `APPROVAL_REJECTED` for the sender.

**Archival seal chain**: `seq` 1 is the first seal; each later seal references `prev_seal_id` and covers the hash of the previous seal. Status values are computed on read (`valid`, `renewal_due`, `chain_broken`), never stored.

**Envelope migration**: `RUNNING → COMPLETED | PARTIAL | FAILED`; items `PENDING → DONE | FAILED | SKIPPED`.

**Benchmark run / security-test run / fuzz run**: `RUNNING → COMPLETED | FAILED`.

**Audit epochs and risk models (A9, A10)**: no state machine — rows are append-only and immutable; the active risk model is the row with the highest `version`, the sealed range is `1 … MAX(audit_epochs.last_seq)`.

---

### 5.1 Global UI/UX Rules (apply to every feature page)

**Application shell.** `AppShell` = left sidebar (collapsible) + top bar + content area. Top bar: product name, global search is **not** included, *Unlocked keys* indicator (key icon with count; click opens the Unlock dialog and shows remaining TTL per key), alerts bell (unacknowledged count from `GET /alerts`), policy badge (`Policy v<N> · <PROFILE>`; red `EMERGENCY` badge when `emergency_mode`), user menu (profile, change password, logout).

**Sidebar structure and role visibility**

| Group | Item (route) | Visible to |
|---|---|---|
| Main | Dashboard (`/`) | all |
| Main | Inbox (`/inbox`), Outbox (`/outbox`), New Document (`/documents/new`) | staff, inst_admin; auditor/officer see Inbox/Outbox read-only |
| Trust | Key Directory (`/keys/directory`), My Keys (`/keys/mine`), Audit Log (`/audit`) | all (My Keys: inst_admin, staff, officer; Audit: inst_admin, auditor, platform_admin) |
| **Advanced Security** (group label, `AdvancedSecurityNav`) | Crypto Policy Center (`/advanced/policy`), Protection Modes (`/advanced/modes`), Parameter Lab (`/advanced/parameters`), Chunk Explorer (`/advanced/chunks`), Archive (`/advanced/archive`), Approvals (`/advanced/approvals`), Envelope Inspector (`/advanced/envelope`), Migration Wizard (`/advanced/migration`), Batch Issue (`/advanced/batch`), Disclosure Builder (`/advanced/disclosure`), Key Transparency (`/advanced/transparency`), **Audit Seals** (`/advanced/audit-seals`, A9), **Risk Advisor & Mosca Lab** (`/advanced/risk`, A10), **Crypto Inventory (CBOM)** (`/advanced/cbom`, A10), **Assurance Lab** (`/advanced/assurance`, A11; the fuzzer tab only for roles with `securitytest.run`) | all roles can open read views; action buttons follow RBAC |
| Admin | Institutions (`/admin/institutions`), Send Permissions (`/admin/send-permissions`), Users (`/admin/users`), Benchmarks (`/admin/benchmarks`), Security Tests (`/admin/security-tests`), Cloud Status (`/admin/cloud`), System Info (`/admin/system`) | platform_admin (Users also inst_admin; Benchmarks view for all) |
| Demo | Demo Center (`/demo`) | shown only when `VITE_DEMO_MODE=true` and role is platform_admin |
| Public (no login, top-right link on the login page) | Offline Verifier page (`/verify`) | everyone |

**State handling (mandatory for every data view)**

1. *Loading*: skeleton placeholders with the same layout as the loaded view (no spinners alone). Buttons that trigger requests show an inline spinner and are disabled.
2. *Empty*: icon, one sentence explaining why it is empty, and one primary call-to-action button.
3. *Error*: message text from `error.message`, the `request_id` in small grey text, and a **Retry** button.
4. *Success feedback*: toast (bottom-right, 4 s) for completed actions; destructive/security-relevant results (failures, tamper detection) are shown as a persistent inline banner, not only a toast.
5. Long operations (send, benchmark, batch, migration, security tests) show a **Stepper/progress timeline** with named steps and measured durations.

**Forms.** Validation with `zod` on blur and on submit, mirroring server rules; server `details.fields` are mapped to field errors; submit disabled while pending; every input has a visible label and `aria-describedby` help text.

**Unlock dialog.** Any API call returning `409 KEY_LOCKED` opens `UnlockKeysDialog` with the missing keys listed (purpose, algorithm, fingerprint short form), a passphrase field (show/hide toggle), and an *Unlock for 15 minutes* button (the minutes come from the server value). On success the original request is retried once automatically. Wrong passphrase shows the inline error "Wrong passphrase or modified key file."

**Visual language.** Status chips: green = verified/active/ok, amber = pending/warn/standby/renewal due, red = failed/revoked/broken, blue = sent/info, grey = draft/not applicable. Profile chips by family: classical = grey, lattice = blue, hybrid = purple, non-lattice = orange, cross-family dual = teal; each chip shows the profile name and, on hover, the algorithm list. Hashes and fingerprints use a monospace font, shortened as `abcd1234…89abcdef` with a copy button and full value in a tooltip.

**Accessibility.** WCAG 2.1 AA contrast; keyboard operable everywhere with visible focus rings; dialogs trap focus and close with `Esc`; toasts and progress use `aria-live="polite"`; colour is never the only signal (icon + text); every chart has a "Show as table" toggle.

**Responsive.** Desktop-first, supported down to 1024 px wide; at 768–1023 px the sidebar collapses to icons; below 768 px a notice recommends a larger screen.

**Glossary popovers.** `frontend/src/lib/glossary.ts` exports one-sentence definitions rendered as an *"Explain this"* popover (info icon) next to technical terms. Required entries: `KEM`, `ML-KEM`, `ML-DSA`, `SLH-DSA`, `HQC`, `HKDF`, `AES-GCM`, `nonce`, `manifest`, `DEK`, `Merkle tree`, `inclusion proof`, `consistency proof`, `signed tree head`, `harvest now decrypt later`, `trust now forge later`, `crypto-agility`, `hybrid mode`, `non-repudiation`, `revocation`, `audit epoch`, `Mosca inequality`, `shelf life`, `CBOM`, `quantum exposure score`, `fuzzing`, `Pareto front`. Example: *"Merkle tree: a tree of hashes where one short root value commits to many items; anyone can prove an item is included with a few hashes."*

**Teacher talking points.** Every feature section below ends with a one-sentence *Talking point* that the presenter can read out; the Demo Center (D1) shows the same sentences.

---

### 5.2 Core Features (C1–C13)

#### C1 — Institution registration, approval and send permissions

**User story & goal.** As an institution I can register and, once the platform administrator approves me, exchange documents with the institutions I am allowed to send to.

**Business logic**

1. `POST /auth/register-institution` (public, rate class `login`). Body: institution `name`, `slug` (optional: derived by lowercasing the name, replacing non-alphanumerics with `-`, collapsing repeats, trimming to 40 chars), `institution_type`, `contact_email`, and the first admin's `display_name`, `email`, `password`.
2. Validate: slug unique, admin email unique, password policy (min `PASSWORD_MIN_LENGTH`, at least one letter and one digit, not equal to email local part).
3. Insert institution (`status='pending'`) and the admin user (`role='inst_admin'`) in one `batch`. Append `institution.registered`. Create alert (`info`, institution `platform`) "New institution awaiting review".
4. Platform admin `POST /institutions/{id}/approve` → `status='approved'`, `reviewed_at`, `reviewed_by_user_id`; `reject` (note required) → `rejected`; `suspend` (note required) → `suspended`; `reinstate` → `approved`. Only `pending→approved|rejected`, `approved→suspended`, `suspended→approved` are legal; otherwise `409 INVALID_STATE`. The `platform` institution cannot be changed.
5. Approval does **not** create keys. The institution admin must then generate keys (C3). Until the institution has at least one active `sig` and one active `kem` key it appears in the recipient picker with the warning "No usable keys".
6. Send permissions: `PUT /send-permissions` upserts a list of `{sender_institution_id, recipient_institution_id, allowed}`; default for a missing row is **denied**. `POST /send-permissions/allow-all` (platform admin) sets all ordered pairs among approved institutions to allowed. Every change appends `send_permission.changed`.
7. `PATCH /institutions/me` (inst_admin) updates `officer_roles_json` (1–10 distinct names, 2–40 chars each) and `contact_email`. Removing an officer role that is used by an active approval policy → `409 CONFLICT`.

**Edge cases & errors.** Duplicate slug/email → `409 CONFLICT` with `details.field`. Login by a user of a `pending` institution succeeds but all write endpoints return `403 INSTITUTION_NOT_APPROVED`. Login by a user of a `rejected` institution fails with `403 INSTITUTION_NOT_APPROVED`. A suspended institution can read but not send, upload, sign, or accept. Sending to a suspended or pending institution → `403 INSTITUTION_NOT_APPROVED` with `details.institution_id`.

**UI/UX.**

- *Register page* (`/register`): 3-step `Stepper` (Institution → Admin account → Review). Live slug preview with availability check on blur; password strength meter; confirmation page "Your institution is awaiting approval" with a read-only reference id.
- *Institutions page* (`/admin/institutions`): tabs Pending / Approved / Suspended / Rejected with counts; searchable table (name, type, contact, created); row click opens a right-side drawer with details, key-coverage summary and action buttons (Approve, Reject, Suspend, Reinstate); reject/suspend require a note in a `ConfirmDialog`.
- *Send Permissions page* (`/admin/send-permissions`): matrix grid (rows = senders, columns = recipients, diagonal disabled) of toggle cells; unsaved changes counter and **Save changes** button; **Allow all** shortcut with confirmation.
- Empty states: "No institutions are waiting for review." / "Approve at least two institutions to configure permissions."

*Talking point:* "Only institutions approved by the platform administrator, and explicitly allowed to talk to each other, can exchange documents."

#### C2 — Users, authentication and roles

**User story & goal.** As a user I sign in securely and see only what my role permits; as an institution admin I manage my institution's users.

**Business logic**

1. `POST /auth/login` (rate class `login`): look up user by email (case-insensitive); if `locked_until` is in the future → `423 ACCOUNT_LOCKED`; verify Argon2id hash (`argon2-cffi` defaults, time_cost=3, memory_cost=65536, parallelism=4 in production; test env overrides); on failure increment `failed_login_count`, at `LOGIN_MAX_FAILURES` set `locked_until = now + LOGIN_LOCK_MINUTES`, append `auth.login_failed` (and `auth.account_locked`); return the same `401 INVALID_CREDENTIALS` for unknown email and wrong password (no user enumeration). On success reset the counter, create a `sessions` row, return an **access token** (JWT HS256, claims `sub`, `inst`, `role`, `iat`, `exp`, `jti`; TTL `ACCESS_TOKEN_TTL_MINUTES`) in the JSON body and set the **refresh token** (32 random bytes, base64url) as cookie `pqdx_refresh` (`HttpOnly; SameSite=Strict; Path=/api/v1/auth; Max-Age=REFRESH_TOKEN_TTL_DAYS`; `Secure` when the request is HTTPS). Only SHA-256 of the refresh token is stored.
2. `POST /auth/refresh` requires header `X-Requested-With: pqdx` (CSRF guard for cookie-authenticated routes) and rotates the refresh token (old session row revoked, new one issued). Reuse of a revoked refresh token revokes **all** sessions of that user and returns `401 UNAUTHENTICATED`.
3. `POST /auth/logout` revokes the session and clears the cookie; the vault locks all keys of the user (`KeyVault.lock(user, None)`).
4. `POST /auth/change-password`: requires current password; new password follows the policy and differs from the last; revokes other sessions.
5. Users: `POST /users` (inst_admin for own institution, platform_admin any): roles allowed for inst_admin to create: `inst_admin`, `staff`, `officer` (requires `officer_role` from the institution's list), `auditor`. Email unique. The initial password is supplied by the creator. A user whose `last_login_at IS NULL` receives an access token with claim `pwd_change=true`; until the password is changed the API allows only `GET /auth/me`, `POST /auth/change-password` and `POST /auth/logout` (all other routes return `403 FORBIDDEN` with `details.reason="password_change_required"`). Demo seed users are exempt (the seed script sets `last_login_at` to the seed time). `PATCH /users/{id}` edits name, role, officer_role, `is_active`. An inst_admin cannot deactivate the last active inst_admin of the institution (`409 CONFLICT`).
6. Authorization dependency `require(permission)` loads the user from the token, rejects inactive users and tokens whose `jti` session is revoked, checks the permission matrix (1.3), and applies the institution-ownership rule.

**Edge cases & errors.** Expired token → `401 UNAUTHENTICATED` (frontend refreshes once, then redirects to login). Token for a deactivated user → `401`. Missing cookie on refresh → `401`. Concurrent refresh calls: the second one fails; the frontend serialises refresh with a single in-flight promise. Brute force → rate limit `429 RATE_LIMITED` with `Retry-After`.

**UI/UX.**

- *Login page* (`/login`): email + password, error banner (invalid credentials, locked with a live countdown to `locked_until`), link to *Register institution*. Autofocus on email; Enter submits.
- *Users page* (`/admin/users`): table (name, email, role chip, officer role, status, last login), **Add user** modal (role-dependent fields), edit modal, deactivate action with confirm. Officer role dropdown only appears when role = officer.
- *Change password* modal from the user menu with strength meter.
- *Session-expired* modal (not a toast) when refresh fails: "Your session has ended. Sign in again."

*Talking point:* "Every action is checked on the server against the user's role, never just hidden in the interface."

#### C3 — Trusted key directory and key lifecycle

**User story & goal.** As an institution admin I create, rotate and revoke my institution's keys; everyone can look up an institution's approved public keys and see whether a key is trusted.

**Business logic**

1. **Allowed (purpose, algorithm) pairs.** `kem` → X25519, ML-KEM-512/768/1024, HQC-192; `sig` → ECDSA-P256, ML-DSA-44/65/87, SLH-DSA-SHA2-128s; `officer_sig` → same as `sig`; platform-only: `admin_sig`, `tlog_sig`, `witness_sig` (ML-DSA-65), `archive_sig` (SLH-DSA-SHA2-128s). Unavailable algorithms are rejected with `PROFILE_NOT_AVAILABLE`.
2. **Generate** (`POST /keys/generate`, permission `key.manage_own`; officers generate their own `officer_sig` keys with `key.unlock_own`): validate that no `active` key exists for `(institution, owner, purpose, algorithm)` (else `409 CONFLICT` "use rotate"); generate the key pair in a worker thread; create `key_id`; encrypt the secret into a key file (`encrypt_keyfile`, Argon2 parameters from settings) and write it **atomically** (temp file in the same directory with mode `0600`, `fsync`, rename after the database write succeeds); compute the fingerprint; set `valid_from=now`, `valid_until=now + KEY_DEFAULT_VALIDITY_DAYS` (or `valid_days` ≤ 1825); build the directory entry (5.0.10) and sign it (`key-entry/v2`) with the platform `admin_sig` key from the vault; one `batch`, executed by `TransparencyService.append_atomic(event, extra_statements)` under the transparency lock, inserts the `keys` row, the `tlog_entries` row and the freshly signed `tlog_sth` row (A7); append audit `key.generated`; reissue the key-status list. `is_standby=1` is accepted only for HQC-192 and SLH-DSA-SHA2-128s when the active policy does not allow profiles 4/5.
3. **Rotate** (`POST /keys/{id}/rotate`): generates a new key with the same purpose/algorithm/owner, sets the old key `status='retired'`, `retired_at=now`, new key `supersedes_key_id=old`. Retired keys remain in the directory and can still decapsulate (KEM) or be used to verify older documents; they cannot be used to sign or to be selected as a recipient key. Tlog event `key_rotated`.
4. **Revoke** (`POST /keys/{id}/revoke`): body `reason` (enum in `revocations`), optional `note`, optional `effective_at` (only honoured for `key_compromise`, must satisfy `valid_from <= effective_at <= now`; otherwise forced to `now`). Insert `revocations` row, set `status='revoked'`, tlog event `key_revoked`, reissue the status list, create alert `critical` "Key revoked" for the institution and for every institution that received a document signed by it in the last 365 days. A revoked KEM key can still decapsulate **for its owner** (so old archives can be migrated); the UI labels this clearly.
5. **Expiry worker** (every 15 minutes): keys with `valid_until < now` and status `active` become `expired` (tlog `key_expired`, status list reissue); keys expiring within 30 days raise a `warning` alert `KEY_EXPIRING` once per key.
6. **Directory reads** return, for each key, the public data, status (computed with revocations), the directory signature and its verification result (`directory_signature_valid` boolean computed server-side), and tlog index.
7. **Key-status list** (`key_status_lists`): canonical JSON `{"issued_at","valid_until","keys":[{"key_id","status","valid_from","valid_until","revoked_effective_at"|null}],"revoked_documents":<list of revoked document ids>,"tlog":{"tree_size","root_hash_hex"}}`, signed `status-list/v2`. Reissued on every key/doc status change and by the status-list worker every `STATUS_LIST_VALIDITY_HOURS / 2` hours. `GET /public/key-status-list` returns the latest.
8. **Coverage** (`GET /keys/coverage`): for the caller's institution, per profile: list of missing `(purpose, algorithm)` items, used by the readiness widgets.

**Edge cases & errors.** Wrong/short passphrase → `422 VALIDATION_ERROR`; keystore directory not writable → `500 INTERNAL_ERROR` (nothing inserted, temp file removed); database failure after temp-file creation → temp file deleted; platform `admin_sig` locked (should never happen after startup) → `500` plus critical alert. Revoking an already revoked key → `409 INVALID_STATE`. Attempting to generate a key for another institution → `403 FORBIDDEN_CROSS_INSTITUTION`.

**UI/UX.**

- *My Keys* (`/keys/mine`): card grid grouped by purpose (Encryption keys, Signing keys, Officer keys, Standby keys). Each card: algorithm + family chip, status chip, validity progress bar (green → amber under 30 days → red expired), grouped fingerprint with copy, buttons Unlock/Lock, Rotate, Revoke. A coverage banner lists missing keys per profile ("To use HYBRID you still need: X25519 encryption key").
- *Generate Key wizard* (`/keys/generate`): Stepper Purpose → Algorithm (cards with family chip, public key/signature size shown from `GET /policy/profiles`, disabled with reason when unavailable) → Passphrase (twice, strength meter, warning "We cannot recover a lost passphrase") → Review & create; success screen shows the fingerprint and the transparency-log index.
- *Key Directory* (`/keys/directory`): searchable/filterable table of all approved institutions' keys (institution, purpose, algorithm, status, valid until, fingerprint); each row has a **Verify entry** button showing three green checks (directory signature valid, within validity window, not revoked) and a link to its transparency proof (A7).
- *Key detail drawer*: version history (supersedes chain) and revocation info.
- Empty state: "No keys yet — create your first signing and encryption keys."

*Talking point:* "A signature only proves that a key signed; the approved, signed key directory is what ties that key to a real institution."

#### C4 — Document upload and validation

**User story & goal.** As staff I upload a file safely and see its fingerprint before doing anything else.

**Business logic**

1. `POST /documents` (multipart, rate class `default`): fields `file`, `title`, `document_type`.
2. Stream the upload in 64 KiB blocks counting bytes; abort with `413 FILE_TOO_LARGE` once `MAX_UPLOAD_BYTES` is exceeded (the request body limit is also enforced by middleware using `Content-Length`).
3. Zero bytes → `422 FILE_EMPTY`.
4. Extension (lower-cased, from the sanitized filename) must be in `ALLOWED_EXTENSIONS`; declared MIME type must be in `ALLOWED_MIME_TYPES` and consistent with the extension; **magic bytes** must match: `.pdf` starts with `%PDF-`; `.png` with `89 50 4E 47 0D 0A 1A 0A`; `.jpg/.jpeg` with `FF D8 FF`; `.txt/.csv` must decode as UTF-8 without NUL bytes; `.json` must parse as JSON. Otherwise `415 FILE_TYPE_NOT_ALLOWED`.
5. Filename sanitization: take the basename, replace characters outside `[A-Za-z0-9._ -]` with `_`, collapse runs, max 120 characters, never start with `.`.
6. Compute SHA-256 and size. Write the draft to `DRAFT_STORAGE_DIR/<institution_id>/<doc_id>.bin` with mode `0600`; insert the document with `status='UPLOADED'`, `draft_path`. Append `document.uploaded` (payload: doc id, size, sha256, type).
7. Duplicate hint: if the same institution uploaded the same SHA-256 within 24 h, the response includes `duplicate_of` (non-blocking).
8. Sweeper (hourly): delete draft files older than `DRAFT_TTL_HOURS` for documents that are not `SENT`, and set `draft_path=NULL` on those rows (status unchanged). A document whose draft was swept cannot be prepared or sent: `409 INVALID_STATE` with message "Draft expired, upload again".

**Edge cases & errors.** Client disconnect mid-upload → partial file deleted, no row. Two parallel uploads of the same file are independent documents. Disk full → `500` with nothing inserted. A file whose extension is allowed but content mismatches (e.g., `.pdf` containing PNG bytes) → `415`.

**UI/UX.** *Upload step* of the New Document wizard (`/documents/new`): large drag-and-drop zone with the constraint text "PDF, TXT, PNG, JPG, JSON or CSV · up to {MAX_UPLOAD_BYTES formatted}" (value read from `GET /public/config`); selected-file card (name, size, detected type); upload progress bar from `XMLHttpRequest.upload.onprogress`; after upload the SHA-256 shown with copy button and the sentence "This fingerprint will be signed. Any later change to the file will be detected." Fields: Title (required), Document type (select). Errors map to specific messages ("File is larger than 1 MB", "This file's content does not look like a PDF").

*Talking point:* "Before anything is encrypted, the platform fingerprints the file; that fingerprint is what the sender will sign."

#### C5 — Prepare, send pipeline and crypto-agile policy

**User story & goal.** As staff I choose recipients and a cryptographic profile, and the platform signs, encrypts and delivers the document; the profile is governed by a versioned policy so the workflow never changes when algorithms do.

**Business logic — Prepare** (`POST /documents/{id}/prepare`, body `recipient_institution_ids[]`, optional `profile_id`, optional `shelf_life_years` (1–100) and `urgency` (`normal`|`urgent`, default `normal`) — the last two feed the risk engine of A10)

1. State must be `UPLOADED`, `AWAITING_APPROVAL` or `READY` (re-prepare clears manifest, approvals and cosignatures; status back to `UPLOADED` before re-running). Draft must exist.
2. `1 <= len(recipients) <= MAX_RECIPIENTS_PER_DOCUMENT`; no duplicates; recipient != sender; each `approved` and allowed by `send_permissions` (`SEND_NOT_PERMITTED`).
3. **Risk assessment (A10).** Call `RiskService.assess(document_type, shelf_life_years, urgency, size_bytes)` (active risk model, policy in force, enabled profiles, measured benchmark figures when available). `profile_id` defaults to `risk.recommended_profile_id` when enforcement is not `off` and a recommendation exists, otherwise to the current policy's `default_profile_id`. The chosen profile must satisfy `profile_allowed` (R-POL-7), `enabled_by_build`, and the risk rules R-POL-9 and R-POL-11 (`409 RISK_POLICY_VIOLATION` / `409 RISK_NO_COMPLIANT_PROFILE`, depending on `RISK_ENFORCEMENT`). The assessment is stored in the document's single `risk_assessments` row (replaced on re-prepare) and `risk.assessed` is appended.
4. **Key coverage** for the sender (sig components) and each recipient (KEM components): choose for each component the single `active`, in-validity key of that algorithm (the most recently created if several); missing → `409 KEY_COVERAGE_MISSING` with `details.missing=[{institution_id, purpose, algorithm}]`. For profiles 4/5 missing standby keys produce `STANDBY_KEYS_MISSING`.
5. Build the manifest (5.0.6): new `nonce_prefix` (4 random bytes), `chunk_size=CHUNK_SIZE_BYTES`, `chunk_count`, `approval` block from the active approval policy for `(sender institution, document_type)` if one exists, `created_at=now`. Store `manifest_json`, `manifest_hash_hex`, `profile_id`, `policy_version`, `chunk_*`, `nonce_prefix_b64u`, `prepared_at`. Insert nothing into `document_recipients` yet (that happens at send).
6. New status = `AWAITING_APPROVAL` if `manifest.approval` is set, else `READY`. Append `document.prepared`. Response includes the **risk assessment** (`PrepareOut.risk`, A10) and a **size preview**: estimated package bytes = `payload` ciphertext (`size + 16 × chunk_count + 4 × chunk_count`) + header size estimate (computed by building the header with zero-filled signature placeholders of the exact algorithm lengths).

**Business logic — Send** (`POST /documents/{id}/send`)

1. Acquire the per-document `asyncio.Lock`. Require status `READY`; else `409 INVALID_STATE`.
2. Checks: current policy version equals `manifest.policy_version` (else `409 POLICY_CHANGED`); `now - prepared_at <= MANIFEST_MAX_AGE_HOURS` (else `409 MANIFEST_STALE`); sender and every recipient institution `approved`; `send_permissions` still allowed; every key id named in the manifest still `active` and in validity (else `409 KEY_NOT_USABLE` with `details.reprepare=true`); approvals threshold met when `manifest.approval` is set (`409 APPROVALS_INCOMPLETE`); **risk re-check** R-POL-10 — the stored assessment inputs are re-evaluated with the current risk model and policy, and the chosen profile must still be a candidate (`409 RISK_POLICY_VIOLATION` with `details.reprepare=true`; only in `enforce` mode).
3. Unlock check: the sender's `sig` keys for all profile components must be in the vault → else `409 KEY_LOCKED`.
4. Read the draft; recompute SHA-256 and compare to `documents.sha256_hex` (mismatch → `500 INTERNAL_ERROR` and alert, draft corrupted).
5. DEK = `os.urandom(32)`. Split plaintext into chunks (`split_plaintext`), encrypt (`encrypt_chunks`) with `nonce_prefix` from the manifest and `manifest_hash`; concatenate records into `payload`.
6. Origin signature: `sign_components(profile, sender_secret_keys, b"manifest/v2", ctx, canonical_manifest)`.
7. For each recipient and then once for the sender (if the sender has KEM coverage for the profile): for each KEM component `encaps(pk)` → `(ct_i, ss_i)`; X25519 encaps = ephemeral key exchange (5.0.2); `kek = derive_kek(<the arguments listed in 5.0.9>)`; `nonce = os.urandom(12)`; `wrapped = wrap_dek(kek, dek, doc_id, recipient_id, nonce)`.
8. Assemble the header (5.0.7) including existing cosignatures from `document_signatures` (kind `cosign`), build the package bytes, compute `package_sha256_hex` and `payload_sha256_hex`.
9. `storage.put(key, package)`. Then one database `batch`: `UPDATE documents SET status='SENT', sent_at=?, package_*=?, payload_sha256_hex=?, draft_path=NULL WHERE id=? AND status='READY'`; insert `document_recipients` (`DELIVERED`), `key_wraps` (generation 1), `document_signatures` (kind `origin`, one per component); evidence record insert (A2, if archive feature available); audit events `document.sent` and one `document.delivered` per recipient; `package_sha256_hex` UNIQUE violation → delete object, `409 PACKAGE_REPLAY`. If the batch fails, delete the stored object (best effort) and return `500`.
10. Delete the draft file. Create an `info` alert for each recipient institution ("New document from …"). Return the timings per step (hash, sign, encaps, hkdf, encrypt, pack, store) in ms.

**Edge cases & errors.** Two concurrent send calls: the lock serialises them; the second sees `SENT` → `409 INVALID_STATE`. Process crash after `storage.put` and before the batch: an orphan object remains; the startup sweeper lists objects without a matching `documents.package_object_key` older than 1 hour and deletes them. Recipient key rotated after prepare → `KEY_NOT_USABLE`. Storage failure (R2 down) → `503 CLOUD_UNAVAILABLE`, nothing persisted. Profile disabled between prepare and send → `PROFILE_NOT_AVAILABLE`.

**UI/UX.** *New Document wizard* (`/documents/new`, 4 steps, progress saved in the URL as `?doc=<id>&step=<n>`):

1. *Upload* (C4).
2. *Recipients & protection*: the **Risk Advisor panel** of A10 (retention slider, urgency toggle, live Mosca gauge, "Recommended by risk engine" badge, blocked profiles with reason chips, *Why this profile?* accordion) sits above the profile cards. Recipient multi-select with institution chips and a counter "3 of 20"; each option shows an availability dot (green = has all required keys for the chosen profile, amber = missing keys, red = not permitted). **Profile selector**: cards for every enabled profile showing name, family chip, algorithm list, and "Package overhead ≈ N KB" (from `GET /policy/profiles`); profiles not allowed by the policy appear disabled with the reason "Not allowed by policy v{N}"; the risk engine's recommendation is pre-selected and badged *Recommended by risk engine*, otherwise the policy default is pre-selected and badged *Recommended by policy*. Live **Protection summary** box: "Only the recipients can read this file · Origin is signed with {sig list} · Key agreement: {kem list}".
3. *Approvals* (only when required; embeds the Approvals panel of A3).
4. *Review & send*: summary card (title, hash, recipients, profile, policy version), inline *Unlock keys* button if needed, **Send securely** button. Sending shows the 7-step progress timeline with each step turning green and its measured duration; the success state shows "Delivered to N recipients", total time, package size and overhead, and buttons *Open document* / *Send another*.

*Talking point:* "The same upload-and-send workflow runs under classical, hybrid or post-quantum protection — the versioned policy decides, not the application code."

#### C6 — Inbox, Outbox, acceptance and status tracking

**User story & goal.** As staff I see what I sent and received, accept or reject received documents, and track each transfer's status.

**Business logic**

1. `GET /documents?box=outbox|inbox` returns metadata only. Outbox: documents of the caller's institution (all statuses; drafts included); Inbox: rows from `document_recipients` for the caller's institution. Filters: `status`, `document_type`, `institution_id` (counterparty), `q` (title substring, case-insensitive), `from`/`to` (created/delivered date), `profile_id`. Auditors and officers see metadata only.
2. `GET /documents/{id}` returns the document, recipients with statuses (visible to the sender: all recipients; to a recipient: only its own row plus the recipient list from the manifest), signatures summary, approvals summary, receipts summary and policy/profile info. Visibility rule: sender institution, a listed recipient institution, platform admin (metadata only) or auditor (metadata only); anyone else → `404 NOT_FOUND` (not 403, to avoid existence leaks).
3. `POST /documents/{id}/accept` / `reject` (recipient, permission `doc.recipient_actions`, state `DELIVERED`): `reject` requires `reason` (3–500 chars). Append `document.accepted`/`document.rejected`; the sender receives an alert.
4. `GET /documents/{id}/package` (sender or recipient institution): streams the ciphertext package, sets `last_downloaded_at` for recipients, appends `document.downloaded_ciphertext` (server-attested download event).
5. `GET /documents/{id}/timeline` returns the ordered list of status events (from the audit log filtered by entity id) for the timeline component.

**Edge cases & errors.** Accepting a revoked document → `409 DOCUMENT_REVOKED`. Rejecting after verification → `409 INVALID_STATE`. Unknown or foreign id → `404`.

**UI/UX.** *Outbox* (`/outbox`) and *Inbox* (`/inbox`) share `DocumentTable`: columns Title, Type, Counterparty, **Profile chip**, Status chip, **Receipt icon** (none / signed / pending), **Approvals progress** (e.g., 2/3) when relevant, Date; filter bar; pagination; inbox rows with `DELIVERED` status are bold with a "New" dot. Row click → *Document detail* (`/documents/:id`) with tabs: **Overview** (metadata, hash, recipients, `StatusTimeline`), **Verification** (C7), **Approvals** (A3), **Receipts** (A3), **Archive** (A2), **Envelope** (A4), **Audit trail** (audit entries for this document). Inbox detail shows primary buttons *Accept* / *Reject* (reject opens a reason dialog) and, after acceptance, *Verify now*. Empty states: "Nothing in your inbox yet." / "You have not sent any documents. Start with New Document."

*Talking point:* "Every document has a visible life cycle — uploaded, delivered, accepted, verified, receipted — and each step is recorded."

#### C7 — Recipient verification, verification report and plaintext access

**User story & goal.** As a recipient I decrypt a document and receive a clear, human-readable verdict on whether it is authentic and unaltered.

**Business logic**

1. `POST /documents/{id}/verify` (permission `doc.recipient_actions`; the document must be `SENT`/`REVOKED` visible to the caller; recipient status `ACCEPTED`, `VERIFIED` or `VERIFICATION_FAILED`). The recipient's KEM secret keys (components of the *current wrap's* profile) must be unlocked (`KEY_LOCKED`).
2. Run the algorithm of 5.0.12 with timing per check. The monitor (A7) is invoked for `CHK-06` using the verifying institution's stored head.
3. Persist `verification_results` (`checks_json`, `report_json`, `duration_ms`); update `document_recipients.status` (`VERIFIED` or `VERIFICATION_FAILED`, `last_verification_id`); append `document.verified` or `document.verification_failed` (payload lists failed check ids).
4. `GET /documents/{id}/verifications` lists past results; `GET /documents/{id}/report` returns the latest report model; `GET /documents/{id}/report.pdf` renders the same model with `reportlab` (A4, one page: header badge, summary sentence, check table, key fingerprints, timings, generated-at time, and the footer "Research prototype — not independently certified").
5. `GET /documents/{id}/plaintext` (permission `doc.recipient_actions`): requires the latest verification `overall='verified'` performed after any revocation/key change (`VERIFICATION_REQUIRED` otherwise), the document not revoked, keys unlocked. Decrypts chunk by chunk and **streams** the response with `Content-Disposition: attachment` and the original filename and MIME type; appends `document.downloaded_plaintext`. Memory use stays O(chunk size).
6. **Summary sentence templates** (exact text, `{}` filled from the report): verified — *"Verified. {sender_name} sent this on {date} UTC. It is signed with {sig_algs}, the sender's key was approved and not revoked, and the contents match the signed fingerprint."*; failed — *"NOT VERIFIED. {first_failed_check_plain_text}. Do not rely on this document."* with plain-text reasons per check id: CHK-01 "The package is damaged", CHK-02 "This document was not addressed to your institution", CHK-03 "The sender has withdrawn this document", CHK-04 "The package does not follow the security policy that applied when it was sent", CHK-05 "The sender's key was not trusted at the time", CHK-06 "The key directory failed its transparency check", CHK-07 "The document could not be decrypted or was modified", CHK-08 "The sender's signature is invalid", CHK-09 "Not enough authorised officers approved this document", CHK-10 "The contents do not match the signed fingerprint", CHK-11 "The structured content proof is invalid", CHK-12 "The long-term archive seal chain is broken".

**Edge cases & errors.** Wrong recipient key → decryption fails → `CHK-07 fail`, overall failed (not an HTTP error; HTTP 200 with the report). Missing keys → `409 KEY_LOCKED`. Revoked document: verify returns a report with `CHK-03 fail`; plaintext → `409 DOCUMENT_REVOKED`. Very slow verification (> 30 s) → request keeps running; frontend shows the progress state and allows leaving the page (result appears in the Verification tab).

**UI/UX.** *Verification tab/page* (`/documents/:id/verification`): a **Verify now** button (disabled until accepted) running a vertical `Stepper` that fills with the 12 checks as results arrive (the server returns all results at once; the UI animates them in order for clarity, 150 ms apart). Result view: large banner (green *Verified* / red *Not verified*), the summary sentence, a checklist with icon, name, status chip and plain-language detail per check (expandable *Technical detail*), timing bar chart per step, sender/recipient key fingerprints, algorithm names, policy version, sent time, and actions: **Download report (PDF)**, **Download decrypted file** (disabled with tooltip unless verified), **Sign receipt** (A3), **Export offline bundle** (E3). Failed state shows the first failed check in red at the top.

*Talking point:* "The report answers four questions: could it be decrypted, was the signature valid, was the sender's key trusted, and does the content match what was signed."

#### C8 — Document revocation

**User story & goal.** As a sender I can withdraw a document's validity for future access and verification, understanding that already downloaded copies cannot be recalled.

**Business logic.** `POST /documents/{id}/revoke` (body `reason` enum from `revocations.reason` limited to `sender_withdrawn|error|other`, optional `note`). Allowed for the sender institution (`doc.revoke`) or the platform admin. Effects in one `batch`: insert `revocations(entity_type='document')`; `documents.status='REVOKED'`, `revoked_at`, `revoke_reason`; delete the draft if still present; audit `document.revoked`; reissue the key-status list (adds the id to `revoked_documents`); alert `warning` to all recipients. The stored package is **not** deleted (the audit trail and receipts stay verifiable). Revoking an already revoked document → `409 INVALID_STATE`.

**Edge cases & errors.** Revocation after a recipient already verified: their stored report stays but any new verify returns `CHK-03 fail`; plaintext is blocked. Offline verifiers learn of the revocation only from a status list issued after the revocation (documented in the bundle verify output as "status list issued at …").

**UI/UX.** *Revoke dialog* on Document detail: danger-styled button *Revoke document*; dialog text "Recipients will no longer be able to verify or download this document through the platform. Copies already downloaded cannot be recalled."; reason select, optional note, and a confirmation field requiring the text `REVOKE`. After revocation a red banner "Revoked on {date} — {reason}" is pinned to the document header and all action buttons for recipients are disabled with tooltips.

*Talking point:* "Revocation changes the platform's trust decision; it is honest about what it cannot do — it cannot reach into a copy already downloaded."

#### C9 — Tamper-evident audit log

**User story & goal.** As an auditor I can read every security-relevant event and prove that the log has not been altered.

**Business logic.** `AuditService.append` as defined in 5.0.14, called by services through `await audit.append(event_type, actor, entity_type, entity_id, payload)`; failure to append aborts the surrounding business operation (the operation's database `batch` and the audit insert are separate, so services append the audit event **after** the state change and, if the append fails, return `500` and raise alert `AUDIT_APPEND_FAILED`). `GET /audit` supports filters `event_type[]`, `actor_user_id`, `actor_institution_id`, `entity_id`, `from`, `to`, `limit`, `offset`; visibility: platform_admin all, inst_admin/auditor own institution (`actor_institution_id` equals theirs **or** the entity is a document where they are sender/recipient). `GET /audit/verify?from_seq=&to_seq=` (permission `audit.verify`) runs `verify_chain` over the whole range (default entire log) and appends `audit.integrity_checked`. `GET /audit/export?format=jsonl` streams entries.

**Relation to A9 (epoch seals).** The hash chain defined here stays the ordering and local-tamper-detection mechanism (AD-21). Feature A9 groups the entries into signed Merkle epochs, so that a single event can be proved with a short offline proof (`GET /audit/epochs…`, bundle member `audit_proofs`, check `OFF-12`). `GET /audit/verify` checks the chain only; `GET /audit/epochs/verify` checks the seals as well.

**Edge cases & errors.** A broken chain returns `{ok:false, first_bad_seq, reason}` with HTTP 200 and creates a `critical` alert `AUDIT_CHAIN_BROKEN`. Concurrency: lock + unique `seq` retry (5.0.14). Large logs: verification streams in pages of 1,000 rows.

**UI/UX.** *Audit Log* (`/audit`): filter bar (event-type multi-select grouped as in the registry, institution, date range, entity id search); virtualised table (Seq, Time, Actor, Event chip, Entity, short hash, and a *Sealed · epoch k* chip or *pending* — A9); row expansion shows pretty-printed payload and the full `prev_hash` / `entry_hash` with copy buttons and an arrow icon visualising the chain link; **Verify chain integrity** button runs the check with a progress bar and shows a green banner "Chain intact — {N} entries checked in {ms} ms" or a red banner naming the first bad sequence number; **Export** button; a **Seal now** button (permission `audit.seal`) and a link to the *Audit Seals* page (A9).

*Talking point:* "Each log entry contains the hash of the previous one, so changing or deleting any past entry breaks every link after it — and the check shows exactly where."

#### C10 — Supporting security controls

**User story & goal.** The platform defends itself against abuse and common web attacks, and users see clear feedback when a control triggers.

**Business logic** (details in section 7): rate limiting classes (5.0.1), request size limits, strict JSON validation (Pydantic `extra="forbid"`), CORS allow-list, security headers, replay protection (`documents.id` and `package_sha256_hex` unique; receipts unique per document+recipient), AES-GCM tag failures treated as hard rejection (`CHK-07`), and failed access attempts audited. TLS: in development the app runs on `http://localhost`; the `README` and `docs/ARCHITECTURE.md` document terminating TLS with Caddy (`caddy reverse-proxy --from https://localhost --to :8000`) or `uvicorn --ssl-keyfile --ssl-certfile`, and the app sets `Secure` cookies and HSTS only when `X-Forwarded-Proto=https` or the request is HTTPS.

**Edge cases & errors.** `429 RATE_LIMITED` includes `Retry-After`; oversized body → `413`; unsupported media type → `415`.

**UI/UX.** The API client reads `Retry-After` and shows a toast "Too many requests — try again in {N}s" and disables the triggering button for that duration. *System Info* (`/admin/system`, platform_admin): read-only panel listing app version, `DEMO_MODE`, DB backend, storage backend, liboqs version, enabled algorithm list, active policy, upload limit, and a "Security headers" check that fetches `/public/health` and displays the response headers.

*Talking point:* "Beyond the cryptography, the platform rate-limits, validates every input, and refuses any package whose authentication tag fails."

#### C11 — Benchmark module and dashboard

**User story & goal.** As the platform admin I measure what post-quantum protection costs on this machine and present the results as tables and graphs.

**Business logic**

1. `POST /benchmarks/run` (permission `benchmark.run`, rate class `heavy`): body `profile_ids[]` (default all enabled profiles), `sizes[]` in bytes (default `BENCH_DEFAULT_SIZES`, each 1 KiB … 26,214,400), `runs` (5–200, default `BENCH_DEFAULT_RUNS`), `warmup` (0–10, default 2), `micro_iterations` (20–1000, default 200), `storage_mode` (`local` default; `cloud` only if `STORAGE_BACKEND=r2` or `DB_BACKEND=d1`). Only one run may be `RUNNING`; else `409 CONFLICT`. Returns `202` with the run id; execution happens in a background task.
2. The run captures `system_json` (CPU model, threads, RAM, OS, Python, liboqs and liboqs-python versions, `cryptography` version, CPU governor, `DEMO_MODE`), then for each profile: **sizes** (public keys, secret keys, ciphertexts, signatures, shared secret; `size` category), **primitive timings** (`kem_keygen`, `kem_encaps`, `kem_decaps`, `sig_keygen`, `sig_sign` of a 1 KiB message, `sig_verify`; `primitive` category; `micro_iterations` each, 3 warm-ups), **end-to-end** (for every size: `runs` full prepare-free internal sender+receiver passes using the same `pqdx_core` functions as production, with synthetic institutions created in memory — never touching real data — metrics `e2e_sender`, `e2e_receiver`, `e2e_total`, `package_bytes`, `overhead_bytes`, `throughput_mb_s`; plus `step` category rows per step: hash, manifest, sign, kem_encaps, hkdf, aes_encrypt, pack, unpack, kem_decaps, aes_decrypt, sig_verify, hash_check), and record `peak_rss_mb` (`resource.getrusage`) as a `count`-unit row. Optionally (flags `include_merkle`, `include_migration`, `include_chunking`, `include_audit`, default true) the A5, A4, E4 and A9 benchmarks defined in their features (the A9 rows use `profile_id = 0` and category `audit_epoch`). The migration benchmark uses its own fixed sizes of 10, 50 and 100 MiB (streamed through temporary files, needs 400 MiB free disk; fewer sizes are run with a note if space is short), independent of the 26,214,400-byte cap that applies to end-to-end sizes.
3. Statistics for every metric: n, min, median, mean, p95 (linear interpolation), max, sample standard deviation (as in `pqdx_benchmark.py`).
4. Results are inserted into `benchmark_results` in batches of 200 rows. `status` becomes `COMPLETED` or `FAILED` (with `error_message`). Append `benchmark.started`/`benchmark.completed`.
5. `GET /benchmarks/runs`, `GET /benchmarks/runs/{id}` (status + progress `{done_steps,total_steps,current_label}`), `GET /benchmarks/runs/{id}/results?category=&profile_id=&metric=`, `GET /benchmarks/runs/{id}/export?format=csv|json`, `GET /benchmarks/compare?run_a=&run_b=` (matching metrics with ratio b/a).
6. **Backend rule:** benchmarks use **liboqs only** (AD-05). If a run is started while liboqs is unavailable the endpoint returns `409 PROFILE_NOT_AVAILABLE`.

**Edge cases & errors.** Server restart during a run: on startup any `RUNNING` run is marked `FAILED` with `error_message="interrupted by restart"`. Memory guard: sizes above 26,214,400 rejected `422`. Cloud mode network failure → run `FAILED` with the cloud error text.

**UI/UX.** *Benchmarks page* (`/admin/benchmarks`, view for all roles): **Run panel** (profile checkboxes with disabled reasons, size chips, runs slider, storage mode radio with the note "Cloud timings include network delay and are labelled separately", **Start benchmark**), a live progress card (progress bar + current step label, polling `GET /benchmarks/runs/{id}` every 2 s), and **Results tabs**: *Sizes* (grouped bars per profile: public key, ciphertext, signature, package overhead), *Primitives* (bars, linear/log toggle, ops/sec table), *End-to-end* (line chart size → median total ms per profile + table with median/p95/min/max/MB/s + overhead %), *Step breakdown* (stacked bars per profile for the chosen size), *Merkle batch* (A5 chart), *Migration* (A4 chart), *Chunking* (memory vs size), *Audit proofs* (A9 chart: chain verification vs Merkle proof). A link opens the **Deployment Index** of A11, which ranks the measured profiles under a chosen weighting preset. Header shows run metadata chips (CPU, governor, liboqs version, runs, date). **Compare runs** drawer (local vs cloud, before/after) with ratio column. Buttons *Export CSV*, *Export JSON*, *Copy as Markdown table*. Every chart has a table toggle and shows the sample count in its subtitle.

*Talking point:* "We measured, on an ordinary 8 GB laptop, that the real cost of post-quantum protection is mostly size — about 4 KB per document — rather than time."

#### C12 — Adversarial security test runner

**User story & goal.** As the platform admin I run the full attack suite from the interface and show that every attack is rejected.

**Business logic.** `POST /security-tests/run` (permission `securitytest.run`, rate class `heavy`, optional body `features[]` to run a subset, e.g. `["C7","A5"]`). The service creates a **sandbox** (two temporary institutions with temporary key files in a temp keystore, in-memory SQLite database seeded by the test fixtures — the real database and keystore are never touched), executes the catalogue of tests `SEC-xx` defined in section 8.4 sequentially, and stores `security_test_runs` with `report_json` entries `{test_id, feature, name, attack, expected, actual, verdict}` where verdict is `pass` iff `actual` equals `expected` (an attack must be rejected with the expected error code or check failure). `GET /security-tests/runs`, `GET /security-tests/runs/{id}`. Append `securitytest.completed`. The fixed catalogue is complemented by the **systematic mutation fuzzer** of A11 (`/assurance/fuzz/…`), which uses the same sandbox principle but generates its attacks by operators and seeded randomness.

**Edge cases & errors.** A test that raises an unexpected exception is `fail` with the exception class name (no stack trace). The runner times out each test at 20 s. Only one run at a time (`409 CONFLICT`). Tests for unavailable algorithms are `skipped` and counted separately.

**UI/UX.** *Security Tests page* (`/admin/security-tests`): **Run all tests** button and per-feature *Run* buttons; a summary header (donut: passed/failed/skipped, total time); an accordion per feature with rows *Attack → Expected → Actual → verdict chip*; filter *Show failures only*; export JSON. While running, rows appear live (polling every 1.5 s). A red banner appears if any test failed. A link "Go deeper: fuzz the verifier" opens the Assurance Lab (A11).

*Talking point:* "We don't just show that it works — we run tampering, forgery, replay and downgrade attacks and show every one is rejected."

#### C13 — Dashboard and alerts

**User story & goal.** As any user I see what needs my attention on arrival.

**Business logic.** `GET /dashboard/summary` returns role-specific cards: *all*: unacknowledged alerts, active policy version/profile/emergency flag, unlocked keys; *staff/inst_admin*: inbox `DELIVERED` count, outbox by status counts, keys expiring in 30 days, key-coverage gaps; *officer*: pending approvals count; *auditor/inst_admin/platform_admin*: last audit-integrity check result and time; *platform_admin*: pending institutions, latest benchmark run, latest security-test result, latest fuzz-run compliance, audit seal status (last seal age, pending entries); *all roles with `risk.view`*: Quantum Exposure Score range (`qes_low`–`qes_high`) of the caller's institution (`platform_admin`: all). `GET /alerts` (filters `acknowledged`, `severity`), `POST /alerts/{id}/ack`. Alert kinds (exact strings): `INSTITUTION_PENDING`, `NEW_DOCUMENT`, `DOCUMENT_REVOKED`, `KEY_EXPIRING`, `KEY_REVOKED`, `APPROVAL_REQUESTED`, `APPROVAL_REJECTED`, `SEAL_RENEWAL_DUE`, `TLOG_INCONSISTENCY`, `TLOG_SPLIT_VIEW`, `AUDIT_CHAIN_BROKEN`, `AUDIT_APPEND_FAILED`, `POLICY_EMERGENCY`, `CLOUD_UNAVAILABLE`, `AUDIT_SEAL_OVERDUE`, `AUDIT_SEAL_FORK`, `EXPOSURE_HIGH`, `FUZZ_FAILURE`, `RISK_MODEL_TAMPERED`.

**Edge cases & errors.** Acknowledging another institution's alert → `404`. Platform-wide alerts (`institution_id` NULL) are visible to platform_admin only.

**UI/UX.** *Dashboard* (`/`): responsive card grid (counts as large numbers with trend-free captions), an **Alerts panel** (severity icon, message, time, *Acknowledge* and *Open* buttons; critical alerts pinned red), *Quick actions* row (New document, Unlock keys, Verify next inbox item), and a **Security posture strip** showing: policy badge, audit chain status chip, transparency log status chip (last monitor result), archive "renewal due" count, **audit seals** chip ("last seal {x} min ago · {n} pending", A9), **quantum exposure** chip (band colour and `low–high`, A10) and **fuzz** chip ("{n} % · {age}", A11). Empty alert state: "No alerts — all clear."

*Talking point:* "One screen tells each person what needs attention — pending approvals, expiring keys, or a failed integrity check."

---

### 5.3 Extensions (E1–E5)

#### E1 — Hybrid mode (X25519 + ML-KEM-768, ECDSA-P256 + ML-DSA-65)

**User story & goal.** As an institution I can protect a document so that it stays secure unless **both** a classical and a post-quantum algorithm are broken, selected through the same policy as every other mode.

**Business logic**

1. Profile 3 `HYBRID` (5.0.5). KEM components: `X25519` then `ML-KEM-768`; signature components: `ECDSA-P256` then `ML-DSA-65`.
2. **Key establishment (send):** for the recipient's two KEM keys run `encaps` independently, producing `(ct_x, ss_x)` and `(ct_k, ss_k)`. `kem_ciphertexts = [ct_x, ct_k]`. The KEK is `derive_kek(shared_secrets=[ss_x, ss_k], profile_name="HYBRID", doc_id, sender_id, recipient_id, recipient_key_id = kem_key_ids[0], kem_ciphertexts=[ct_x, ct_k], recipient_kem_public_keys=[pk_x, pk_k])` (5.0.9). This is the **transcript-bound combiner**: both secrets, both ciphertexts and both public keys enter HKDF-SHA-256, so removing or substituting a component changes the KEK.
3. **Key establishment (receive):** decapsulate both components with the recipient's two secret keys, derive the same KEK, unwrap the DEK. An X25519 exchange that yields the all-zero shared secret (invalid/low-order point) is rejected (`cryptography` raises `ValueError`) → `CHK-07 fail`.
4. **Signing:** both components sign the **same** signed bytes (`manifest/v2`, ctx contains `profile_id=3`). The header carries two `origin` signature entries with `component_index` 0 and 1. Verification requires **both** (`verify_components`, 5.0.4).
5. **Directory:** each institution registers two `kem` keys (X25519, ML-KEM-768) and two `sig` keys (ECDSA-P256, ML-DSA-65). The manifest lists both key ids in order (`kem_key_ids`, `sender.key_ids`). Coverage (C3) reports missing components by name.
6. **Labelling:** the UI and the report state "Experimental combiner — a prototype design, not a reviewed production design". The label is a constant `HYBRID_EXPERIMENTAL_NOTE` shown on the profile card, the Envelope Inspector and the report.

**Edge cases & errors.** Recipient owns only one of the two KEM keys → `KEY_COVERAGE_MISSING` naming the missing algorithm. A package whose header carries only one signature entry → `CHK-08 fail` (`component_count`). An attacker replacing `ct_k` → wrong KEK → GCM tag failure (`CHK-07`). Rotating only one of the two keys is allowed; the manifest records exactly which ids were used.

**UI/UX — Protection Modes page** (`/advanced/modes`): three side-by-side cards (**Classical**, **Hybrid**, **Post-quantum**) listing algorithms, measured package overhead (from the latest benchmark run, "no benchmark yet" otherwise) and signature sizes. Above them a **"What if…?" simulator** with two toggles: *"A quantum computer breaks X25519 / ECDSA"* and *"A flaw is found in ML-KEM / ML-DSA"*. Each card turns its rows (*Confidentiality*, *Sender authenticity*) green/red from a static truth table: Classical breaks when the first toggle is on; PQC breaks when the second is on; **Hybrid breaks only when both are on**. A caption explains each combination in one sentence. A **Use this mode** button deep-links to the New Document wizard with the profile preselected (only if allowed by the policy). Tooltip on the Hybrid card: the experimental-combiner note.

*Talking point:* "Hybrid mode means an attacker must break both the old and the new mathematics at once."

#### E2 — ML-DSA / ML-KEM parameter-set comparison

**User story & goal.** As an evaluator I can see how each increase in security level changes key size, signature size, speed and package size.

**Business logic**

1. Profiles 6 (`LATTICE_L1`: ML-KEM-512 + ML-DSA-44), 2 (`LATTICE`: 768 / 65) and 7 (`LATTICE_L5`: 1024 / 87) are fully usable profiles when allowed by policy, and are always included in benchmark runs when selected (C11).
2. Static facts shown beside measurements (exact values): NIST security category — ML-KEM-512 = 1, ML-KEM-768 = 3, ML-KEM-1024 = 5; ML-DSA-44 = 2, ML-DSA-65 = 3, ML-DSA-87 = 5.
3. `GET /benchmarks/parameter-comparison?run_id=` (default: latest completed run containing profiles 6, 2 and 7) returns per profile: `kem_public_key`, `kem_ciphertext`, `sig_public_key`, `signature`, `package_overhead_bytes` (for the smallest benchmarked size), medians of `kem_encaps`, `kem_decaps`, `sig_sign`, `sig_verify`, `e2e_total` for each benchmarked size, and the ratios relative to profile 2.
4. If no qualifying run exists the endpoint returns `200` with `{"run_id": null, "profiles": []}`.

**Edge cases & errors.** A run missing one of the three profiles → the missing profile is listed in `missing_profile_ids` and the chart shows a dashed placeholder. Algorithm unavailable in the build → profile disabled (`PROFILE_NOT_AVAILABLE`).

**UI/UX — Parameter Lab** (`/advanced/parameters`): a **security-level slider** (Level 1 / 3 / 5) that highlights the matching column; a grouped bar chart (*signature size*, *public key size*, *package overhead*) with a linear/log toggle; a line chart *signing time vs security level*; a table with the ratios ("ML-DSA-87 signatures are 1.40× larger than ML-DSA-65"); a **Run benchmark for these three profiles** button (permission `benchmark.run`) that starts a run (`profile_ids=[6,2,7]`) and then refreshes. Empty state when no data: "Run the benchmark to compare security levels."

*Talking point:* "Higher security levels cost bytes and a little time — the Parameter Lab shows exactly how much on this machine."

#### E3 — Offline verification bundle and command-line verifier

**User story & goal.** As a third party I can check a document's origin and integrity **without using the platform's server**, knowing exactly how fresh the revocation information is.

**Bundle format** (`pqdx-bundle/1`, canonical JSON file `<doc_id>.pqdx-bundle.json`; contains **no plaintext and no ciphertext**):

```json
{
  "format": "pqdx-bundle/1",
  "created_at": "2026-12-22T10:00:00.000000Z",
  "document": {"manifest": "<manifest object>", "sent_at": "…Z", "package_sha256_hex": "…", "payload_sha256_hex": "…"},
  "signatures": [ {"kind":"origin","component_index":0,"algorithm":"ML-DSA-65","key_id":"…","signature_b64u":"…"} ],
  "cosignatures": [ ],
  "receipts": [ {"receipt": "<canonical receipt object>", "signatures": [ ] } ],
  "keys": [ {"entry": "<directory entry (5.0.10)>", "directory_signature_b64u": "…", "directory_signing_key_id": "…"} ],
  "platform_keys": [ {"key_id": "…", "purpose": "admin_sig", "algorithm": "ML-DSA-65", "public_key_b64u": "…", "fingerprint_hex": "…"} ],
  "status_list": {"list": "<canonical status list>", "signature_b64u": "…", "signing_key_id": "…"},
  "tlog": {"sth": {"tree_size": 17, "root_hash_hex": "…", "timestamp": "…", "signature_b64u": "…", "signing_key_id": "…"}, "inclusion": [ {"key_id": "…", "leaf_index": 4, "path_hex": ["…"], "event": "<tlog event>"} ]},
  "batch": null,
  "record": null,
  "evidence": null,
  "seals": [],
  "audit_proofs": []
}
```

`batch` = `{"header": <batch header object of A5>, "signatures": <list of signature entries>, "leaf_index": <int>, "salt_b64u": <string>, "path_hex": <list of hex strings>}` (A5); `record` = `{"header": <record header object of A6>, "signatures": <list of signature entries>}` (A6); `evidence` = `{"record": <evidence record object of A2>, "signature_b64u": <string>, "signing_key_id": <string>}` and `seals` = ordered list of `{"seal": <seal body object of A2>, "signature_b64u": <string>, "key_id": <string>, "algorithm": <string>}` plus the platform archive key entry in `platform_keys` (A2).

`audit_proofs` (A9; optional — bundles created before revision 1.1.0 omit it and are treated as having an empty list) = list of `AuditProofOut` objects (`{"event", "seal", "seal_signature_b64u", "seal_signing_key_id", "proof": {"leaf_index","leaf_count","path_hex"}}`, section A9), at most `AUDIT_PROOF_MAX_EVENTS`, covering the events `document.sent`, `document.delivered`, `document.accepted`, `document.rejected`, `document.revoked` and `receipt.signed` of this document that are already sealed. Each proof is about 0.5–1.5 KB. Events that are not yet sealed are left out and the export response states `audit_proofs_pending: n`.

**Trust anchor.** The verifier must be told which platform key to trust. `GET /public/trust-anchor` returns `{"format":"pqdx-trust-anchor/1","algorithm":"ML-DSA-65","key_id","public_key_b64u","fingerprint_hex"}` for the platform `admin_sig` key. The user obtains this file **out of band** (printed in the user guide, shown in the Key Directory page) and passes it to the CLI; the CLI never trusts a key merely because it is inside the bundle. Archive/tlog platform keys inside the bundle are accepted only if their directory entries verify under the trust anchor.

**Business logic — export** (`POST /documents/{id}/bundle`, permission `bundle.export`): requires the document to be `SENT`/`REVOKED` and visible to the caller; takes the latest status list (reissues one first if older than 1 hour), the latest STH, inclusion proofs for every sender key (and for the batch/record/seal material where present); first seals any pending audit entries (`AuditEpochService.seal("bundle")`) and adds the audit proofs of the document's events (A9); writes the file to `BUNDLE_STORAGE_DIR`; inserts `offline_bundles`; appends audit `document.bundle_exported` (and `directory.status_list_issued` if a list was reissued first).

**Business logic — CLI** (`backend/pqdx_verify/cli.py`, console script `pqdx-verify`; depends only on `pqdx_core`):

```text
pqdx-verify verify <bundle.json> --trust-anchor <anchor.json> [--file <decrypted file>] [--at <ISO time>] [--json]
pqdx-verify disclosure <redacted-proof.json> --trust-anchor <anchor.json> [--json]      # A6
pqdx-verify audit-proof <proof.json> --trust-anchor <anchor.json> [--json]               # A9: one AuditProofOut, checks AP-01…AP-05
pqdx-verify fuzz-report <report.json> [--json]                                          # A11: recomputes the report hash and re-folds the matrix
pqdx-verify show <bundle.json>                                                          # prints a readable summary, verifies nothing
pqdx-verify fingerprint <public-key-file-or-b64u> --algorithm <name>
Exit codes: 0 = verified, 1 = verification failed, 2 = usage or file-format error.
```

`verify` performs these checks, printing one line `PASS|FAIL|WARN|SKIP  OFF-xx  name  detail` each and a final verdict:

| Check | Rule |
|---|---|
| `OFF-01` trust anchor | The anchor's recomputed fingerprint equals the declared one, and the bundle's `admin_sig` platform key has the same fingerprint. |
| `OFF-02` status list | `status_list` signature verifies under the anchor (`status-list/v2`). `WARN` if `--at`/now is after `valid_until` ("status list expired"). Always prints "Revocations after {issued_at} are not known to this check." |
| `OFF-03` key entries | Every `keys[*].entry` directory signature verifies under the anchor (`key-entry/v2`) and its fingerprint recomputes. |
| `OFF-04` key trust at send time | For each sender key: algorithm matches the profile component, `valid_from <= sent_at <= valid_until`, and the status list does not show revocation with `effective_at <= sent_at`. |
| `OFF-05` origin signature | `verify_components` over `manifest/v2`, ctx rebuilt from the manifest (or batch proof if `batch` present, or record header). |
| `OFF-06` co-signatures | If the manifest has `approval`: threshold rule (A3) using the bundled officer key entries. Else `SKIP`. |
| `OFF-07` receipts | Each receipt signature verifies (informational: `PASS`/`FAIL` listed, does not change the verdict unless `--require-receipt` is given). |
| `OFF-08` transparency | STH signature verifies; every inclusion proof verifies against the STH root (`verify_inclusion`). |
| `OFF-09` document hash | If `--file` is given: SHA-256 and size equal the manifest's values; else `SKIP` with "supply --file to check the contents". |
| `OFF-10` document status | The document id is not in `status_list.revoked_documents`. |
| `OFF-11` archive | If `seals` exist: chain validation (A2) using the bundled evidence record and platform archive key entry. Else `SKIP`. |
| `OFF-12` audit proofs | If `audit_proofs` is absent or empty: `SKIP` ("no audit proofs in this bundle"). Otherwise **every** proof must pass the checks `AP-01…AP-05` of A9 using the trust anchor (the seal signature is checked with the bundled `admin_sig` key entry whose fingerprint `OFF-01` already tied to the anchor), and its event must belong to this document (`event.entity_type == "document"` and `event.entity_id == manifest.doc_id`). Any failing proof → `FAIL` naming the proof's `seq` and the failing check; passing proofs print the epoch number and the sealing time. |

The verdict is `VERIFIED` iff there is no `FAIL`. `--at` overrides "now" for the freshness warning only (never for the send-time key checks).

**Edge cases & errors.** Bundle with an unknown `format` → exit 2. Truncated/invalid JSON → exit 2. Tampered manifest → `OFF-05 FAIL`. Trust anchor mismatch → `OFF-01 FAIL` and all later checks `SKIP`. Bundle created before a later revocation → verifier prints the staleness warning (this is the documented limitation).

**UI/UX.**

- *Export*: **Export offline bundle** on the Document detail page opens a modal explaining what the bundle contains ("no document content — only proofs") and what it cannot know (revocations after the status-list time); **Download bundle** button; the modal also shows the CLI command to run and a copy button for it, and a link to download the trust anchor.
- *Offline Verifier page* (`/verify`, public): drag-and-drop for the bundle JSON, an optional second drop zone for the decrypted file (hash comparison happens server-side in memory and the file is never stored), a checklist identical in style to the Verification report with the twelve `OFF-xx` rows, a banner with the final verdict, and the freshness line "Status list issued {time}". A note: "This page calls the platform to run the same code as the command-line tool; for a fully offline check use `pqdx-verify`." The page calls `POST /public/verify-bundle` (stateless, rate class `login`, body size ≤ 2 MiB, nothing is stored or logged except the verdict counters).

*Talking point:* "Anyone can check a document with a small tool and a trusted key list, without trusting or even reaching our server — and the tool tells you how stale its revocation data is."

#### E4 — Chunked encryption for large files

**User story & goal.** As a sender I can transfer files larger than the demo cap in a memory-safe way, and any reordering, duplication, removal or truncation of encrypted chunks is detected.

**Business logic**

1. All documents use the chunked format (5.0.7/5.0.9); a 1 MiB file at the default 256 KiB chunk size has 4 chunks; an empty file has exactly 1 (empty) chunk.
2. `MAX_UPLOAD_BYTES` is the only size gate (AD-03). With `MAX_UPLOAD_BYTES=26214400` (test profile) a 25 MiB document has 100 chunks.
3. **Streaming send:** the sender service never holds the full plaintext or the full package in memory: it reads the draft in `chunk_size` blocks (`async` file read), encrypts each block with `encrypt_chunks` (one-chunk lookahead), computes the running SHA-256 of the payload, and writes `header || payload_len || records` to storage with `ObjectStorage.put_stream`. The header (including wraps and signatures) is built before the payload because it depends only on the manifest and DEK; `payload_len` is computed in advance as `sum(4 + len(chunk_i) + 16)`.
4. **Streaming verify/download:** `decrypt_chunks` is driven from `ObjectStorage.get_stream`/`get_range` reading one record at a time (record header first: 4 bytes, then `n` bytes). The plaintext download response streams chunk by chunk. Peak memory stays within `O(chunk_size)` plus buffers; a test measures `ru_maxrss` growth for a 25 MiB file and asserts it is below 4 × chunk size above baseline (with 64 MiB tolerance for interpreter noise).
5. **Integrity rules** (all enforced by AAD = document id + manifest hash + chunk index + last-chunk flag and by the expected chunk count in the signed manifest): reorder, duplicate, removal of any chunk, truncation (at a chunk boundary or inside a record), appended extra chunk, and cross-document chunk transplant all fail with `InvalidTag`/`ValueError` → `CHK-07 fail`.
6. The final plaintext SHA-256 (`CHK-10`) is computed incrementally while streaming; the signed manifest therefore still covers the hash of the whole file.

**Edge cases & errors.** Storage read shorter than the declared `payload_len` → `CHK-01 fail` (structure). Chunk size in the manifest outside `[4096, 8388608]` → `ManifestInvalid`. A client aborting the download stops decryption immediately; nothing is persisted.

**UI/UX — Chunk Explorer** (`/advanced/chunks`): choose one of your documents; the page draws the payload as a **row of numbered blocks** (one per chunk, width proportional to size) with sizes and the nonce-counter value; **Verify chunks** (requires unlocked keys) authenticates each chunk in order and colours the blocks green one by one; a **memory meter** shows the process RSS during the operation; summary: "N chunks · chunk size 256 KiB · last-chunk flag on chunk N-1". In `DEMO_MODE` a **Tamper lab** panel offers *Flip a bit in chunk k*, *Swap chunks i and j*, *Duplicate chunk k*, *Drop the last chunk*, *Truncate inside a chunk*; each runs `POST /admin/demo/scenarios/S15/run` against an **in-memory copy** of the package and shows which chunk failed and why (the real stored package is never modified).

*Talking point:* "Large files are encrypted piece by piece, and each piece is cryptographically tied to its position — so no one can reorder, drop or repeat pieces unnoticed."

#### E5 — Cloud deployment (Cloudflare D1 + R2 through a Worker proxy)

**User story & goal.** As the project owner I can run the same application against Cloudflare D1 (records) and R2 (encrypted packages) by changing configuration only, and show timings separately from the local benchmarks.

**What lives where.** D1: every table of section 4.2. R2: **only** encrypted packages at `packages/{sender_institution_id}/{document_id}.pqdx` in a **private** bucket. **Never in the cloud**: private keys, key files, drafts, bundles, plaintext.

**Worker proxy (`cloud/worker`)** — all requests need `Authorization: Bearer <CLOUD_WORKER_TOKEN>` (compared in constant time); responses are JSON except R2 object bodies.

| Method & path | Request | Response |
|---|---|---|
| `GET /health` | none (no auth) | `{"ok": true}` |
| `POST /d1/query` | `{"sql": str, "params": <list>, "mode": "all"\|"first"\|"run"}` | `{"results": <list of row objects>}` or `{"row": <row object>\|null}` or `{"changes": int}` |
| `POST /d1/batch` | `{"statements": <list of 1 to 50 objects {"sql": str, "params": <list>}>}` | `{"ok": true, "results": <list of {"changes": int}, one per statement>}`; **atomic** (D1 batch = transaction) |
| `PUT /r2/{key}` | raw body (streamed), `Content-Length` required, max 30 MiB | `{"ok": true, "size": int}` |
| `GET /r2/{key}` | optional `Range: bytes=a-b` | object bytes (`200` or `206`) or `404 {"error":"not_found"}` |
| `HEAD /r2/{key}` | — | `200` with `Content-Length` or `404` |
| `DELETE /r2/{key}` | — | `{"ok": true}` |

Worker rules: R2 keys must match `^packages/[0-9a-f-]{36}/[0-9a-f-]{36}(-g[0-9]+)?\.pqdx$` else `400` (nothing but packages can ever be written); SQL statements must start (after whitespace/comments) with `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE` or `WITH` and must not contain the words `DROP`, `ATTACH`, `PRAGMA`, `ALTER`, `VACUUM` (case-insensitive, whole-word) else `400`; unknown paths `404`; every error is `{"error": "<code>"}`.

`cloud/worker/src/index.ts` (complete):

```ts
export interface Env { DB: D1Database; BUCKET: R2Bucket; WORKER_TOKEN: string; }

const KEY_RE = /^packages\/[0-9a-f-]{36}\/[0-9a-f-]{36}(-g[0-9]+)?\.pqdx$/;
const SQL_START = /^\s*(?:--[^\n]*\n\s*)*(select|insert|update|delete|create|with)\b/i;
const SQL_FORBIDDEN = /\b(drop|attach|pragma|alter|vacuum)\b/i;
const MAX_OBJECT = 30 * 1024 * 1024;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function tokenOk(header: string | null, expected: string): boolean {
  const enc = new TextEncoder();
  const given = enc.encode((header ?? "").replace(/^Bearer /, ""));
  const want = enc.encode(expected);
  if (given.length !== want.length || want.length < 32) return false;
  return crypto.subtle.timingSafeEqual(given, want);
}

function checkSql(sql: unknown): string {
  if (typeof sql !== "string" || sql.length > 20000 || !SQL_START.test(sql) || SQL_FORBIDDEN.test(sql)) {
    throw new Response(JSON.stringify({ error: "bad_sql" }), { status: 400, headers: { "content-type": "application/json" } });
  }
  return sql;
}

function checkKey(path: string): string {
  const key = decodeURIComponent(path.slice("/r2/".length));
  if (!KEY_RE.test(key)) {
    throw new Response(JSON.stringify({ error: "bad_key" }), { status: 400, headers: { "content-type": "application/json" } });
  }
  return key;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (req.method === "GET" && url.pathname === "/health") return json({ ok: true });
    if (!tokenOk(req.headers.get("Authorization"), env.WORKER_TOKEN)) return json({ error: "unauthorized" }, 401);
    try {
      if (req.method === "POST" && url.pathname === "/d1/query") {
        const { sql, params = [], mode = "all" } = await req.json<any>();
        const stmt = env.DB.prepare(checkSql(sql)).bind(...params);
        if (mode === "first") return json({ row: (await stmt.first()) ?? null });
        if (mode === "run") return json({ changes: (await stmt.run()).meta.changes ?? 0 });
        return json({ results: (await stmt.all()).results });
      }
      if (req.method === "POST" && url.pathname === "/d1/batch") {
        const { statements } = await req.json<any>();
        if (!Array.isArray(statements) || statements.length < 1 || statements.length > 50) return json({ error: "bad_batch" }, 400);
        const prepared = statements.map((s: any) => env.DB.prepare(checkSql(s.sql)).bind(...(s.params ?? [])));
        const results = await env.DB.batch(prepared);
        return json({ ok: true, results: results.map((r) => ({ changes: r.meta.changes ?? 0 })) });
      }
      if (url.pathname.startsWith("/r2/")) {
        const key = checkKey(url.pathname);
        if (req.method === "PUT") {
          const len = Number(req.headers.get("Content-Length") ?? "-1");
          if (!(len >= 0) || len > MAX_OBJECT) return json({ error: "bad_length" }, 400);
          const obj = await env.BUCKET.put(key, req.body, { httpMetadata: { contentType: "application/octet-stream" } });
          return json({ ok: true, size: obj.size });
        }
        if (req.method === "GET") {
          const range = req.headers.get("Range");
          const m = range ? /^bytes=(\d+)-(\d+)$/.exec(range) : null;
          const obj = m
            ? await env.BUCKET.get(key, { range: { offset: Number(m[1]), length: Number(m[2]) - Number(m[1]) + 1 } })
            : await env.BUCKET.get(key);
          if (!obj) return json({ error: "not_found" }, 404);
          return new Response(obj.body, { status: m ? 206 : 200, headers: { "content-type": "application/octet-stream", "content-length": String(m ? Number(m[2]) - Number(m[1]) + 1 : obj.size) } });
        }
        if (req.method === "HEAD") {
          const head = await env.BUCKET.head(key);
          return head ? new Response(null, { status: 200, headers: { "content-length": String(head.size) } }) : new Response(null, { status: 404 });
        }
        if (req.method === "DELETE") { await env.BUCKET.delete(key); return json({ ok: true }); }
      }
      return json({ error: "not_found" }, 404);
    } catch (e) {
      if (e instanceof Response) return e;
      return json({ error: "internal" }, 500);
    }
  },
};
```

`cloud/worker/wrangler.toml`:

```toml
name = "pqdx-proxy"
main = "src/index.ts"
compatibility_date = "2024-10-01"

[[d1_databases]]
binding = "DB"
database_name = "pqdx"
database_id = "00000000-0000-0000-0000-000000000000"   # overwritten by scripts/setup.sh with the real id

[[r2_buckets]]
binding = "BUCKET"
bucket_name = "pqdx-packages"
```

`cloud/worker/scripts/setup.sh` (run once after `npx wrangler login`):

```bash
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
npm install
ID=$(npx wrangler d1 create pqdx | sed -n 's/^database_id = "\(.*\)"/\1/p')
sed -i "s/database_id = \".*\"/database_id = \"${ID}\"/" wrangler.toml
npx wrangler r2 bucket create pqdx-packages
TOKEN=$(python3 -c "import secrets;print(secrets.token_urlsafe(48))")
printf '%s' "$TOKEN" | npx wrangler secret put WORKER_TOKEN
npx wrangler d1 execute pqdx --remote --file=schema/0001_init.sql
npx wrangler deploy
echo "Set in .env:  CLOUD_WORKER_TOKEN=${TOKEN}"
echo "Set in .env:  CLOUD_WORKER_URL=<the workers.dev URL printed by the deploy command above>"
```

**Business logic in the backend**

1. `DB_BACKEND=d1` selects `D1Database` (4.4); `STORAGE_BACKEND=r2` selects `R2Storage` (uses `/r2/{key}` with `httpx` streaming; `get_range` uses the `Range` header). The application code, repositories and services are identical for both backends.
2. Switching is by environment variables and a restart (never at runtime). Migrations run through the Worker; `cloud/worker/schema/0001_init.sql` is byte-identical to the backend migration (test `test_schema_files_identical`).
3. Cloud errors: network error, timeout, 502/503/504 → retries with delays 0.5 s, 1 s, 2 s (`CLOUD_MAX_RETRIES`), then `503 CLOUD_UNAVAILABLE`, audit `cloud.unavailable` (rate-limited to one per minute), alert `CLOUD_UNAVAILABLE`. `401` from the Worker → `500 INTERNAL_ERROR` with a log line "cloud token rejected". Write requests are **not** retried after the Worker acknowledged them (batch endpoints are atomic; retry only on connection errors/timeouts **before** a response is received, and every retried write is made idempotent by the unique constraints).
4. Batch size: the D1 DAL raises `ValueError("batch exceeds 50 statements")` above 50 statements. Every production batch in this specification contains at most 50 statements (maximum: send to 20 recipients = 1 + 20 + 21 + 2 + 1 = 45). Bulk jobs that exceed this (benchmark result inserts, seed) split their rows into groups of 50 and are idempotent on retry.
5. **Directory tamper detection in the cloud:** the administrator already signs every directory entry (`key-entry/v2`); the transparency log (A7) and monitors detect rewrites of key rows. `POST /admin/cloud/integrity-check` re-verifies **every** directory entry signature, recomputes the Merkle root from all `tlog_entries` and compares it with the latest signed tree head, and verifies the audit chain.
6. **Benchmarks:** runs with `storage_mode='cloud'` are stored and labelled separately (C11); the UI never mixes local and cloud numbers in one chart without a visible "cloud" label.
7. Load tests (Locust) MUST run against the local SQLite backend only (section 8.6): cloud write quotas can be exhausted by load tests.

**Edge cases & errors.** Worker down at startup → startup aborts with `CLOUD_UNAVAILABLE` and the message "Cannot reach the Cloudflare Worker at CLOUD_WORKER_URL". Object exists in the database but is missing from R2 → verification returns `CHK-01 fail` ("package missing from storage") and an alert. The Worker accepts objects up to 30 MiB, so settings validation (3.1) additionally requires `MAX_UPLOAD_BYTES <= 26214400` when `STORAGE_BACKEND=r2` (the package overhead is only a few kilobytes).

**UI/UX — Cloud Status page** (`/admin/cloud`, platform_admin): two **mode badges** (*Database: SQLite | D1*, *Storage: Local | R2*, read from `GET /admin/system/info`); a **connectivity card** with *Test connection* (10 sequential `GET /health` pings through the backend `POST /admin/cloud/ping`, shows min/median/max latency in a small bar chart); counters (objects in storage by database count, total package bytes); **Directory integrity** button (runs the integrity check above, shows a three-row checklist: directory signatures, transparency root vs signed head, audit chain — each green/red); an info box explaining that switching backends is an environment-variable change plus restart, with the three variables shown; and a link to *Benchmarks → Compare runs* for local-vs-cloud timings with the banner "Cloud timings include network delay". When the app runs locally the page shows "Cloud mode is off" and the setup instructions.

*Talking point:* "Only encrypted packages and public records go to the cloud; private keys never leave the institution, and even a tampered cloud database is detected by signatures and the transparency log."

---

### 5.4 Demo Center (D1)

**User story & goal.** As the presenter I run every feature's key scenario — including the attacks — from one page in front of the teachers, with a script of what to click and what to say.

**Business logic**

1. Scenario catalogue (`GET /admin/demo/scenarios`) returns the fixed list below; all demo endpoints exist only when `DEMO_MODE=true` (else `404 DEMO_MODE_DISABLED`) and require `admin.demo_tools`.
2. `POST /admin/demo/ensure-seed` runs the idempotent seed (4.3) and returns counts.
3. `POST /admin/demo/scenarios/{id}/run` executes **server-assisted attack scenarios** only (those marked "server" below). They operate on **in-memory copies or sandbox objects** and never modify real documents; the single exception is S13, which edits one real key row and has a mandatory restore (A7). Each returns `{"steps":[{"title","status","detail"}], "verdict": "detected"|"not_detected"}`; a `not_detected` verdict is a failure of the platform and also creates a `critical` alert.
4. All other scenarios are **guided**: they deep-link to the relevant page with preselected data.

| Id | Feature | Type | Scenario | Expected result |
|---|---|---|---|---|
| S01 | C5/E1 | guided | Send the same document under Classical, Hybrid and PQC; compare package sizes in the Protection Modes page | Overhead grows ~10× from classical to PQC; all three verify |
| S02 | C7 | server | Flip one bit of a stored ciphertext copy and verify | `CHK-07 fail` |
| S03 | C7 | server | Replace the signature with one from another institution's key | `CHK-08 fail` |
| S04 | C3 | server | Verify a document whose sender key is revoked with effective time before sending | `CHK-05 fail` |
| S05 | C10 | server | Submit the same package twice | second attempt `PACKAGE_REPLAY` |
| S06 | A1 | server | After activating emergency mode, present a LATTICE package claiming the old policy version | `CHK-04 fail` (downgrade) |
| S07 | A1 | guided | Activate Lattice-Emergency Mode, send under NONLATTICE, lift mode | document verifies; policy badge turns red then back |
| S08 | A2 | guided | Seal a document, expire the original signing key (demo button), verify offline with the CLI | still `VERIFIED` through the seal chain |
| S09 | A3 | guided | Send a degree certificate with 1 of 2 required signatures, then complete it | blocked, then sent; recipient signs receipt |
| S10 | A4 | guided | Migrate 3 classical archived documents; compare re-wrap vs re-encrypt | re-wrap far faster; both verify |
| S11 | A5 | guided | Issue a batch of 100 documents; open one proof | one signature, short paths; chart vs individual signing |
| S12 | A6 | guided | Reveal 3 of 7 fields; verify with the CLI; alter a revealed value | valid, then `FAIL` |
| S13 | A7 | server (real row, auto-restore) | Edit a key row directly in the database | monitor reports inclusion failure |
| S14 | A8 | guided | Broadcast one document to 3 institutions | one blob + 3 wraps; every recipient verifies |
| S15 | E4 | server | Tamper-lab operations on chunks of a copy | each detected |
| S16 | C9 | server | Modify one entry in a **copy** of the audit log and run the integrity check | first bad sequence number reported |
| S17 | A9 | server | In a **sandbox copy** of a sealed epoch: (1) edit one entry — the chain check names the bad sequence; (2) re-compute every later chain hash to hide the edit — the stored seal no longer matches (`root_mismatch`/`head_mismatch`); (3) present the doctored entry with the genuine proof — `AP-01 fail` | all three attempts detected |
| S18 | A10 | server | Ask the risk advisor about a 30-year `medical_report` for each enabled profile and run the sandbox prepare with `CLASSICAL` | `CLASSICAL` blocked with `MOSCA_CLASSICAL_BLOCKED`; the recommendation is a tier-2 profile (`LATTICE_L5`, `HYBRID` or `CROSS_DUAL`); sandbox prepare returns `RISK_POLICY_VIOLATION` |
| S19 | A10 | guided | Open Crypto Inventory & Exposure, note the score range, migrate the legacy classical documents with *Re-encrypt* (A4), refresh and download the CBOM before and after | `qes_low` falls to 0 while `qes_high` stays — the page explains why (already captured copies) |
| S20 | A11 | server | Run the quick fuzz (profiles 1, 2, 3; 20 random mutants) in the sandbox | `failures == 0`; the matrix shows only ✓ / ! (and no ✗) |
| S21 | A11 | guided | In the Deployment Index switch the preset between *balanced*, *archival*, *bulk* and *cost_first*; open *Compare presets* | the top profile changes with the preset; the Pareto front stays the same |

**Edge cases & errors.** Running a scenario that needs an unavailable algorithm (S06/S07 without HQC/SLH-DSA) returns `409 PROFILE_NOT_AVAILABLE` and the card is disabled with the reason. S13 left unrestored for more than 10 minutes → the demo service restores automatically and raises a `warning` alert.

**UI/UX — Demo Center** (`/demo`): left column lists scenarios grouped by feature with colored badges (server / guided); right pane shows the selected scenario as a numbered script: *Setup* (button *Prepare demo data* calling ensure-seed), *Steps* (each with a button: **Run attack**, **Open page**, **Copy CLI command**), **What you should see** (expected result text), **Say this** (the feature's talking point), and a **Result panel** that renders returned steps as a timeline with green checks (attack detected) or red crosses. A header strip shows demo health (seed present, DEMO_MODE on, liboqs algorithms available). A *Run all server scenarios* button executes S02–S06, S13, S15–S18 and S20 in sequence (the guided scenarios S01, S07–S12, S14, S19, S21 are excluded) and shows a final scoreboard "N of N attacks detected".

*Talking point:* "Every claim in this project can be demonstrated live — including the attacks."

---

### 5.5 Advanced Features (A1–A11)

Eight advanced features (A1–A8) were part of the agreed scope and are listed from the easiest to the hardest to implement. **A9, A10 and A11 are additions** taken from the contributions 1, 2 and 4 of the Gemini research chat; they were left out of the first version of this document and are added here, each with the reason why it is worth building (the "Why this feature was added" paragraph). The fifth Gemini contribution (composite binding and zero-re-encryption migration) needed no new feature because A4 and A1 already deliver it (AD-24). The shared Merkle engine (5.0.8) serves A5, A6, A7 and A9; the shared scoring module (A10) serves A10 and A11. Every feature below uses exactly the registries, labels, error codes and state machines of section 5.0.

**Dependency note for implementers:** A9 needs C9 and the platform signing keys; A10 needs C5, C11 (optional, for measured figures) and A4 (for the "Migrate" link); A11 needs C11, C12, E3 and the verification service of C8. Implement them in the order of the roadmap (phases 17–19).

#### A1 — Cross-family crypto-agility and Lattice-Emergency failover (HQC + SLH-DSA)

**User story & goal.** As the platform administrator I can move the whole platform to non-lattice protection in one guarded action if lattice cryptography is ever doubted, without changing the upload/send workflow, and I can show what that costs.

**Business logic**

1. **Availability.** Profiles 4 (`NONLATTICE`: HQC-192 + SLH-DSA-SHA2-128s) and 5 (`CROSS_DUAL`: ML-KEM-768 + HQC-192, ML-DSA-65 + SLH-DSA-SHA2-128s) are enabled only if both HQC-192 and SLH-DSA-SHA2-128s resolve (5.0.2). Otherwise the whole feature is flagged unavailable and every control is disabled with the tooltip "Not available in this liboqs build".
2. **Standby keys.** Each institution (and each officer who co-signs) pre-registers standby keys: `kem` HQC-192 and `sig` SLH-DSA-SHA2-128s with `is_standby=1` through the normal key generation flow (C3). Standby keys follow identical expiry, rotation and revocation rules and are in the transparency log.
3. **Readiness** (`GET /policy/readiness`): for every approved institution returns `{institution_id, name, kem_standby: bool, sig_standby: bool, officers_missing: <list of officer role names>, ready_profile_4: bool, ready_profile_5: bool}` where `officers_missing` lists roles of active approval policies whose officers lack an SLH-DSA key.
4. **Create policy version** (`POST /policy/versions`, platform admin): body `{allowed_profile_ids, default_profile_id, min_rank, reason, allow_lowering?, confirm_text?}`; validated by `validate_new_policy` (R-POL-1..4); the new version is signed `policy/v2`, inserted, audited `policy.version_created`.
5. **Activate emergency mode** (`POST /policy/emergency/activate`, body `{profile: 4|5, confirm_text, acknowledge_missing}`): (a) require `confirm_text == "ACTIVATE LATTICE EMERGENCY MODE"` (`POLICY_CONFIRMATION_REQUIRED`); (b) compute readiness; if no institution is ready → `409 EMERGENCY_NOT_READY`; if some are not ready and `acknowledge_missing` is false → `409 EMERGENCY_NOT_READY` with `details.not_ready=[names]`; (c) build the new policy version: `allowed=[4,5]` (5 only if enabled), `default=profile`, `min_rank=50`, `emergency_mode=1`, `reason="Lattice emergency"`; (d) one `batch`: insert the policy, set `is_standby=0` for all active HQC/SLH-DSA keys; (e) audit `policy.emergency_activated`; critical alert `POLICY_EMERGENCY` to every institution; documents in `READY`/`AWAITING_APPROVAL` status are **not** modified but will fail at send with `POLICY_CHANGED` until re-prepared; pending approvals for them are cleared when re-prepared.
6. **Lift emergency mode** (`POST /policy/emergency/lift`, body `{confirm_text: "LOWER MINIMUM PROFILE"}`): creates the next version restoring `allowed_profile_ids`, `default_profile_id`, `min_rank` from the last version with `emergency_mode=0`, with `lowered_min_rank=1`; resets standby flags; audit `policy.emergency_lifted` and `policy.min_rank_lowered`.
7. **Downgrade resistance.** Send enforces R-POL-7; verification enforces R-POL-8 (`CHK-04`). A package claiming `policy_version = k` and a profile that version k does not allow, or whose `policy_version` differs from the version in force at `sent_at`, fails.
8. **Cross-family dual KEM** uses the transcript-bound combiner (5.0.9) with component order `[ML-KEM-768, HQC-192]`; dual signatures follow 5.0.4 (both must verify).
9. **Benchmarks** include profiles 4 and 5 (key, ciphertext, signature, package sizes; sign/verify times; e2e). SLH-DSA signing is slow: the benchmark limits SLH-DSA primitive iterations to `min(micro_iterations, 50)` and e2e runs to `min(runs, 10)`, and records the reduced `n`.
10. **Known limitation (write in report):** directory, status-list and tree-head signatures remain ML-DSA-65 in v1, and failover protects only **new** transfers, not ciphertexts already recorded under a profile that later fails.

**Edge cases & errors.** Activating while already in emergency → `409 INVALID_STATE`. Sending under profile 4 when the recipient lacks the HQC key → `STANDBY_KEYS_MISSING` listing the institution. Policy creation that lists a disabled profile → `POLICY_PROFILE_NOT_ALLOWED`. Two admins activating simultaneously: the policy insert uses `version = previous + 1` as primary key; the second fails with `409 POLICY_VERSION_ORDER`.

**UI/UX — Crypto Policy Center** (`/advanced/policy`):

1. *Active policy card*: version, effective-from, allowed profile chips, default, minimum rank, signature-verified tick.
2. *Family selector*: segmented control **Classical · Lattice · Hybrid · Non-lattice · Cross-family dual**; selecting one shows its profile card (components, family chips, sizes, "available in this build?").
3. *Create new policy version* form (platform_admin): allowed-profile checkboxes, default radio, minimum rank (cannot be lowered unless the *Allow lowering* switch is on, which reveals the confirmation text box), reason (required).
4. **Lattice-Emergency Mode panel**: a large guarded switch labelled *Lattice-Emergency Mode* (off). Toggling opens `ConfirmDialog` titled "Activate Lattice-Emergency Mode?" listing the consequences: institutions with standby keys (green list) and without (red list with names), expected package size change ("about {x} KB → {y} KB per document", from profile sizes), "Documents already prepared must be prepared again", "Platform signatures stay ML-DSA-65", and a required text field to type `ACTIVATE LATTICE EMERGENCY MODE`, plus a checkbox *"I accept that institutions without standby keys cannot send"* shown only if some are missing. Active emergency state shows a red banner across the whole app.
5. *Live comparison chart*: bars for signature size and signing time of **ML-DSA-65 vs SLH-DSA-SHA2-128s** (and public-key size), from the latest benchmark; if none exists, sizes from the algorithm registry and a *Run benchmark* button.
6. *Readiness list*: per institution rows with ✓/✗ for KEM standby, signature standby, officer standby keys, with a *Request standby keys* shortcut that creates an alert for that institution.
7. *Policy history*: timeline of versions (who, when, reason, badges `EMERGENCY`, `LOWERED`).
8. Outbox rows and document headers show the profile chip everywhere.

*Talking point:* "If lattice mathematics ever fails, one guarded switch moves new traffic to code-based and hash-based cryptography — and the platform measures what that costs."

#### A2 — Long-term validity and Trust-Now-Forge-Later defence (SLH-DSA archival renewal)

**User story & goal.** As an institution I can prove years later that a document's signature was made while the signing key was valid and before the algorithm was weakened, even after the key has expired or been revoked.

**Objects** (all canonical JSON, signed with 5.0.4 labels)

- **Key-status snapshot** `S`: `{"v":2,"taken_at","keys":[{"key_id","status","valid_from","valid_until","revoked_effective_at"|null,"directory_signature_b64u"}],"tlog":{"tree_size","root_hash_hex"}}`; `snapshot_hash_hex = SHA-256(canonical(S))`.
- **Evidence record** `E` (created at send, signed by the platform `admin_sig`, label `evidence/v2`): `{"v":2,"doc_id","manifest_hash_hex","key_status_digest_hex": <snapshot_hash_hex of the sender's signing keys at sent_at>,"policy_version","profile_id","sent_at","timestamp"}`. `evidence_records.record_json` stores the wrapper `{"record": E, "snapshot": S}`; `record_hash_hex = SHA-256(canonical(E))`.
- **Archival seal** `L_k` (signed by the platform `archive_sig`, label `seal/v2`, ctx contains `seq`): `{"v":2,"doc_id","seq":k,"prev_seal_hash_hex": null|hex,"evidence_record_hash_hex","manifest_hash_hex","origin_signatures_hash_hex": SHA-256(canonical(origin signature entries)),"status_snapshot_hash_hex","algorithm":"SLH-DSA-SHA2-128s","key_id","timestamp","key_valid_until"}`. `seal_json` stores `{"seal": L_k, "snapshot": S_k}`; `seal_hash_hex = SHA-256(canonical(L_k))`.

**Business logic**

1. **Evidence creation** happens inside the send batch (C5 step 9) when `archive_sig` is available (otherwise the document simply has no evidence and `GET /documents/{id}/archive` returns `status="unavailable"`).
2. **Seal** (`POST /documents/{id}/archive/seal`, permission `archive.seal`): document `SENT`, not revoked (`DOCUMENT_REVOKED`), has evidence, no seals yet (`409 CONFLICT` otherwise). Take snapshot `S_1` of the **sender signing keys** now. **Rule S1:** every sender signing key must still be `active` or `retired` and within its validity window at `taken_at`; if any key is expired or revoked → `409 SEAL_CHAIN_INVALID` with message "The original signing key is no longer trustworthy; sealing must happen before key expiry or revocation." Build `L_1` with `prev_seal_hash_hex=null`, sign with the vault's `archive_sig`, insert the row, audit `archive.sealed`.
3. **Renew** (`POST /documents/{id}/archive/renew`): requires an existing, **valid** chain (`SEAL_CHAIN_INVALID` if `validate_chain` fails). Take snapshot `S_k` of the **archive signing key(s) used by the previous seal and the current one**. Build `L_k` with `prev_seal_hash_hex = seal_hash(L_{k-1})`, `seq=k`; **Rule S2:** `now <= L_{k-1}.key_valid_until` (renewal must happen while the previous seal's key is still valid) else `409 SEAL_CHAIN_INVALID` ("renewal overdue"). Sign with the **current active** `archive_sig` key (so renewal also migrates to a fresh key after an archive key rotation). Audit `archive.renewed`.
4. **Renewal worker** (every hour): for each sealed, non-revoked document whose latest seal has `key_valid_until - now <= SEAL_RENEWAL_WINDOW_DAYS` → raise alert `SEAL_RENEWAL_DUE` once (idempotent per document+seq) and, if an active `archive_sig` key valid beyond the window exists, **create the renewal seal automatically** (`created_by_user_id=NULL`). If no such key exists, the alert text says "Rotate the archive key" and the Archive page offers *Rotate archive key* (platform admin; reuses the key rotation of C3 for purpose `archive_sig`).
5. **Chain validation** (`pqdx_core/evidence.py: validate_chain`), returning an ordered list of checks `{id, status, detail}`; any `fail` → status `chain_broken`:
   - `EV-01` evidence signature verifies under the platform `admin_sig` key; `EV-02` `evidence.manifest_hash_hex` equals SHA-256 of the manifest; `EV-03` `SHA-256(canonical(E.snapshot)) == E.key_status_digest_hex` and the snapshot shows every sender key valid and unrevoked at `sent_at`.
   - for each seal `k = 1..m`: `SL-k-01` seal signature verifies under the archive key's directory entry (which itself verifies under the trust anchor); `SL-k-02` archive key valid at `L_k.timestamp` (directory validity window) and not revoked with `effective_at <= timestamp` per `S_k`; `SL-k-03` `snapshot hash == L_k.status_snapshot_hash_hex`; `SL-k-04` for `k=1`: `L_1.timestamp >= E.timestamp` and every sender key in `S_1` is valid and unrevoked at `L_1.timestamp` (**first seal applied while the original signature was still trustworthy**); for `k>=2`: `prev_seal_hash_hex == seal_hash(L_{k-1})`, `L_k.timestamp >= L_{k-1}.timestamp` and `L_k.timestamp <= L_{k-1}.key_valid_until`.
   - `status` computed on read: `chain_broken` if any fail; else `renewal_due` if `latest.key_valid_until - now <= SEAL_RENEWAL_WINDOW_DAYS days`; else `valid`. (`unsealed` when no seals; `unavailable` when no evidence.)
6. Everything needed (evidence, snapshots, seals, platform `admin_sig` and archive key entries) is included in the offline bundle (E3), so the chain verifies **after** the original ML-DSA key is expired or revoked in the directory.
7. **Demo helper (DEMO_MODE only):** `POST /admin/demo/expire-key {key_id}` sets `valid_until = now - 1 day` and `status='expired'` for a non-platform key, writes a tlog `key_expired` entry and reissues the status list. Used by scenario S08.

**Edge cases & errors.** Archive key unavailable → `409 ARCHIVE_UNAVAILABLE`. Document revoked after sealing: the chain stays valid but the Archive tab shows the revoked banner. Clock skew: timestamps always come from the server clock; a seal whose `timestamp` is earlier than the evidence is rejected at creation (`SEAL_CHAIN_INVALID`). Limitation to state in UI help text: *"In this prototype the platform is its own time source; legal-grade validity would need an independent trusted time-stamping authority."*

**UI/UX.**

- *Archive tab* on Document detail and the global *Archive* page (`/advanced/archive`).
- Document **Archive tab**: a horizontal `ChainTimeline`: node 1 *Original signature* (ML-DSA, date, key status chip), node 2 *Evidence record* (date), then one node per seal (SLH-DSA, date, key status, `valid until`), connected by arrows; nodes in red on any failed `EV-`/`SL-` check, with the check's detail on hover. Buttons **Seal for archive** (disabled with tooltip if rule S1 would fail, evaluated by `GET /documents/{id}/archive`) and **Renew seal**; status chip **Valid for long term / Renewal due / Chain broken / Not sealed**; **Offline proof** button (exports the bundle); *"How this works"* collapsible with the three-sentence explanation.
- *Archive page*: summary chips (counts per status), table of the institution's sent documents with seal status, latest seal date, days until key expiry, filter by status, **Run renewal scan now** (platform admin, `POST /archive/renewal-scan`), **Rotate archive key** (platform admin).
- Demo Center S08 links: *Seal* → *Expire original key (demo)* → *Export bundle* → *Copy CLI command* → result `VERIFIED`.

*Talking point:* "Most projects defend secrecy against ‘harvest now, decrypt later’. We also defend authenticity against ‘trust now, forge later’ by wrapping old signatures in a hash-based seal."

#### A3 — Mutual non-repudiation and t-of-n institutional co-signing

**User story & goal.** As an institution I require t of n authorised officers to approve sensitive documents before they can be sent, and as a sender I receive an unforgeable receipt proving the recipient got (and verified or rejected) the package.

**Approval policies**

1. `POST /approval-policies` (inst_admin): `{document_type, threshold_t, allowed_roles: [..]}`. Validation: roles are distinct and all in the institution's `officer_roles_json`; `1 <= t <= n = len(roles) <= 10`. The service creates version `max+1` for `(institution, document_type)`, sets previous versions `is_active=0`, signs the canonical policy `{"v":2,"policy_id","institution_id","document_type","threshold_t","allowed_roles"(sorted),"version"}` with the platform `admin_sig` (label `approval-policy/v2`) and stores it, so the policy is a directory-signed object.
2. `PUT /approval-policies/{id}/deactivate`. Existing documents keep the policy id recorded in their manifest.
3. At prepare (C5) the active policy for `(sender institution, document_type)` is copied into `manifest.approval`.

**Approval workflow**

1. `POST /documents/{id}/approvals/request` (sender): `{officer_user_ids: <list of user ids>}`; document must be `AWAITING_APPROVAL`; every officer must be an active officer of the sender institution whose `officer_role` is in `allowed_roles`; the requested set must contain at least `t` **distinct roles** (`422 VALIDATION_ERROR` otherwise). Creates `approvals` rows `PENDING` and alerts `APPROVAL_REQUESTED` to each officer.
2. `GET /approvals/mine` (officer): pending and past approvals with a manifest summary (title, type, size, sha256, recipients, profile, policy id/threshold/roles, sender).
3. `POST /documents/{id}/approvals/sign` (officer): officer's `officer_sig` keys for every signature component of the document's profile must be unlocked (`KEY_LOCKED`) and exist (`KEY_COVERAGE_MISSING`). Compute for each component `sign` over `build_signed_message(b"cosign/v2", ctx, canonical_manifest)` with `ctx = lp(approval_policy_id) ‖ lp(officer_role) ‖ lp(officer_user_id) ‖ u16(profile_id) ‖ lp(doc_id)`. In one `batch`: insert `document_signatures` (kind `cosign`, `signer_role_label`), set the approval `SIGNED`, and, if `evaluate_threshold` now passes, set the document `READY`. Audit `approval.signed`.
4. `POST /documents/{id}/approvals/reject` (officer, reason): approval `REJECTED`; document back to `UPLOADED` (manifest and approvals cleared; the sender is alerted `APPROVAL_REJECTED`).
5. An officer may sign or reject only once per document (`APPROVAL_NOT_ALLOWED`).

**Threshold rule — `backend/pqdx_core/cosign.py`**

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class VerifiedCosig:
    officer_user_id: str
    officer_role: str
    approval_policy_id: str

@dataclass(frozen=True)
class ThresholdResult:
    ok: bool
    distinct_roles: int
    required: int
    reasons: tuple[str, ...]       # subset of: duplicate_officer, role_not_allowed, wrong_policy, threshold_not_met

def evaluate_threshold(approval: dict, cosigs: list[VerifiedCosig]) -> ThresholdResult:
    """`approval` is manifest['approval']; `cosigs` are cosignatures whose signature components ALL verified.
    Rules: every officer counts at most once; the officer's role must be in allowed_roles; the cosignature must carry the
    manifest's approval policy id; each ROLE counts at most once (two Registrars are not 2-of-3); ok iff distinct valid roles >= threshold_t."""
    reasons, seen_officers, roles = [], set(), set()
    allowed = set(approval["allowed_roles"])
    for c in cosigs:
        if c.officer_user_id in seen_officers:
            reasons.append("duplicate_officer"); continue
        seen_officers.add(c.officer_user_id)
        if c.approval_policy_id != approval["policy_id"]:
            reasons.append("wrong_policy"); continue
        if c.officer_role not in allowed:
            reasons.append("role_not_allowed"); continue
        roles.add(c.officer_role)
    ok = len(roles) >= approval["threshold_t"]
    if not ok:
        reasons.append("threshold_not_met")
    return ThresholdResult(ok, len(roles), approval["threshold_t"], tuple(dict.fromkeys(reasons)))
```

Verification (`CHK-09`) builds `VerifiedCosig` only from cosignature entries where: the officer key entries verify in the directory (`CHK-05` rules, evaluated at `sent_at`, key `purpose='officer_sig'`, `owner_user_id == officer_user_id`, algorithm equals the profile component), the key's institution equals the sender's, and every component verifies over the message rebuilt from the manifest. Signatures over a different manifest fail naturally (different message hash). Any `duplicate_officer` or `role_not_allowed` reason makes the check `fail` even if the threshold is otherwise met (an irregular package is rejected, not tolerated).

**Receipts**

1. `POST /documents/{id}/receipt` (recipient, permission `receipt.sign`): body `{verdict: "verified"|"rejected"|"failed"}`; verdict must match the recipient status (`verified` needs `VERIFIED`, `failed` needs `VERIFICATION_FAILED`, `rejected` needs `REJECTED`; else `409 INVALID_STATE`). The recipient's `sig` keys for all profile components must be unlocked.
2. Receipt object (canonical): `{"v":2,"doc_id","sender_institution_id","recipient_institution_id","manifest_hash_hex","payload_sha256_hex","verdict","verification_id": id|null,"profile_id","signed_at"}`; signed with `receipt/v2` (components as in 5.0.4). Insert `receipts` (UNIQUE per document+recipient → second attempt `409 CONFLICT`), update the recipient status (`VERIFIED_WITH_RECEIPT` or `REJECTED_WITH_RECEIPT`), audit `receipt.signed`, alert the sender.
3. `GET /documents/{id}/receipts`: for the sender all recipients' receipts; for a recipient only its own. Each receipt is **re-verified server-side** on read (`signature_valid` boolean). `GET /documents/{id}/receipts/{institution_id}/proof` downloads `{receipt, signatures, key entries, platform key fingerprint}` as a JSON proof file; receipts are also placed in offline bundles (E3).
4. Server-attested delivery evidence (because a recipient may refuse to sign): `document.downloaded_ciphertext` audit events and `last_downloaded_at`, shown beside the receipt state as "Downloaded at … (platform-attested)".

**Edge cases & errors.** Duplicate approvals by one officer → `APPROVAL_NOT_ALLOWED`; officer without role in policy → `APPROVAL_NOT_ALLOWED`; approving after the manifest was re-prepared → approvals were cleared (`404`); receipt for a different document id → signature fails on `receipt/v2` ctx; forged or replayed receipt (copy of another recipient's receipt) → fails verification because `recipient_institution_id` is in both the object and the ctx. Package size grows by `t × signature_len × components`: for 3 officers under profile 2 the signature data is about 9.9 KB (3 × 3,309 bytes) — shown in the Approvals panel as "adds ≈ 9.9 KB".

**UI/UX.**

- *Approvals panel* (inside the send wizard step 3 and on the Document detail *Approvals* tab): a card per **role seat** (Registrar / Dean / Controller) showing the assigned officer, a status chip `Signed ✓ / Pending … / Rejected ✗`, signed time; a **progress bar "2 of 3"** with the threshold marker at *t*; **Request signatures** button (officer multi-select limited to eligible officers); the wizard's **Send** button stays disabled with the tooltip "Needs 2 of 3 approvals (1 so far)" until the threshold is met.
- *Approvals page* (`/advanced/approvals`) for officers: inbox of pending approvals with a review pane (manifest summary, file fingerprint, recipients, profile, policy), buttons **Sign** (opens unlock dialog if needed) and **Reject** (reason required); for inst_admin a second tab **Policies**: table plus a *New policy* form (document type, threshold slider *t*, role checkboxes; live sentence "2 of 3: Registrar, Dean, Controller must approve degree certificates").
- *Receipts*: Outbox rows show a receipt icon (grey = none, green = signed, red = rejected receipt); Document detail *Receipts* tab lists each recipient with verdict, time, signature-valid tick, platform-attested download time and **Download receipt proof**; the recipient's report page shows the **Sign receipt** step with the verdict preselected from the verification outcome.

*Talking point:* "A signature proves a key signed — not that the institution's rules were followed. Here two of three officers must sign, and the recipient's signed receipt makes ‘we never received it’ impossible."

#### A4 — Context-bound hybrid envelope and zero-re-encryption archive migration

**User story & goal.** As an institution I can inspect exactly how a package is protected and upgrade stored (e.g., classical) documents to post-quantum key protection **without downloading, decrypting and re-uploading the files**.

**Envelope Inspector (`GET /documents/{id}/envelope`)** returns: `profile`, `policy_version`, `sent_at`, `manifest_hash_hex`, the ordered list of **header fields** (format version, profile id, header length, payload length, chunk size/count), **algorithms** per component, **key ids with fingerprints** (sender signing keys, recipient KEM keys), **domain labels** used (`PQDX-SIG`, `manifest/v2`, `PQDX2/kek`, `PQDX2/wrap`, `PQDX2/chunk`), **signature components** each with `present` and `valid` (live `verify_components`, no secrets needed), **wraps** (generation, profile, KEM algorithms, ciphertext lengths, wrap nonce length, `is_current`), the witness-signature chain, and `downgrade_warnings`: a list of strings produced when a signature component is missing, a component algorithm differs from the profile, the profile rank is below the policy minimum at `sent_at`, or the current wrap's profile has lower rank than the document's origin profile.

**Migration protocol (re-wrap).** Performed by the **key owner** (a recipient institution for its own wrap, or the sender for its sender copy):

1. Preconditions (`POST /migration/run`, permission `migration.run`, body `{document_ids[], target_profile_id, mode}`; 1–50 documents): target profile enabled, allowed by the current policy and acceptable under the risk rule R-POL-9 for the document (its stored `risk_assessments` row, or the risk-model defaults of its document type for legacy documents; skipped when `RISK_ENFORCEMENT=off`, error code `RISK_POLICY_VIOLATION` for the item); the institution has KEM coverage for the target profile and **sig** coverage for the target profile's signature components (needed for the witness); the document is not revoked; the institution owns a current wrap (`recipient` or `is_sender_copy`). Otherwise the item is `SKIPPED`/`FAILED` with codes `MIGRATION_NOT_ALLOWED`, `KEY_COVERAGE_MISSING`, `DOCUMENT_REVOKED`, or `SKIPPED` (already at target).
2. Required unlocked keys: the **old** wrap's KEM secret keys, the **new** KEM keys are only public (the institution encapsulates to itself), and the institution's **sig** secret keys for the target profile (witness). Missing → `KEY_LOCKED`.
3. **Rewrap.** (a) unwrap the DEK with the old wrap; (b) for each KEM component of the target profile `encaps` to the institution's own new public key; (c) `kek' = derive_kek(profile_name=target.name, doc_id, sender_id=institution_id, recipient_id=institution_id, recipient_key_id=new_kem_key_ids[0], new ciphertexts, new public keys)`; (d) `nonce' = os.urandom(12)`; `wrapped' = wrap_dek(kek', dek, doc_id, institution_id, nonce')`; (e) witness body (canonical) `{"v":2,"doc_id","institution_id","original_manifest_hash_hex","old_wrap_hash_hex": SHA-256(canonical(old wrap fields)),"new_wrap_hash_hex": SHA-256(canonical(new wrap fields)),"generation": g+1,"target_profile_id","migrated_at"}` signed with `witness/v2` over all target sig components; (f) one `batch`: set the old wrap `is_current=0`, insert the new wrap row (`generation=g+1`, `profile_id=target`, `migration_id`), insert witness signatures into `document_signatures` (kind `witness`, `migration_id`), update the migration item, audit `migration.item_done`. **The stored package object is not touched.**
4. **Re-encrypt mode** (`mode="reencrypt"`): stream-decrypt the payload with the old DEK; create a **new random DEK**; re-encrypt chunk by chunk (same `nonce_prefix`, same AAD inputs, new key); write a **private copy** to storage key `packages/{institution_id}/{doc_id}-g{generation}.pqdx` containing the same header (manifest, origin signatures, cosignatures) but `key_wraps = [new wrap]`; the new `key_wraps` row stores `package_object_key` and `payload_sha256_hex`. Witness as above (it also commits to the new payload hash via `new_wrap_hash_hex`). Other recipients are unaffected. Use this mode when the old wrap may have been captured.
5. Verification afterwards (`CHK-07`) uses the **current** wrap (and its private package if any) and also validates the witness chain.
6. **Migration job**: `POST /migration/run` creates `envelope_migrations` (`RUNNING`) and `envelope_migration_items` and returns `202` with the id; items are processed sequentially in a background task; `GET /migration/{id}` returns progress and per-item results; final status `COMPLETED` (all `DONE`/`SKIPPED`), `PARTIAL` (some `FAILED`), `FAILED` (all failed). `elapsed_ms` and `bytes_processed` are recorded per item.
7. `GET /migration/candidates?target_profile_id=` lists documents of the institution whose current wrap profile rank is lower than the target's (default target: the policy default), with size, current profile, sent date.
8. **Migration benchmark** (C11 `include_migration`): for sizes 10, 50, 100 MiB: measure median over 5 runs of (i) rewrap time, (ii) full re-encrypt time (read, decrypt, encrypt, write; local storage; labelled `cloud` when the storage backend is R2, adding transfer both ways). Metrics: `migration_rewrap_ms`, `migration_reencrypt_ms`, `speedup_ratio`.

**Edge cases & errors.** Not the key owner → `MIGRATION_NOT_ALLOWED`. Crash mid-migration: the `batch` is atomic, so each item is either fully migrated or untouched; on restart `RUNNING` migrations are marked `FAILED` and unfinished items `FAILED`. Migrating twice to the same profile → `SKIPPED`. **Honest limitation, displayed in the wizard and the report:** because the DEK stays the same in re-wrap mode, re-wrapping does **not** protect a file whose old classical wrap was already captured by an attacker; use *Re-encrypt* for such documents.

**UI/UX.**

- *Envelope Inspector* (`/advanced/envelope`, also the *Envelope* tab on Document detail): left side a **byte-layout diagram** (colored blocks for magic, version, profile id, policy version, header, payload) with sizes; right side an expandable tree of header fields; a **Signatures** panel with one row per component (algorithm, key fingerprint, ✓/✗ present, ✓/✗ valid) and the sentence "Hybrid documents are accepted only if both signatures verify"; a **Domain labels** list with explanations (glossary popovers); a **Wraps** table (generation, profile, algorithms, current marker); a yellow/red **Downgrade warning** banner when `downgrade_warnings` is not empty (text per warning).
- *Migration Wizard* (`/advanced/migration`): Stepper **Select → Preview → Run → Results**. *Select*: table of candidate documents (checkboxes, size, current profile chip) and target-profile selector (default = policy default) and **mode** radio (*Fast re-wrap — key header only* / *Full re-encrypt — also replaces the file key*) with the limitation note under the first option. *Preview*: per document a side-by-side **old vs new key header** (algorithms, ciphertext sizes) and warnings. *Run*: unlock keys, progress bar per document with live elapsed ms. *Results*: before/after profile chips, a bar chart "Measured time: re-wrap {x} ms vs full re-encrypt {y} ms for {size}" (from this run's measurements, plus the benchmark's 10/50/100 MiB figures when available), and a link to verify each document.

*Talking point:* "Upgrading an archive to post-quantum key protection takes milliseconds because we re-wrap the small file key instead of re-encrypting gigabytes — and we tell you honestly when that is not enough."

#### A5 — Merkle batch signing for bulk issuance

**User story & goal.** As an institution issuing many documents at once (e.g., 500 transcripts) I sign once for the whole batch; every document carries a small proof that it belongs to the signed batch.

**Business logic**

1. `POST /batches` (multipart; permission `batch.issue`, rate class `heavy`): `files[]` (1 to `MAX_BATCH_DOCUMENTS`, total ≤ `MAX_BATCH_TOTAL_BYTES`, each valid per C4 and ≤ `MAX_UPLOAD_BYTES`), optional `profile_id`, optional `shelf_life_years` (1–100 but not below the model default of the document type; applied to all files; default: the risk-model value of the document type, A10; R-POL-9 applies to the chosen profile), and **either** form fields `document_type` + `recipient_institution_id` (applied to all files; title = sanitized filename) **or** a `mapping_csv` file with header `filename,title,document_type,recipient_slug` (every uploaded file must appear exactly once; recipient slugs must resolve to approved institutions the sender may send to). Any document type that has an active approval policy → `422 BATCH_FEATURE_CONFLICT` for the whole request (AD-08).
2. Preconditions: sender `sig` keys unlocked for all profile components; key coverage for the sender and every recipient.
3. Algorithm:
   1. `batch_id = new_id()`; assign `leaf_index = 0..n-1` in the order files were received (or CSV order).
   2. For each file: create the document (draft stored, `UPLOADED`) and its manifest with `manifest.batch = {batch_id, leaf_index}` (single recipient; `approval=null`), set `READY`.
   3. `salt_i = os.urandom(16)`; `entry_i = salt_i ‖ canonical_manifest_bytes_i`; `leaf_i = leaf_hash(entry_i)`.
   4. `root = root_from_leaf_hashes([leaf_0..leaf_{n-1}])`.
   5. Header (canonical): `{"v":2,"batch_id","issuer_institution_id","leaf_count":n,"merkle_root_hex","policy_version","profile_id","created_at"}`; sign **once** with `sign_components(profile, sender_secret_keys, b"batch-header/v2", ctx, canonical_header_bytes)`; time this operation (`signing_ms`).
   6. For each document: `path_i = audit_path(i, leaves)`; insert `batch_proofs` (path as hex list, salt) and send the document through the normal send pipeline with **no origin signature entries**; the header of the package carries `batch_proof = {"header": <the signed batch header>, "signatures": <the header signature entries>, "leaf_index": i, "salt_b64u": <the document's salt>, "path_hex": <the document's sibling hashes>}`.
   7. Measure the median time of 5 individual signatures of a manifest and store `naive_estimate_ms = median × n`.
4. Runs as a background task: `202` + batch id; statuses `RUNNING → COMPLETED | PARTIAL | FAILED`; one failed document does not stop the others (it is reported in the item list; the Merkle root already committed to every leaf, so a failed document simply stays unsent).
5. **Verification** (inside `CHK-08`/`CHK-11` and `OFF-05`): `manifest.batch.batch_id == header.batch_id`; `manifest.profile.id == header.profile_id`; recompute `leaf = leaf_hash(salt ‖ canonical(manifest))`; `verify_inclusion(leaf, leaf_index, header.leaf_count, path, header.merkle_root_hex)`; `verify_components` on the header. The recomputed manifest hash must equal the stored one.
6. **Revocation** of one document inside a batch uses the document-status list (C8); the signed root is never altered.
7. **Benchmark** (`merkle_batch` category, batch sizes 10, 100, 1000 with synthetic manifests): `merkle_build_ms`, `batch_sign_ms` (one signature), `individual_sign_total_ms` (n real signatures), `stored_sig_bytes_batch = signature_len × components + n × path_bytes`, `stored_sig_bytes_individual = n × signature_len × components`, `proof_bytes_per_doc`, `verify_ms_per_doc` (leaf + path + header signature verified once, amortised). For profiles using SLH-DSA, batch sizes are limited to 10 and 100.

**Edge cases & errors.** Duplicate file names without CSV → titles get ` (2)` suffixes. n = 1 is allowed (path is empty). Tampered file → leaf mismatch → `CHK-08 fail`. **Honest limitation in UI and report:** a recipient of a single document still receives the signed batch header (≈ 3.3 KB for ML-DSA-65) plus the path (≈ 320 bytes for 1,000 documents), so the saving is in the **issuer's signing work and in stored signature bytes**, not per transfer; on liboqs a single ML-DSA-65 signature takes about 0.2 ms on the reference laptop, so absolute time saved is reported as measured.

**UI/UX — Batch Issue page** (`/advanced/batch`): Stepper **Files → Settings → Sign → Results**.

1. *Files*: drag-and-drop for many files or a ZIP-less multi-select, optional CSV drop zone; a validation table (file, size, type check ✓/✗, message) with a counter "n files · total size"; invalid rows are highlighted and block continuation.
2. *Settings*: recipient (or "from CSV"), document type, profile selector, summary of what happens ("One signature will cover all {n} documents").
3. *Sign*: **Sign batch** button; progress bar with phases *Building tree → Signing once → Encrypting and sending*.
4. *Results*: list of documents (name, document id link, batch id, leaf number, **proof size** in bytes, status); clicking a row highlights its path in the interactive **`MerkleTree` SVG** (root at top; leaf nodes at bottom; nodes on the selected path in the accent colour, their siblings in grey; each node labelled with the first 6 hex characters; for n > 32 only the path and siblings are drawn with "…" placeholders for collapsed subtrees); a card "1 signature · {n} proofs · {sig bytes saved}"; a comparison chart (from the latest benchmark) of **batch size (10 / 100 / 1000) vs total signing time** and vs **stored signature bytes**, batch vs individual, with the honesty note above.

*Talking point:* "One post-quantum signature can vouch for a thousand documents; each document carries only a few hundred bytes of proof."

#### A6 — Selective redaction (privacy-preserving partial disclosure)

**User story & goal.** As the holder of an issued structured record I can reveal only chosen fields to a third party while the issuer's signature stays verifiable and hidden values stay secret.

**Business logic — issuing a record** (`POST /records`, permission `record.issue`, rate class `heavy`)

1. Body: `{title, document_type, schema_id, recipient_institution_id, profile_id?, shelf_life_years?, fields:[{name, value}], pad_to?}` (`shelf_life_years` 1–100, not below the model default, feeds the risk rule R-POL-9 of A10; default = risk-model value of the document type). Validation: `1 <= len(fields) <= MAX_RECORD_FIELDS`; `name` 1–60 chars `[A-Za-z0-9_ .-]`, unique (case-insensitive); `value` is a string (≤ 500 chars), integer, boolean or null (no floats; decimals as strings); `schema_id` matches `^[a-z0-9._-]{3,60}$`; `pad_to` (optional) between `len(fields)` and `MAX_RECORD_FIELDS`.
2. Build entries in order. Padding: if `pad_to` is set, append dummy fields named `_pad_<k>` with value `null` until `pad_to` fields exist (their salts are random; they are marked `"dummy": true` only inside the encrypted record content). `field_count` in the header includes dummies (so the true count is hidden from disclosure verifiers).
3. For each field `i`: `salt_i = os.urandom(32)`; `entry_i = lp(name_utf8) ‖ lp(canonical_json(value)) ‖ salt_i`; `leaf_i = leaf_hash(entry_i)`.
4. `root = root_from_leaf_hashes(leaves)`. Record header (canonical): `{"v":2,"doc_id","issuer_institution_id","document_type","schema_id","field_count","merkle_root_hex","created_at"}`; signed with `record-header/v2` over all profile sig components. Store in `structured_records`.
5. **Record content** (the plaintext that is encrypted and sent): `canonical_json({"schema_id": <schema id>, "fields": <list of {"name","value","salt_b64u"} objects, each dummy field additionally carrying "dummy": true>})`, `kind='record'`, `mime_type='application/json'`, `original_filename = schema_id + ".record.json"`. The manifest sets `record = {schema_id, root_hex, field_count}`. The origin signature (`manifest/v2`) is produced as usual and `package.header.record_header = {"header": <record header>, "signatures": <signature entries>}`. The record is then prepared and sent in the same request through the standard pipeline (no approvals unless a policy exists for its type, in which case the request returns the document in `AWAITING_APPROVAL` instead of sending).
6. Verification `CHK-11` for records: decrypt, parse the record content, recompute every leaf from `(name, value, salt)`, recompute the root, compare with `manifest.record.root_hex` and the signed header, verify header signatures.

**Business logic — disclosure by the holder (the recipient institution)**

1. `POST /documents/{id}/disclosure/preview` `{reveal_positions: [int]}` (permission `disclosure.export`; recipient institution of a `kind='record'` document with status `VERIFIED` or `VERIFIED_WITH_RECEIPT`; KEM keys unlocked): positions unique, within `[0, field_count-1]`, at least one, dummy positions cannot be revealed (`422`). Returns `{fields:[{position,name,value|null,revealed}], hidden_count}` where hidden entries have `name`/`value` null.
2. `POST /documents/{id}/disclosure/export` `{reveal_positions, verifier_name?, sign_context?: bool}` builds the **redacted proof bundle** (`pqdx-disclosure/1`, canonical JSON file):

```json
{
  "format": "pqdx-disclosure/1",
  "created_at": "…Z",
  "document": {"doc_id": "…", "issuer_institution_id": "…", "document_type": "transcript", "schema_id": "uni.transcript.v1"},
  "header": "<the signed record header>",
  "header_signatures": [ {"component_index":0,"algorithm":"ML-DSA-65","key_id":"…","signature_b64u":"…"} ],
  "issuer_keys": [ {"entry": "<directory entry>", "directory_signature_b64u": "…", "directory_signing_key_id": "…"} ],
  "platform_keys": [ {"key_id":"…","purpose":"admin_sig","algorithm":"ML-DSA-65","public_key_b64u":"…","fingerprint_hex":"…"} ],
  "status_list": { "list": "<the signed status list object of C3>", "signature_b64u": "…", "signing_key_id": "…" },
  "revealed": [ {"position": 0, "name": "student_name", "value": "A. Student", "salt_b64u": "…", "path_hex": ["…"]} ],
  "hidden_count": 4,
  "presentation": null
}
```

   For each revealed position: `path_hex = audit_path(position, leaves)` (leaves recomputed from the decrypted record). If `sign_context` is true, `presentation = {"context": {"v":2,"doc_id","verifier_name","nonce_b64u" (16 random bytes),"exported_at","exporter_institution_id"}, "signatures": <signature entries>, "exporter_keys": <directory entries of the exporting institution's signing keys>}` signed by the **exporting institution's** sig keys with `presentation/v2`. Insert `disclosure_exports` (no values stored), audit `disclosure.exported`.
3. **Verification** (`pqdx-verify disclosure`, `POST /public/verify-disclosure`): (D-01) anchor and status list as in E3; (D-02) issuer key entries verify and the key was valid at `header.created_at` and not revoked with an earlier effective time; (D-03) header signatures verify (`record-header/v2`); (D-04) for each revealed field recompute `leaf_hash(lp(name) ‖ lp(canonical(value)) ‖ salt)` and `verify_inclusion(leaf, position, header.field_count, path, header.merkle_root_hex)`; (D-05) positions unique; (D-06) if `presentation` present: signature valid and key trusted; the output prints `verifier_name`, `nonce`, `exported_at`; otherwise prints the warning "No presentation context: this bundle is a bearer proof — anyone holding it can present it". Final line: *"Issuer signature valid; {r} fields revealed; {hidden_count} fields hidden."*

**Edge cases & errors.** Revealing zero fields → `422`. A dummy position → `422 RECORD_INVALID`. Holder lacking decrypted record (not verified) → `409 VERIFICATION_REQUIRED`. Brute-force: hidden values cannot be guessed because each leaf includes a 256-bit random salt that is never in the bundle. Limitations to state: the verifier learns the **number of fields (unless padded) and the positions of the revealed ones**; only structured records (or documents split into sections) can be redacted; the issuer must issue in record form from the start. PDF documents are **not** split in v1 (out of scope); structured JSON records are the supported path.

**UI/UX — Disclosure Builder** (`/advanced/disclosure`):

1. *Select record*: list of received structured records (title, issuer, schema, date); empty state "No structured records yet — ask an issuer to send one, or use the demo record".
2. *Build*: after unlocking, the fields appear as rows: **name**, **value** (shown in full to the holder), and a **Reveal / Hide** toggle per row; quick buttons *Reveal all*, *Hide all*; verifier name field and a switch *Bind to this verifier (signs a one-time context)*.
3. **Live preview** pane (right): exactly what the verifier will see — revealed rows in plain text, hidden rows as solid redacted bars `██████` with the caption "hidden (not recoverable)"; footer "3 revealed · 4 hidden".
4. **Export proof bundle** button downloads `<doc_id>.disclosure.json`; a toast shows the CLI command (`pqdx-verify disclosure … --trust-anchor …`) with a copy button.
5. **Verify panel** (tab *Verify a bundle*, also public in `/verify`): drop a bundle; result checklist D-01…D-06 and the final sentence in plain words; in `DEMO_MODE` a button *Tamper with a revealed value* edits the dropped bundle in the browser and re-verifies to show the failure.

*Talking point:* "Normally hiding one byte kills a signature. With salted Merkle commitments the holder can prove ‘degree awarded, grade A’ without showing a single subject mark."

#### A7 — Post-quantum key transparency log

**User story & goal.** As an institution I can detect it if the administrator or the cloud database silently swaps or rewrites a public key, even if the database itself is untrusted.

**Objects**

- **Log entry** (leaf): `entry_bytes = canonical_json({"v":2,"event":"key_registered|key_rotated|key_revoked|key_expired","institution_id","key_id","fingerprint_hex","algorithm","purpose","valid_until","supersedes_key_id": null|id,"revocation": null|{"reason","effective_at"},"at": ts})`; `leaf_hash = merkle.leaf_hash(entry_bytes)`; `tlog_entries.seq` is the 0-based leaf index.
- **Signed Tree Head (STH)**: body `{"v":2,"tree_size","root_hash_hex","timestamp"}`, signed by `tlog_sig` (`sth/v2`) and, if `TLOG_WITNESS_ENABLED`, additionally by `witness_sig`. One STH is stored for **every** tree size (so any pair of sizes has verifiable heads).

**Business logic — log engine (`TransparencyService`)**

1. Keeps `leaf_hashes: list[bytes]` loaded at startup from `tlog_entries` (ordered by `seq`) and a lock `tlog_lock`.
2. `append_atomic(event, extra_statements)`: under the lock — compute the leaf, tentative `leaf_hashes + [leaf]`, new root, STH body with `timestamp=now`, sign it, then execute one `batch(extra_statements + [INSERT tlog_entries, INSERT tlog_sth])`; on success append to the in-memory list; on failure discard. Audit `tlog.entry_appended`, `tlog.sth_signed`.
3. **Startup self-check:** recompute the root over all stored leaves and compare with the latest `tlog_sth`; mismatch → critical alert `TLOG_INCONSISTENCY` and the transparency features report `degraded`.
4. **Proof endpoints** (server only produces proofs; clients verify): `GET /transparency/head`; `GET /transparency/entries?from_seq=&limit=&key_id=&institution_id=`; `GET /transparency/proof/inclusion?leaf_index=&tree_size=` (default latest) → `{leaf_index, tree_size, root_hash_hex, path_hex, entry}`; `GET /transparency/proof/consistency?first=&second=` → `{first, second, first_root_hex, second_root_hex, path_hex}` (404 if an STH for either size is missing). Use `audit_path` / `consistency_proof` over `leaf_hashes[:size]`.

**Business logic — institution monitor (`MonitorService.check(institution, key_ids)`)** — runs in the **institution's context** and stores state **outside the database** at `KEYSTORE_DIR/<slug>/monitor/last_sth.json` and `KEYSTORE_DIR/<slug>/monitor/trust_anchor.json`:

1. **Pin the platform trust anchor** on first run (`POST /transparency/monitor/pin`, the admin confirms the displayed fingerprint; the demo seed pins automatically). All later checks use only the pinned key to verify the `tlog_sig` (and `witness_sig`) directory entries.
2. Fetch the latest STH; verify its signature(s). If witness is enabled both signatures are required. Failure → result kind `signature`.
3. If a stored head exists: if `latest.size < stored.size` → kind `rollback`; if equal sizes the roots must be equal (kind `consistency`); otherwise fetch the consistency proof and `verify_consistency(stored.size, latest.size, stored.root, latest.root, path)` (kind `consistency` on failure). On success replace the stored head **atomically** (write temp, `fsync`, rename).
4. For every requested key id: fetch the key's log entries (`key_id` filter), verify each entry's inclusion proof against the **latest** STH (`verify_inclusion`) — kind `inclusion` on failure — then check that the **directory row matches the log**: recomputed `fingerprint_hex` of `keys.public_key_b64u` equals the logged fingerprint (kind `key_mismatch` otherwise, this catches a swapped key row), and the status implied by the logged events equals `keys.status` (kind `status_mismatch`).
5. **Gossip / split-view detection**: after a successful check the monitor posts its verified head (`POST /transparency/heads`; table `tlog_head_exchange`). It then reads the other institutions' posted heads: for a head `h` with the same `tree_size` as any head it holds but a different root, both validly signed → **split view proof** (kind `split_view`); for `h.size <= my.size` it verifies `consistency(h.size → my.size)`; for `h.size > my.size` it fetches `consistency(my.size → h.size)` and checks `h.root` equals the root of the server's STH for `h.size`. Any failure → kind `split_view`.
6. Result object `{ok, head_before, head_after, inclusion:[{key_id, ok, kind|null, detail}], consistency:{ok, kind|null, from, to}, gossip:{ok, compared: n}, checked_at}`. Failure → audit `tlog.monitor_failed` (or `tlog.split_view_detected`), alert `TLOG_INCONSISTENCY` / `TLOG_SPLIT_VIEW` (critical) for the institution and platform admin, and **the transfer is blocked**: `prepare`/`send` run the sender's monitor for all recipient KEM key ids and the sender's signing key ids first and return `409 TLOG_VERIFICATION_FAILED` with `details.kind`.
7. `POST /transparency/monitor/check` runs the check for the caller's institution (all keys of institutions it can send to) and returns the result; `GET /transparency/monitor/status` returns the last result and stored head.

**Attack simulations (DEMO_MODE, platform_admin)**: `POST /admin/transparency/attack-simulation` with `mode`:

- `key_swap` (**real row**, auto-restore): generates a fresh key pair of the same algorithm as `target_key_id`, overwrites `keys.public_key_b64u` directly via SQL (without touching the fingerprint or the log), stores the original in `attack_simulations`, schedules auto-restore after 10 minutes. The next monitor check fails with kind `key_mismatch`.
- `rewrite_history` (**sandbox**): builds an in-memory copy of the log, changes an old entry, recomputes the tree and shows that `verify_consistency` from the monitor's stored head fails.
- `split_view` (**sandbox**): builds two logs of equal size with different content, signs both with a sandbox tlog key, feeds two sandbox monitors and shows the gossip comparison detecting it.
`POST /admin/transparency/attack-simulation/restore` restores the real row immediately.

**Edge cases & errors.** First contact (no stored head): consistency is skipped, head stored, result carries a `warn` "first contact". Monitor cannot reach the server → result `ok=false, kind="unreachable"` and transfers are **not** blocked by unreachable status alone (documented trade-off: availability vs. strictness; a banner warns). A log append failure inside a key operation aborts the key operation (atomic batch). Concurrency: appends are serialised by the lock; `tlog_entries.seq` PRIMARY KEY guards against a second process.

**UI/UX — Key Transparency dashboard** (`/advanced/transparency`):

1. *Header cards*: **Log size**, **Latest tree head** (time, short root, ✓ signature, ✓ witness if enabled), **My stored head** (size, time) with a status chip (`In sync`, `Behind`, `Failed`).
2. *Event timeline*: reverse-chronological list of key events (registered / rotated / revoked / expired) with institution, algorithm, short fingerprint, time, and a **Verify this key** button.
3. **Verify this key** opens a `ProofChecklist` with two lines — *Inclusion proof* (✓ with "path of {k} hashes to root {short}" and a link to show the `MerkleTree` path) and *Consistency proof* ("my head {m} → latest {n}") — plus a third line *Directory row matches the log*. Green checks on success; red crosses with the exact failure kind and an explanation otherwise.
4. *Run monitor now* button (runs `POST /transparency/monitor/check`), *Pin platform key* wizard (shows the fingerprint to compare), and a **Head exchange** table (institution, tree size, root, posted at, comparison result).
5. A **red banner across the app** ("Key directory inconsistency detected — transfers are blocked") appears whenever the latest monitor result for the user's institution failed, with a link to the details.
6. Platform admin only: **Run attack simulation** dropdown (*Swap a public key*, *Rewrite history (sandbox)*, *Split view (sandbox)*) and a *Restore* button; after a run the dashboard shows the monitor catching it live.
7. Key Directory page rows show a small shield icon (green/red/grey) with the last monitor result for that key.

*Talking point:* "Even if the administrator or the cloud database is compromised for five minutes, the log's proofs make a silent key swap visible."

#### A8 — Multi-recipient broadcast envelope

**User story & goal.** As a sender I encrypt a document **once** and give each of up to 20 recipients only a small personal key envelope, saving storage and upload cost.

**Business logic**

1. The format is the standard package (5.0.7): one payload, `key_wraps` with one entry per recipient (plus the sender copy), `manifest.recipients` listing all recipients (sorted by institution id). There is no separate "broadcast" format; a single-recipient document is the `n=1` case.
2. **Wrap size.** Raw cryptographic data per recipient under profile 2: KEM ciphertext 1,088 B + nonce 12 B + wrapped DEK 48 B = 1,148 B (about 1.15 KB). The package header stores binary values as base64url, so the **stored** per-recipient header cost is about 1.8 KB (reported by the UI from the actual built header). Example: 20 recipients and a 20 MiB file store the 20 MiB payload plus about 36 KB of wraps instead of 400 MiB. The UI computes `saved_bytes = (n − 1) × payload_bytes − n × measured_wrap_bytes`.
3. **Delivery tracking:** `document_recipients` has one row per recipient with its own status; the sender sees all rows (`GET /documents/{id}` → `recipients[]` with `status`, `delivered_at`, `accepted_at`, `verified_at`, receipt state); each recipient only sees its own row and the recipient list from the manifest (**privacy note, shown in the UI:** every recipient can see who else received the document).
4. **All-or-nothing send:** if any recipient fails coverage/permission/key checks the whole send is refused with `details.failures=[{institution_id, code}]`.
5. **Adding recipients later** (`POST /documents/{id}/recipients`, sender institution, document `SENT`, not revoked): requires the sender copy wrap (`is_sender_copy=1`) and the sender's KEM keys unlocked, plus sender sig keys. Because the signed manifest is immutable, the sender signs a **recipient addendum** (`addendum/v2`): canonical `{"v":2,"doc_id","manifest_hash_hex","added":[{"institution_id","kem_key_ids"}],"added_at","sequence": k}`; stored in `recipient_addenda`. The service unwraps the DEK with the sender copy, creates the new recipient wrap(s) (same derivation as send, `sender_id` = original sender), inserts `document_recipients` (`DELIVERED`) and `key_wraps`, audits `document.recipient_added`, alerts the new recipient. Verification `CHK-02` accepts a recipient that appears in the manifest **or** in a valid addendum (signature verified, `manifest_hash_hex` equal). Maximum total recipients stays `MAX_RECIPIENTS_PER_DOCUMENT`. If the sender copy does not exist (sender lacked KEM coverage at send) → `409 KEY_COVERAGE_MISSING` "This document cannot gain recipients".
6. **Removing a recipient** (`DELETE /documents/{id}/recipients/{institution_id}`, sender): marks the recipient's wrap `is_current=0`, deletes its `document_recipients` row, audits `document.recipient_removed`; the recipient immediately loses access through the platform. Copies already downloaded cannot be recalled (stated in the confirm dialog). The manifest still lists the originally intended recipients; the verification report of other recipients is unaffected.
7. Works with chunked encryption (E4): one DEK covers all chunks. Works with all profiles (including `HYBRID` and `CROSS_DUAL`, whose wraps contain several KEM ciphertexts). Not combinable with batch (AD-08).

**Edge cases & errors.** Recipient list contains the sender → `422`. Recipient institution suspended → whole send refused (`INSTITUTION_NOT_APPROVED`). A recipient whose key is revoked → `KEY_NOT_USABLE` for that institution. Tampering with one wrap invalidates only that recipient's decryption (GCM failure at unwrap) — other recipients are unaffected. Giving recipient B the wrap of recipient A → unwrap fails (the AAD and KEK derivation bind `recipient_id` and ciphertexts).

**UI/UX.**

- *Send wizard step 2* (C5): the **recipient multi-select** shows institution chips and a counter *"3 of 20"*; below it the **Broadcast panel**: *"1 encrypted file + 3 key envelopes"*, a small diagram (one file icon fanning into 3 envelope icons), and **"Estimated storage saved vs. separate copies: {x}"** that updates live with the number of recipients and the file size.
- *Document detail → Overview → Recipients* (sender): a per-recipient status table with icon columns **Delivered · Accepted · Verified · Receipt signed** and timestamps, plus **Add recipient** and **Remove** actions (remove requires typing `REMOVE`). A visible note: "All recipients can see the recipient list."
- Recipients' Inbox entries look like any other document (no broadcast-specific UI).

*Talking point:* "Sending one exam circular to twenty colleges stores one encrypted file and twenty small keys — not twenty copies."


#### A9 — Epoch-sealed Merkle audit log with offline inclusion proofs

**Why this feature was added.** C9 proves that nothing *inside* the audit log was changed, but it has three weaknesses: (1) to prove a single event you must download and re-hash the **whole** log — work and bytes grow linearly with the number of entries (O(N)); (2) there is no short proof that an outsider (a recipient, an examiner, a court) can check **without trusting the platform's database**; (3) every append is serialised behind one lock. The research notebook behind this project (PQ-ABL, blockchain-audit papers) solves tamper-evident cloud auditing with a **blockchain**; A9 achieves the same property with **no blockchain**: audit entries are grouped into *epochs*, each epoch is a Merkle tree, and the platform signs the epoch's root with ML-DSA. A tiny O(log N) inclusion proof can then travel inside the offline bundle (E3). This feature was **not** one of the eight agreed advanced features; it was added at the user's request after the omission was pointed out (source: Gemini chat, contribution 1 "Epoch-Based ML-DSA Merkle Audit Log with Offline Inclusion Proofs"). No new cryptography is introduced: it reuses the verified Merkle engine (5.0.8), SHA-3/SHA-256, and ML-DSA-65 from `liboqs`.

**User story & goal.** As a recipient institution, auditor or external examiner I can prove — offline, with a proof of about 0.5 KB and one public key — that "the platform logged the sending of document X at time T", without downloading the audit log and without trusting the cloud database. As the platform administrator I can show that the log is sealed on a schedule and that any later change to a sealed entry is detected.

**Design decisions.**

- The per-entry hash chain of C9 **stays** (AD-21): it orders entries, catches a local edit at the exact sequence number, and is the **baseline** against which the benchmark measures the speed-up. Epochs are layered on top of it, not instead of it.
- Seals are signed with the platform `admin_sig` key (AD-22), so the offline verifier needs nothing beyond the trust anchor it already has (E3).
- An epoch is a contiguous range of audit sequence numbers; every seal commits to the previous epoch's Merkle root, so deleting or reordering whole epochs is also detectable.

**Reference code** (`backend/pqdx_core/audit_epoch.py`, verified reference code — copy unchanged; tests in section 8.1):

```python
"""backend/pqdx_core/audit_epoch.py - epoch seals over the audit log (feature A9).
Pure functions: no database, no clock, no keys. The signature over a seal is produced elsewhere with
sign_components(..., label=SEAL_LABEL, ctx=seal_ctx(epoch_no), message=canonical_json(seal_body))."""
import hashlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .canonical import canonical_json, hex_decode, u32, u64
from .merkle import audit_path, leaf_hash, root_from_leaf_hashes, verify_inclusion

ZERO_HASH_HEX = "0" * 64
SEAL_VERSION = 2
SEAL_LABEL = b"audit-epoch/v2"
LEAF_DOMAIN = b"audit-leaf/v2\x00"
# The exact fields hashed by the C9 hash chain (section 5.0.14), in the object that is canonicalised.
ENTRY_FIELDS = ("seq", "id", "ts", "actor_user_id", "actor_institution_id", "event_type",
                "entity_type", "entity_id", "payload", "prev_hash_hex")
SEAL_FIELDS = ("v", "epoch_no", "first_seq", "last_seq", "leaf_count", "merkle_root_hex",
               "prev_epoch_root_hex", "chain_head_hex", "sealed_at")


def seal_ctx(epoch_no: int) -> bytes:
    """`ctx` bytes for the signature of a seal (label table, section 5.0.4)."""
    return u32(epoch_no)


def entry_hash_hex(entry: Dict[str, Any]) -> str:
    """Recomputes the chain hash of one audit entry. `entry["payload"]` is the PARSED payload object."""
    return hashlib.sha256(canonical_json({k: entry[k] for k in ENTRY_FIELDS})).hexdigest()


def leaf_entry(seq: int, entry_hash: str) -> bytes:
    """Bytes that become one Merkle leaf: domain tag || u64(seq) || 32-byte entry hash."""
    return LEAF_DOMAIN + u64(seq) + hex_decode(entry_hash, 32)


def leaf_hashes(first_seq: int, entry_hashes_hex: Sequence[str]) -> List[bytes]:
    return [leaf_hash(leaf_entry(first_seq + i, h)) for i, h in enumerate(entry_hashes_hex)]


def build_seal_body(*, epoch_no: int, first_seq: int, entry_hashes_hex: Sequence[str],
                    prev_epoch_root_hex: str, sealed_at: str) -> Dict[str, Any]:
    """The object that is signed. `entry_hashes_hex` are the chain hashes of entries first_seq..last_seq, in order."""
    if epoch_no < 1 or first_seq < 1:
        raise ValueError("epoch_no and first_seq start at 1")
    if not entry_hashes_hex:
        raise ValueError("an epoch needs at least one entry")
    hex_decode(prev_epoch_root_hex, 32)
    root = root_from_leaf_hashes(leaf_hashes(first_seq, entry_hashes_hex))
    return {
        "v": SEAL_VERSION, "epoch_no": epoch_no, "first_seq": first_seq,
        "last_seq": first_seq + len(entry_hashes_hex) - 1, "leaf_count": len(entry_hashes_hex),
        "merkle_root_hex": root.hex(), "prev_epoch_root_hex": prev_epoch_root_hex,
        "chain_head_hex": entry_hashes_hex[-1], "sealed_at": sealed_at,
    }


def _seal_shape_ok(seal: Any) -> bool:
    if not isinstance(seal, dict) or set(seal.keys()) != set(SEAL_FIELDS) or seal["v"] != SEAL_VERSION:
        return False
    ints = ("epoch_no", "first_seq", "last_seq", "leaf_count")
    if any(not isinstance(seal[k], int) or isinstance(seal[k], bool) or seal[k] < 1 for k in ints):
        return False
    if seal["last_seq"] - seal["first_seq"] + 1 != seal["leaf_count"]:
        return False
    try:
        for k in ("merkle_root_hex", "prev_epoch_root_hex", "chain_head_hex"):
            hex_decode(seal[k], 32)
    except ValueError:
        return False
    return isinstance(seal["sealed_at"], str)


def make_event_proof(seal: Dict[str, Any], entry_hashes_hex: Sequence[str], seq: int) -> Dict[str, Any]:
    """Inclusion proof of audit entry `seq` inside the sealed epoch. Raises ValueError if the data do not match the seal."""
    if not _seal_shape_ok(seal):
        raise ValueError("malformed seal")
    if not seal["first_seq"] <= seq <= seal["last_seq"]:
        raise ValueError("seq is not inside this epoch")
    lh = leaf_hashes(seal["first_seq"], entry_hashes_hex)
    if len(lh) != seal["leaf_count"] or root_from_leaf_hashes(lh).hex() != seal["merkle_root_hex"]:
        raise ValueError("epoch entries do not match the seal")
    index = seq - seal["first_seq"]
    return {"leaf_index": index, "leaf_count": len(lh), "path_hex": [h.hex() for h in audit_path(index, lh)]}


def verify_event_proof(event: Dict[str, Any], seal: Dict[str, Any], proof: Dict[str, Any]) -> Tuple[bool, str]:
    """Checks that `event` (an audit entry incl. `entry_hash_hex`, payload parsed) is inside the epoch described by `seal`.
    The seal SIGNATURE is verified by the caller. Returns (ok, reason); reason is one of
    ok, seal_malformed, entry_hash_mismatch, seq_out_of_range, leaf_index_mismatch, leaf_count_mismatch, path_invalid, inclusion_failed."""
    if not _seal_shape_ok(seal):
        return False, "seal_malformed"
    try:
        if entry_hash_hex(event) != event["entry_hash_hex"]:
            return False, "entry_hash_mismatch"
        hex_decode(event["entry_hash_hex"], 32)
    except (KeyError, ValueError, TypeError):
        return False, "entry_hash_mismatch"
    seq = event["seq"]
    if not isinstance(seq, int) or not seal["first_seq"] <= seq <= seal["last_seq"]:
        return False, "seq_out_of_range"
    try:
        index, count, path_hex = proof["leaf_index"], proof["leaf_count"], proof["path_hex"]
        if index != seq - seal["first_seq"]:
            return False, "leaf_index_mismatch"
        if count != seal["leaf_count"]:
            return False, "leaf_count_mismatch"
        path = [hex_decode(p, 32) for p in path_hex]
    except (KeyError, TypeError, ValueError):
        return False, "path_invalid"
    leaf = leaf_hash(leaf_entry(seq, event["entry_hash_hex"]))
    if not verify_inclusion(leaf, index, count, path, hex_decode(seal["merkle_root_hex"], 32)):
        return False, "inclusion_failed"
    return True, "ok"


def verify_seal_chain(seals: Sequence[Dict[str, Any]]) -> Tuple[bool, str]:
    """Seals in ascending epoch order. Reasons: ok, empty, seal_malformed, genesis_invalid, epoch_gap, seq_gap, root_link_broken."""
    if not seals:
        return False, "empty"
    for s in seals:
        if not _seal_shape_ok(s):
            return False, "seal_malformed"
    first = seals[0]
    if first["epoch_no"] == 1 and (first["first_seq"] != 1 or first["prev_epoch_root_hex"] != ZERO_HASH_HEX):
        return False, "genesis_invalid"
    for prev, cur in zip(seals, seals[1:]):
        if cur["epoch_no"] != prev["epoch_no"] + 1:
            return False, "epoch_gap"
        if cur["first_seq"] != prev["last_seq"] + 1:
            return False, "seq_gap"
        if cur["prev_epoch_root_hex"] != prev["merkle_root_hex"]:
            return False, "root_link_broken"
    return True, "ok"


def check_seal_progress(stored: Optional[Dict[str, Any]], new: Dict[str, Any]) -> str:
    """Institution-monitor decision when a new latest seal is seen: first_contact, same, advanced, rollback or fork.
    `advanced` still requires verify_seal_chain([stored, ..., new]) by the caller."""
    if stored is None:
        return "first_contact"
    if new["epoch_no"] < stored["epoch_no"]:
        return "rollback"
    if new["epoch_no"] == stored["epoch_no"]:
        return "same" if new["merkle_root_hex"] == stored["merkle_root_hex"] else "fork"
    return "advanced"


def verify_epoch_entries(seal: Dict[str, Any], entries: Sequence[Dict[str, Any]],
                         prev_chain_head_hex: Optional[str]) -> Tuple[bool, str]:
    """Server-side check of one epoch against the stored audit rows (entries ascending, payload parsed, each with entry_hash_hex).
    Reasons: ok, seal_malformed, entry_count, entry_hash_mismatch, chain_link_broken, root_mismatch, head_mismatch."""
    if not _seal_shape_ok(seal):
        return False, "seal_malformed"
    if len(entries) != seal["leaf_count"] or entries[0]["seq"] != seal["first_seq"]:
        return False, "entry_count"
    expected_prev = prev_chain_head_hex if prev_chain_head_hex is not None else ZERO_HASH_HEX
    for i, e in enumerate(entries):
        if e["seq"] != seal["first_seq"] + i or entry_hash_hex(e) != e["entry_hash_hex"]:
            return False, "entry_hash_mismatch"
        if e["prev_hash_hex"] != expected_prev:
            return False, "chain_link_broken"
        expected_prev = e["entry_hash_hex"]
    if expected_prev != seal["chain_head_hex"]:
        return False, "head_mismatch"
    root = root_from_leaf_hashes(leaf_hashes(seal["first_seq"], [e["entry_hash_hex"] for e in entries]))
    if root.hex() != seal["merkle_root_hex"]:
        return False, "root_mismatch"
    return True, "ok"


# ---------- benchmark / test helpers (A9 benchmark, category 'audit_epoch') ----------

def synthetic_log(n: int, start_seq: int = 1, prev_hash_hex: str = ZERO_HASH_HEX) -> List[Dict[str, Any]]:
    """A correctly chained in-memory log of n entries. Used only by tests and the benchmark; never touches real data."""
    entries: List[Dict[str, Any]] = []
    prev = prev_hash_hex
    for i in range(n):
        seq = start_seq + i
        e: Dict[str, Any] = {
            "seq": seq, "id": f"synthetic-{seq}", "ts": "2026-01-01T00:00:00.000000Z", "actor_user_id": None,
            "actor_institution_id": None, "event_type": "document.sent", "entity_type": "document",
            "entity_id": f"doc-{seq}", "payload": {"n": seq}, "prev_hash_hex": prev,
        }
        e["entry_hash_hex"] = entry_hash_hex(e)
        entries.append(e)
        prev = e["entry_hash_hex"]
    return entries


def verify_linear_chain(entries: Sequence[Dict[str, Any]], prev_hash_hex: str = ZERO_HASH_HEX) -> Tuple[bool, Optional[int]]:
    """The O(N) baseline of C9: recompute every hash and link. `prev_hash_hex` is the hash that must precede entries[0]
    (all zeros for a whole log). Returns (ok, first_bad_seq)."""
    prev = prev_hash_hex
    for e in entries:
        if e["prev_hash_hex"] != prev or entry_hash_hex(e) != e["entry_hash_hex"]:
            return False, e["seq"]
        prev = e["entry_hash_hex"]
    return True, None
```

**Objects**

- **Leaf entry** for audit entry `seq`: `b"audit-leaf/v2\0" ‖ u64(seq) ‖ entry_hash (32 bytes)`; the Merkle leaf hash is `merkle.leaf_hash(leaf_entry)` (SHA3-256, prefix `0x00`, AD-10).
- **Seal body** (the signed object, canonical JSON): `{"v":2,"epoch_no","first_seq","last_seq","leaf_count","merkle_root_hex","prev_epoch_root_hex","chain_head_hex","sealed_at"}`. `prev_epoch_root_hex` is 64 zeros for epoch 1. `chain_head_hex` is the `entry_hash_hex` of `last_seq`.
- **Signature**: `ML-DSA-65` by `admin_sig` over `build_signed_message(b"audit-epoch/v2", u32(epoch_no), canonical_json(seal_body))` (label table, 5.0.4).
- **Event proof** (`AuditProofOut`): `{"event": <audit entry incl. entry_hash_hex, payload parsed>, "seal": <seal body>, "seal_signature_b64u", "seal_signing_key_id", "proof": {"leaf_index","leaf_count","path_hex"}}`. For the default epoch size of 100 the path has at most 7 hashes (224 bytes); for a single epoch of 50,000 entries it has 16 hashes (512 bytes).

**Audit-proof checks** (used by `POST /public/verify-audit-proof`, by `OFF-12` and by `pqdx-verify audit-proof`; the hash-path checks `AP-01…AP-03` are one call of `verify_event_proof`, which reports the first failing reason — later checks of the three are then shown as `skipped`; `AP-04` and `AP-05` are always evaluated):

| ID | Check | Rule (failure reason) |
|---|---|---|
| `AP-01` | `entry_hash` | The entry hash recomputed from the event's fields equals `event.entry_hash_hex` (`entry_hash_mismatch`). |
| `AP-02` | `position` | The seal is well-formed (`seal_malformed`), `seq` lies in `[first_seq, last_seq]` (`seq_out_of_range`), `leaf_index == seq − first_seq` (`leaf_index_mismatch`), `leaf_count` equals the seal's (`leaf_count_mismatch`), every path element is 32 bytes in canonical hex (`path_invalid`). |
| `AP-03` | `merkle_root` | The path recomputes `seal.merkle_root_hex` (`inclusion_failed`). |
| `AP-04` | `seal_signature` | The ML-DSA-65 signature verifies over `build_signed_message(b"audit-epoch/v2", u32(epoch_no), canonical_json(seal))` (after the exact public-key and signature length checks of AD-18). |
| `AP-05` | `signer_trust` | The signing key is the platform `admin_sig` key: its fingerprint equals the trust anchor's (offline) or its directory entry verifies and has purpose `admin_sig` (server side). |

**Business logic**

1. **Sealing (`AuditEpochService.seal(trigger)`)**, executed under `epoch_lock` (an `asyncio.Lock`, separate from the audit append lock):
   1. Under the audit append lock read `last_seq = MAX(audit_log.seq)` and `sealed_to = COALESCE(MAX(audit_epochs.last_seq), 0)`; release the lock. If `last_seq == sealed_to` → `409 NOTHING_TO_SEAL`.
   2. `first_seq = sealed_to + 1`; `last = min(last_seq, first_seq + AUDIT_EPOCH_MAX_EVENTS − 1)`. Read the rows `first_seq…last` (they are immutable for the application, so no lock is needed), parse `payload_json`.
   3. `body = build_seal_body(epoch_no = previous + 1, first_seq, entry_hashes_hex = the stored entry_hash_hex values, prev_epoch_root_hex = previous merkle root or ZERO_HASH_HEX, sealed_at = now)`. **Integrity gate:** `verify_epoch_entries(body, entries, previous chain_head_hex or None)` MUST return `(True, "ok")` — it recomputes every entry hash from the row fields and checks every chain link, the chain head and the Merkle root. Any other result → **no seal is written**, a `critical` alert `AUDIT_CHAIN_BROKEN` is raised and the call returns `409 AUDIT_CHAIN_INVALID` with `details.reason` and `details.first_bad_seq` (so a log that was already tampered with can never receive a seal).
   4. Sign `body` with the `admin_sig` secret key from `KeyVault` scope `platform` (unlocked at start-up, 3.2).
   5. `INSERT INTO audit_epochs` (columns in 4.2). A `UNIQUE` violation (`epoch_no`, `first_seq`) means a concurrent seal happened → `409 CONFLICT`; the worker simply retries on its next tick.
   6. Append audit event `audit.epoch_sealed` with payload `{epoch_no, first_seq, last_seq, merkle_root_hex, trigger}`. This event is **not** part of the epoch it announces; it belongs to the next epoch. If the append fails, the seal remains valid (the table is the source of truth) and the failure is only logged.
   7. If more entries remain after `last` and `trigger != "worker"`, repeat from step 1 until caught up (manual "Seal now" after a long outage creates several epochs).
2. **Triggers**: (a) `epoch_worker` (every 5 s) seals when `pending >= AUDIT_EPOCH_MAX_EVENTS`, or when `AUDIT_EPOCH_MAX_MINUTES > 0` and the oldest pending entry is at least that many minutes old; (b) `POST /audit/epochs/seal` (permission `audit.seal`); (c) offline-bundle export (E3) calls `seal` first when any event of the document is still unsealed; (d) application start-up catches up on any backlog.
3. **Proof endpoints** (the server only *produces* proofs; verification is always repeatable by the client): `GET /audit/epochs`, `GET /audit/epochs/{epoch_no}`, `GET /audit/epochs/proof?seq=` (→ `AuditProofOut`; `409 EVENT_NOT_SEALED` if `seq` is above the sealed range), `GET /audit/documents/{document_id}/proofs` (all sealed events of one document whose `event_type` is one of `document.sent`, `document.delivered`, `document.accepted`, `document.rejected`, `document.revoked`, `receipt.signed`, at most `AUDIT_PROOF_MAX_EVENTS` newest-first, plus `pending: n` for unsealed ones). Visibility follows C9: an entry is visible if the caller's institution is its actor or is sender/recipient of the entity document; otherwise `404`.
4. **Integrity check** `GET /audit/epochs/verify` (permission `audit.verify`): for every epoch recompute entries with `verify_epoch_entries`, verify the ML-DSA signature with the `admin_sig` public key of the directory, and run `verify_seal_chain` over all seals. Result `{ok, epochs_checked, entries_checked, first_bad_epoch|null, reason|null, duration_ms}`; a failure raises alert `AUDIT_CHAIN_BROKEN` and appends `audit.integrity_checked` with `kind="epochs"`.
5. **Offline use (extends E3).** The bundle gains the member `audit_proofs` (list of `AuditProofOut`, at most `AUDIT_PROOF_MAX_EVENTS`) and the verifier gains check `OFF-12` and the command `pqdx-verify audit-proof <proof.json> --trust-anchor <anchor.json>` (details in E3). The `admin_sig` directory entry is already part of every bundle (`platform_keys`), so no extra key material is needed.
6. **Institution seal monitor (`AuditSealMonitor.check(institution)`)** — mirrors the transparency monitor of A7 and stores state outside the database at `KEYSTORE_DIR/<slug>/monitor/last_audit_seal.json` (atomic write: temp file, `fsync`, rename): fetch the latest seal and the seals after the stored one; verify every signature with the **pinned** trust anchor; run `check_seal_progress(stored, latest)`; for `advanced` additionally `verify_seal_chain([stored, …, latest])`. Outcomes: `first_contact` (store, result `warn`), `same` / `advanced` (store), `rollback`, `fork`, or a chain failure (`kind` = `rollback` | `fork` | `chain` | `signature`). A failure appends `audit.epoch_monitor_failed`, raises the `critical` alert `AUDIT_SEAL_FORK` for the institution and the platform administrator, and does **not** block transfers (it is evidence of history rewriting at the platform, not a risk to an individual transfer). `POST /audit/epochs/monitor` (permission `tlog.monitor`) runs it; `GET /audit/epochs/monitor/status` returns the last result and the stored seal.
7. **Benchmark** (C11 category `audit_epoch`, enabled by flag `include_audit`, default true). For each log size `N` in `AUDIT_BENCH_SIZES` (default `1000,5000,10000,50000`), using `synthetic_log(N)` held in memory (never real data), with epoch size `E = AUDIT_EPOCH_MAX_EVENTS` and also with a single epoch of `N` entries: `chain_verify_ms` (`verify_linear_chain` over all `N`), `epoch_seal_ms` (build one seal body of `E` entries **plus one ML-DSA-65 signature**), `proof_build_ms`, `proof_verify_ms` (`verify_event_proof` **plus one ML-DSA-65 verification**), `proof_bytes` (canonical JSON of the whole `AuditProofOut`), `chain_download_bytes` (`N` × mean canonical entry size — what a third party would have to fetch to check the same fact by the chain method) and `speedup_ratio = chain_verify_ms / proof_verify_ms`; median of `runs`. **Honest reading, shown in the UI:** the absolute time saved is small on the reference laptop (verifying 50,000 chained entries in Python takes a fraction of a second); the substantial gains are the **ratio**, the **proof size (≈ 1 KB instead of the whole log)** and the fact that the proof can be checked without database access.

**Edge cases & errors.** `409 NOTHING_TO_SEAL` when nothing is pending. `409 KEY_LOCKED` cannot normally occur (platform keys are unlocked at start-up); if it does, the worker raises the `warning` alert `AUDIT_SEAL_OVERDUE` once pending entries are older than 3 × `AUDIT_EPOCH_MAX_MINUTES`. A crash after the seal row is inserted but before the audit event is appended leaves a valid seal without its announcement event (harmless). Deleting `audit_epochs` rows is detected by `epochs/verify` (`epoch_gap`) and by every monitor that stored a later seal (`rollback`). Seals are never deleted or rewritten.

**Honest limitations (shown on the Audit Seals page and in the report).** (1) Entries of the *open* epoch (at most `AUDIT_EPOCH_MAX_EVENTS` entries or `AUDIT_EPOCH_MAX_MINUTES` minutes old) are protected only by the hash chain until the next seal. (2) Whoever holds the `admin_sig` private key could sign a seal for a rewritten history; the independent evidence against this is a seal already stored by an institution's monitor or embedded in an exported bundle — which is exactly why bundles carry seals. (3) The seal proves that an entry existed and was unchanged **at sealing time**; it does not prove that the logged event was truthful.

**UI/UX — Audit Seals** (`/advanced/audit-seals`, tabs):

1. *Epochs*: header cards — **Sealed epochs**, **Unsealed events** (with the age of the oldest), **Last seal** (time, short root, ✓ signature), **Chain status** (result of the last C9 check). An `EpochTimeline` draws one card per epoch, newest first: epoch number, entry range, entry count, short Merkle root, a link arrow "prev root ← {short}" to the previous card, and a ✓/✗ signature badge. Buttons: **Seal now** (permission `audit.seal`, shows the produced epochs), **Verify all seals** (progress bar; success banner "{E} epochs, {N} entries — all roots and signatures valid in {ms} ms"; failure banner naming the first bad epoch and the reason).
2. *Prove an event*: pick an entry (search by sequence number, or choose from a document's events through a document picker). The page shows the event JSON, then an **animated step-by-step recomputation**: *(1) hash the event → entry hash; (2) leaf = hash(tag ‖ seq ‖ entry hash); (3) combine with sibling #1 … #k; (4) result equals the signed epoch root ✓; (5) ML-DSA-65 signature of the seal verifies ✓* — the five animation steps correspond to checks `AP-01`, `AP-02`, `AP-03`, `AP-04` and `AP-05`. Each step shows the real hash values (first 8 hex characters, copy button for the full value). The `MerkleTree` SVG highlights the path (the epoch's tree, with "…" for collapsed subtrees above 32 leaves). Buttons: **Download proof** (JSON, the same file that goes into bundles) and **Try to cheat** (flips one character of the event in the browser and re-runs the animation, which fails at step 1 with a red cross (the recomputed entry hash no longer equals the logged one) — the live demonstration for teachers).
3. *Verify a proof*: drag-and-drop a proof JSON (or paste); the page calls the stateless `POST /public/verify-audit-proof` and renders the check list `AP-01…AP-05` (`POST /public/verify-audit-proof` is stateless, rate class `login`, body ≤ 64 KiB, nothing is stored; it needs no trust-anchor upload because the server uses its own `admin_sig` key, and the page says so). A note says: "This page uses our server to run the same code as the command line; for a fully offline check use `pqdx-verify audit-proof`."
4. *Benchmark*: charts from the latest benchmark run — *Verification time: chain vs Merkle proof* (log scale, N = 1,000 … 50,000), *Bytes needed: whole log vs proof*, and a table with `speedup_ratio`; below the chart the honest-reading note of business-logic item 7. Document detail gets an **Audit proof** card (status *sealed in epoch #k* / *pending*, **Download audit proof**); the Audit Log page shows a chip "Sealed · epoch k" per row and a **Seal now** button; the Dashboard security strip shows "Audit seals: last {x} min ago · {n} pending".

*Talking point:* "The audit log is cut into sealed chapters. Anyone can check, with a 500-byte proof and one public key, that a transfer was really logged — without trusting our database and without a blockchain."

#### A10 — Mosca-driven risk-aware crypto-agility engine, live CBOM and Quantum Exposure Score

**Why this feature was added.** The crypto-agility of C5 and A1 is *global*: an administrator publishes a versioned policy and every document follows it, and the person sending a document still picks a profile by hand. Nothing in the base design asks **how long this particular document must stay secret** compared with **when a quantum computer might break the protection** (the "harvest now, decrypt later" problem), and nothing answers "which keys and algorithms currently protect which documents?". The PQC-migration literature in the project notebook names the lack of a practical **cryptographic inventory** as a major gap, and the source chat reports that 2026 US federal guidance pairs a *Cryptographic Bill of Materials (CBOM)* with crypto-agility as an operational requirement (the citations in that chat — EO 14412, OMB M-26-15, NIST CSWP 39-upd1 — were **not independently verified** and MUST be checked before they are quoted in the report). A10 closes both gaps with pure decision logic and inventory code: no new cryptography. It was **not** one of the eight agreed advanced features; it was added at the user's request after the omission was pointed out (source: Gemini chat, contribution 2 "Mosca-Driven Adaptive Crypto-Agility Engine + Live Document CBOM").

**User story & goal.** As staff I tell the platform how long a document must stay confidential, and the platform recommends the right protection and **refuses** an insecure downgrade (for example a 30-year medical record in classical-only mode). As an institution administrator or auditor I see a live **crypto inventory (CBOM)** and a **Quantum Exposure Score** that points at legacy classical documents still open to harvest-now-decrypt-later, with a one-click path to fix them (A4). As the platform administrator I maintain the assumptions behind the maths in a signed, versioned **risk model**.

**Reference code** (`backend/pqdx_core/scoring.py` and `backend/pqdx_core/risk.py`, verified reference code — copy unchanged; tests in section 8.1). `scoring.py` is shared with the Deployment Index of A11:

```python
"""backend/pqdx_core/scoring.py - multi-criteria scoring of cryptographic profiles, shared by the Mosca advisor (A10)
and the Deployment Index (A11). Pure integer arithmetic: every output is JSON- and canonical-JSON-safe (no floats).

The static tables below are ASSUMPTIONS made explicit and editable in code review. They are used for the security and
maturity criteria always, and for size and latency only when no benchmark measurement is available."""
from typing import Any, Dict, List, Mapping, Sequence

CRITERIA = ("security", "maturity", "size", "latency")

# kind, family (hardness assumption), NIST post-quantum category (0 = not quantum-resistant), bytes on the wire per use
# (KEM: ciphertext length; signature: signature length, ECDSA = maximum DER length), typical cost in microseconds for the
# operations a send+verify performs (order of magnitude only), and standardisation status.
ALGORITHM_FACTS: Dict[str, Dict[str, Any]] = {
    "X25519":             {"kind": "kem", "family": "classical", "category": 0, "bytes": 32,   "us": 100,    "standard": "final"},
    "ML-KEM-512":         {"kind": "kem", "family": "lattice",   "category": 1, "bytes": 768,  "us": 100,    "standard": "final"},
    "ML-KEM-768":         {"kind": "kem", "family": "lattice",   "category": 3, "bytes": 1088, "us": 150,    "standard": "final"},
    "ML-KEM-1024":        {"kind": "kem", "family": "lattice",   "category": 5, "bytes": 1568, "us": 200,    "standard": "final"},
    "HQC-192":            {"kind": "kem", "family": "code",      "category": 3, "bytes": 9042, "us": 1500,   "standard": "draft"},
    "ECDSA-P256":         {"kind": "sig", "family": "classical", "category": 0, "bytes": 72,   "us": 300,    "standard": "final"},
    "ML-DSA-44":          {"kind": "sig", "family": "lattice",   "category": 2, "bytes": 2420, "us": 250,    "standard": "final"},
    "ML-DSA-65":          {"kind": "sig", "family": "lattice",   "category": 3, "bytes": 3309, "us": 400,    "standard": "final"},
    "ML-DSA-87":          {"kind": "sig", "family": "lattice",   "category": 5, "bytes": 4627, "us": 600,    "standard": "final"},
    "SLH-DSA-SHA2-128s":  {"kind": "sig", "family": "hash",      "category": 1, "bytes": 7856, "us": 150000, "standard": "final"},
}

# id -> (name, kem components, sig components, rank); identical to the profile registry of section 5.0.5.
PROFILES: Dict[int, Dict[str, Any]] = {
    1: {"name": "CLASSICAL",  "kem": ("X25519",),                "sig": ("ECDSA-P256",),                         "rank": 10},
    2: {"name": "LATTICE",    "kem": ("ML-KEM-768",),            "sig": ("ML-DSA-65",),                          "rank": 30},
    3: {"name": "HYBRID",     "kem": ("X25519", "ML-KEM-768"),   "sig": ("ECDSA-P256", "ML-DSA-65"),             "rank": 40},
    4: {"name": "NONLATTICE", "kem": ("HQC-192",),               "sig": ("SLH-DSA-SHA2-128s",),                  "rank": 50},
    5: {"name": "CROSS_DUAL", "kem": ("ML-KEM-768", "HQC-192"),  "sig": ("ML-DSA-65", "SLH-DSA-SHA2-128s"),      "rank": 60},
    6: {"name": "LATTICE_L1", "kem": ("ML-KEM-512",),            "sig": ("ML-DSA-44",),                          "rank": 20},
    7: {"name": "LATTICE_L5", "kem": ("ML-KEM-1024",),           "sig": ("ML-DSA-87",),                          "rank": 35},
}

# Weight presets: integer percentages that sum to 100.
WEIGHT_PRESETS: Dict[str, Dict[str, int]] = {
    "balanced":   {"security": 35, "maturity": 15, "size": 25, "latency": 25},
    "standard":   {"security": 25, "maturity": 15, "size": 30, "latency": 30},
    "archival":   {"security": 55, "maturity": 20, "size": 15, "latency": 10},
    "bulk":       {"security": 20, "maturity": 10, "size": 30, "latency": 40},
    "cost_first": {"security": 20, "maturity": 10, "size": 35, "latency": 35},
}


def _side_strength(components: Sequence[str]) -> int:
    """A hybrid/dual side is as strong as its STRONGEST component (an attacker must break all of them)."""
    return max(ALGORITHM_FACTS[a]["category"] for a in components)


def has_pq_on_both_sides(profile_id: int) -> bool:
    p = PROFILES[profile_id]
    return _side_strength(p["kem"]) > 0 and _side_strength(p["sig"]) > 0


def profile_strength(profile_id: int) -> int:
    """NIST post-quantum category (0..5) of the weaker side; 0 when either side is classical only."""
    p = PROFILES[profile_id]
    return min(_side_strength(p["kem"]), _side_strength(p["sig"]))


def security_points(profile_id: int) -> int:
    """0..100. 16 points per NIST category step of the weaker side, +20 for defence in depth (two different hardness
    assumptions on BOTH sides), capped at 100. CLASSICAL = 0."""
    p = PROFILES[profile_id]
    strength = profile_strength(profile_id)
    fam_kem = len({ALGORITHM_FACTS[a]["family"] for a in p["kem"]})
    fam_sig = len({ALGORITHM_FACTS[a]["family"] for a in p["sig"]})
    diversity = 1 if min(fam_kem, fam_sig) >= 2 and strength > 0 else 0
    return min(100, strength * 16 + diversity * 20)


def maturity_points(profile_id: int) -> int:
    """100 when every component is a final standard; 70 when two components are combined by the experimental
    combiner of AD-06; 50 when any component is not yet a final standard."""
    p = PROFILES[profile_id]
    comps = p["kem"] + p["sig"]
    points = 100
    if len(p["kem"]) > 1 or len(p["sig"]) > 1:
        points = min(points, 70)
    if any(ALGORITHM_FACTS[a]["standard"] != "final" for a in comps):
        points = min(points, 50)
    return points


def static_size_bytes(profile_id: int) -> int:
    """Cryptographic bytes added to a package: one ciphertext per KEM component plus one signature per sig component."""
    p = PROFILES[profile_id]
    return sum(ALGORITHM_FACTS[a]["bytes"] for a in p["kem"] + p["sig"])


def static_latency_us(profile_id: int) -> int:
    p = PROFILES[profile_id]
    return sum(ALGORITHM_FACTS[a]["us"] for a in p["kem"] + p["sig"])


def static_metrics(profile_id: int) -> Dict[str, int]:
    return {"security": security_points(profile_id), "maturity": maturity_points(profile_id),
            "size": static_size_bytes(profile_id), "latency": static_latency_us(profile_id)}


def normalise_weights(raw: Mapping[str, int]) -> Dict[str, int]:
    """Scales non-negative integer weights so they sum to exactly 100 (largest-remainder method, ties by criterion order)."""
    if set(raw.keys()) != set(CRITERIA) or any((not isinstance(v, int)) or isinstance(v, bool) or v < 0 for v in raw.values()):
        raise ValueError("weights need the four integer criteria security, maturity, size, latency (>= 0)")
    total = sum(raw.values())
    if total == 0:
        raise ValueError("at least one weight must be positive")
    base = {c: raw[c] * 100 // total for c in CRITERIA}
    rest = 100 - sum(base.values())
    order = sorted(CRITERIA, key=lambda c: (-(raw[c] * 100 % total), CRITERIA.index(c)))
    for c in order[:rest]:
        base[c] += 1
    return base


def apply_urgency(weights: Mapping[str, int], urgency: str) -> Dict[str, int]:
    """`urgent` moves up to 15 weight points from security to latency; `normal` changes nothing."""
    if urgency not in ("normal", "urgent"):
        raise ValueError("urgency must be normal or urgent")
    w = dict(weights)
    if urgency == "urgent":
        moved = min(15, w["security"])
        w["security"] -= moved
        w["latency"] += moved
    return w


def shift_size_weight_if_negligible(weights: Mapping[str, int], max_overhead_bytes: int, payload_bytes: int) -> Dict[str, int]:
    """Large-file rule: when the largest candidate overhead is at most 2 % of the payload, package size cannot matter,
    so its weight moves to security."""
    w = dict(weights)
    if payload_bytes > 0 and max_overhead_bytes * 50 <= payload_bytes:
        w["security"] += w["size"]
        w["size"] = 0
    return w


def log2_milli(v: int) -> int:
    """floor(1000 * log2(v)) for an integer v >= 1, computed with integers only (so results are identical on every platform)."""
    if not isinstance(v, int) or v < 1:
        raise ValueError("value must be a positive integer")
    n = v.bit_length() - 1
    x = (v << 40) >> n                      # v / 2^n in [1, 2) as a fixed-point number with 40 fractional bits
    frac = 0
    for _ in range(10):
        x = (x * x) >> 40
        frac <<= 1
        if x >= (2 << 40):
            x >>= 1
            frac |= 1
    return n * 1000 + frac * 1000 // 1024


def _log_min_max_inverse(values: Mapping[int, int]) -> Dict[int, int]:
    """0..1000, lower is better, on a LOGARITHMIC scale: sizes and latencies of the profiles differ by orders of magnitude and a
    linear scale would let the few slowest profiles flatten every other difference."""
    logs = {k: log2_milli(v) for k, v in values.items()}
    lo, hi = min(logs.values()), max(logs.values())
    if hi == lo:
        return {k: 1000 for k in logs}
    return {k: 1000 - (v - lo) * 1000 // (hi - lo) for k, v in logs.items()}


def score_profiles(metrics: Mapping[int, Mapping[str, int]], weights: Mapping[str, int]) -> List[Dict[str, Any]]:
    """Weighted score 0..1000 per profile, best first (ties: higher rank first, then lower id). security and maturity are on an
    absolute scale (points x 10); size and latency are log-scale min-max normalised across the candidate set (lower is better)."""
    if not metrics:
        return []
    if sum(weights.values()) != 100:
        raise ValueError("weights must sum to 100")
    size_n = _log_min_max_inverse({k: m["size"] for k, m in metrics.items()})
    lat_n = _log_min_max_inverse({k: m["latency"] for k, m in metrics.items()})
    rows = []
    for pid, m in metrics.items():
        norm = {"security": m["security"] * 10, "maturity": m["maturity"] * 10, "size": size_n[pid], "latency": lat_n[pid]}
        score = sum(weights[c] * norm[c] for c in CRITERIA) // 100
        rows.append({"profile_id": pid, "score": score, "norm": norm, "metrics": dict(m)})
    rows.sort(key=lambda r: (-r["score"], -PROFILES[r["profile_id"]]["rank"], r["profile_id"]))
    return rows


def pareto_front(metrics: Mapping[int, Mapping[str, int]]) -> List[int]:
    """Profiles not dominated on (security higher, size lower, latency lower). a dominates b iff a is at least as good on
    all three and strictly better on one."""
    def dominates(a: Mapping[str, int], b: Mapping[str, int]) -> bool:
        ge = a["security"] >= b["security"] and a["size"] <= b["size"] and a["latency"] <= b["latency"]
        gt = a["security"] > b["security"] or a["size"] < b["size"] or a["latency"] < b["latency"]
        return ge and gt
    return sorted(p for p, m in metrics.items() if not any(dominates(o, m) for q, o in metrics.items() if q != p))
```

```python
"""backend/pqdx_core/risk.py - Mosca risk assessment, profile advisor, Quantum Exposure Score and CBOM builder (feature A10).
Pure functions: no database, no clock (the caller passes `now_iso`), no floats (all outputs are canonical-JSON safe)."""
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .canonical import canonical_json
from .scoring import (ALGORITHM_FACTS, PROFILES, WEIGHT_PRESETS, apply_urgency, has_pq_on_both_sides, profile_strength,
                      score_profiles, shift_size_weight_if_negligible, static_metrics)

DOCUMENT_TYPES = ("degree_certificate", "transcript", "medical_report", "financial_statement", "circular", "other")
TIER2_PROFILES = frozenset({3, 5, 7})          # HYBRID, CROSS_DUAL, LATTICE_L5: defence in depth or highest category
TIER_PRESET = {0: "cost_first", 1: "standard", 2: "archival"}
MIN_STRENGTH = {0: 0, 1: 3, 2: 3}                 # minimum NIST post-quantum category the weaker side must reach
BANDS = ((70, "CRITICAL"), (40, "HIGH"), (10, "MODERATE"), (0, "LOW"))
DAYS_PER_YEAR = 365

# Every number is an ASSUMPTION of the institution, stored in a signed, versioned `risk_models` row (section 4.2).
DEFAULT_MODEL: Dict[str, Any] = {
    "version": 1,
    "threat_horizon_years": 10,      # Z: years until a cryptographically relevant quantum computer is assumed to exist
    "migration_years": 3,            # Y: years the institution needs to migrate everything to post-quantum protection
    "extreme_margin_years": 10,      # tier 2 when X + Y >= Z + margin
    "shelf_life_years": {"degree_certificate": 50, "transcript": 50, "medical_report": 30,
                         "financial_statement": 10, "circular": 2, "other": 5},          # X defaults per document type
    "sensitivity": {"degree_certificate": 80, "transcript": 80, "medical_report": 100,
                    "financial_statement": 60, "circular": 10, "other": 30},             # exposure weight 1..100
}


def validate_model(m: Mapping[str, Any]) -> None:
    """Raises ValueError (mapped to RISK_MODEL_INVALID) unless the model is complete and within range."""
    def is_int(v: Any) -> bool:
        return isinstance(v, int) and not isinstance(v, bool)
    for key, lo, hi in (("version", 1, 10**9), ("threat_horizon_years", 1, 100), ("migration_years", 0, 50), ("extreme_margin_years", 1, 100)):
        if not is_int(m.get(key)) or not lo <= m[key] <= hi:
            raise ValueError(f"{key} must be an integer between {lo} and {hi}")
    for key, lo, hi in (("shelf_life_years", 1, 100), ("sensitivity", 1, 100)):
        table = m.get(key)
        if not isinstance(table, dict) or set(table.keys()) != set(DOCUMENT_TYPES):
            raise ValueError(f"{key} must contain exactly the document types {list(DOCUMENT_TYPES)}")
        if any(not is_int(v) or not lo <= v <= hi for v in table.values()):
            raise ValueError(f"every {key} value must be an integer between {lo} and {hi}")


def mosca(x: int, y: int, z: int, extreme_margin: int) -> Dict[str, Any]:
    """Mosca's inequality: data is at risk when X + Y > Z (X shelf life, Y migration time, Z years to a quantum computer).
    tier 0 = not at risk, 1 = at risk, 2 = at risk by at least `extreme_margin` years."""
    total = x + y
    tier = 2 if total >= z + extreme_margin else (1 if total > z else 0)
    return {"x_years": x, "y_years": y, "z_years": z, "sum_years": total, "at_risk": total > z, "tier": tier, "margin_years": total - z}


def blocked_reason(profile_id: int, tier: int) -> Optional[str]:
    """None when the profile is acceptable for the tier."""
    if tier >= 1 and not has_pq_on_both_sides(profile_id):
        return "MOSCA_CLASSICAL_BLOCKED"
    if profile_strength(profile_id) < MIN_STRENGTH[tier]:
        return "MOSCA_STRENGTH_BELOW_FLOOR"
    if tier == 2 and profile_id not in TIER2_PROFILES:
        return "MOSCA_NEEDS_DEFENSE_IN_DEPTH"
    return None


def assess(model: Mapping[str, Any], *, document_type: str, shelf_life_years: Optional[int], urgency: str, size_bytes: int,
           allowed_profile_ids: Sequence[int], enabled_profile_ids: Sequence[int],
           measured: Optional[Mapping[int, Mapping[str, int]]] = None) -> Dict[str, Any]:
    """The Mosca-driven profile advisor. `measured[pid]` may hold {"size": bytes, "latency": microseconds} from the latest
    benchmark; it is used only if it covers EVERY candidate (otherwise the static table is used for all)."""
    validate_model(model)
    if document_type not in DOCUMENT_TYPES:
        raise ValueError("unknown document type")
    x = model["shelf_life_years"][document_type] if shelf_life_years is None else shelf_life_years
    if not isinstance(x, int) or isinstance(x, bool) or not 1 <= x <= 100:
        raise ValueError("shelf_life_years must be an integer between 1 and 100")
    m = mosca(x, model["migration_years"], model["threat_horizon_years"], model["extreme_margin_years"])
    allowed = set(allowed_profile_ids)
    candidates: List[int] = []
    blocked: List[Dict[str, Any]] = []
    for pid in sorted(PROFILES):
        if pid not in enabled_profile_ids:
            blocked.append({"profile_id": pid, "reason": "NOT_ENABLED"})
        elif pid not in allowed:
            blocked.append({"profile_id": pid, "reason": "POLICY_NOT_ALLOWED"})
        elif blocked_reason(pid, m["tier"]):
            blocked.append({"profile_id": pid, "reason": blocked_reason(pid, m["tier"])})
        else:
            candidates.append(pid)
    metrics = {pid: static_metrics(pid) for pid in candidates}
    source = "static"
    if candidates and measured and all(pid in measured and "size" in measured[pid] and "latency" in measured[pid] for pid in candidates):
        for pid in candidates:
            metrics[pid]["size"], metrics[pid]["latency"] = measured[pid]["size"], measured[pid]["latency"]
        source = "benchmark"
    preset = TIER_PRESET[m["tier"]]
    weights = apply_urgency(WEIGHT_PRESETS[preset], urgency)
    if candidates:
        weights = shift_size_weight_if_negligible(weights, max(v["size"] for v in metrics.values()), size_bytes)
    ranking = score_profiles(metrics, weights)
    recommended = ranking[0]["profile_id"] if ranking else None
    rationale = [
        f"Mosca: X={m['x_years']} + Y={m['y_years']} = {m['sum_years']} years versus Z={m['z_years']} years -> "
        + ("AT RISK" if m["at_risk"] else "not at risk") + f" (tier {m['tier']}).",
    ]
    if m["tier"] >= 1:
        rationale.append("Profiles without post-quantum key establishment AND signatures are blocked, and the weaker side must reach NIST category 3.")
    if m["tier"] == 2:
        rationale.append("Margin is large: only profiles with defence in depth or NIST category 5 are accepted.")
    if recommended is None:
        rationale.append("No enabled profile satisfies both the Mosca tier and the active policy.")
    else:
        rationale.append(f"Recommended {PROFILES[recommended]['name']}: best weighted score under preset '{preset}'"
                         + (", urgent" if urgency == "urgent" else "") + f" ({source} cost figures).")
    return {"model_version": model["version"], "document_type": document_type, "urgency": urgency, "size_bytes": size_bytes,
            "mosca": m, "weights_preset": preset, "weights": weights, "metrics_source": source, "candidates": candidates,
            "blocked": blocked, "ranking": ranking, "recommended_profile_id": recommended, "rationale": rationale}


def check_choice(assessment: Mapping[str, Any], profile_id: int) -> Dict[str, Any]:
    """Enforcement: {"ok": True} or {"ok": False, "reason": <code>}. Used by prepare (R-POL-9) and by send (R-POL-10)."""
    if profile_id in assessment["candidates"]:
        return {"ok": True, "reason": "ok"}
    for b in assessment["blocked"]:
        if b["profile_id"] == profile_id:
            return {"ok": False, "reason": b["reason"]}
    return {"ok": False, "reason": "NOT_ENABLED"}


# ---------------- Quantum Exposure Score ----------------

def _parse(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def exposure_permille(shelf_life_years: int, elapsed_days: int, y: int, z: int) -> int:
    """How much of the 'harvest now, decrypt later' window a classical-only document is exposed to, 0..1000:
    (remaining secrecy need + migration time) / threat horizon, capped at 100 %. 1000 means Mosca's inequality is violated."""
    remaining_days = max(0, shelf_life_years * DAYS_PER_YEAR - max(0, elapsed_days))
    return min(1000, (remaining_days + y * DAYS_PER_YEAR) * 1000 // (z * DAYS_PER_YEAR))


def band(qes: int) -> str:
    for floor, name in BANDS:
        if qes >= floor:
            return name
    return "LOW"


def exposure(model: Mapping[str, Any], documents: Sequence[Mapping[str, Any]], now_iso: str) -> Dict[str, Any]:
    """documents: {id, document_type, shelf_life_years|None, sent_at, origin_pq_kem, current_pq_kem}. Only classical key
    establishment is exposed to harvest-now-decrypt-later. Two bounds are reported:
    qes_high assumes an attacker holds the ORIGINAL package copy (migration does not help), qes_low assumes the attacker
    only ever sees the CURRENT protection (migration helps). The truth lies in between."""
    validate_model(model)
    now = _parse(now_iso)
    y, z = model["migration_years"], model["threat_horizon_years"]
    sum_w = sum_we_high = sum_we_low = 0
    per_doc: Dict[str, Dict[str, int]] = {}
    for d in documents:
        x = model["shelf_life_years"][d["document_type"]] if d.get("shelf_life_years") is None else d["shelf_life_years"]
        w = model["sensitivity"][d["document_type"]]
        elapsed = max(0, (now - _parse(d["sent_at"])).days)
        e = exposure_permille(x, elapsed, y, z)
        e_high = 0 if d["origin_pq_kem"] else e
        e_low = 0 if d["current_pq_kem"] else e
        per_doc[d["id"]] = {"shelf_life_years": x, "weight": w, "e_high": e_high, "e_low": e_low}
        sum_w += w
        sum_we_high += w * e_high
        sum_we_low += w * e_low
    def score(sum_we: int) -> int:
        return 0 if sum_w == 0 else (sum_we + 5 * sum_w) // (10 * sum_w)
    qes_high, qes_low = score(sum_we_high), score(sum_we_low)
    top = sorted(per_doc.items(), key=lambda kv: (-(kv[1]["weight"] * kv[1]["e_high"]), kv[0]))[:20]
    return {
        "model_version": model["version"], "document_count": len(per_doc), "qes_high": qes_high, "qes_low": qes_low,
        "band_high": band(qes_high), "band_low": band(qes_low),
        "exposed_high": sum(1 for v in per_doc.values() if v["e_high"] > 0),
        "exposed_low": sum(1 for v in per_doc.values() if v["e_low"] > 0),
        "migrated_count": sum(1 for d in documents if not d["origin_pq_kem"] and d["current_pq_kem"]),
        "top_exposed": [{"id": k, **v} for k, v in top if v["e_high"] > 0],
        "per_document": per_doc,
    }


# ---------------- CBOM (cryptographic bill of materials) ----------------

SUPPORT_ALGORITHMS = {
    "AES-256-GCM": {"primitive": "ae", "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 5},
    "HKDF-SHA256": {"primitive": "kdf"},
    "SHA-256": {"primitive": "hash"},
    "SHA3-256": {"primitive": "hash"},
}
_STATE = {"active": "active", "retired": "deactivated", "revoked": "deactivated", "expired": "deactivated"}


def _alg_component(name: str) -> Dict[str, Any]:
    if name in SUPPORT_ALGORITHMS:
        props = dict(SUPPORT_ALGORITHMS[name])
        quantum_safe = "true"
    else:
        f = ALGORITHM_FACTS[name]
        props = {"primitive": "key-agree" if name == "X25519" else ("kem" if f["kind"] == "kem" else "signature"),
                 "nistQuantumSecurityLevel": f["category"]}
        quantum_safe = "true" if f["category"] > 0 else "false"
    return {"type": "cryptographic-asset", "bom-ref": f"alg:{name}", "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "properties": [{"name": "pqdx:quantum_safe", "value": quantum_safe}]}


def build_cbom(*, serial: str, generated_at: str, scope: str, policy_version: int, risk_model_version: int,
               keys: Sequence[Mapping[str, Any]], documents: Sequence[Mapping[str, Any]], exposure_result: Mapping[str, Any]) -> Dict[str, Any]:
    """CBOM vocabulary borrowed from CycloneDX 1.6 (`cryptoProperties`); it is NOT a schema-valid CycloneDX document.
    Contains public metadata only: no key material, no titles, no file names, no user data.
    keys: {id, purpose, algorithm, status, valid_from, valid_until, fingerprint_hex}
    documents: {id, document_type, profile_id, current_profile_id, sent_at, status}"""
    algs = set(SUPPORT_ALGORITHMS)
    for k in keys:
        algs.add(k["algorithm"])
    for d in documents:
        for pid in {d["profile_id"], d["current_profile_id"]}:
            algs.update(PROFILES[pid]["kem"] + PROFILES[pid]["sig"])
    comps: List[Dict[str, Any]] = [_alg_component(a) for a in sorted(algs)]
    deps: List[Dict[str, Any]] = []
    for k in keys:
        comps.append({"type": "cryptographic-asset", "bom-ref": f"key:{k['id']}", "name": f"{k['purpose']} public key",
                      "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                          "type": "public-key", "id": k["id"], "state": _STATE.get(k["status"], "deactivated"),
                          "algorithmRef": f"alg:{k['algorithm']}", "creationDate": k["valid_from"], "expirationDate": k["valid_until"]}},
                      "properties": [{"name": "pqdx:status", "value": k["status"]}, {"name": "pqdx:fingerprint_hex", "value": k["fingerprint_hex"]}]})
        deps.append({"ref": f"key:{k['id']}", "dependsOn": [f"alg:{k['algorithm']}"]})
    per_doc = exposure_result["per_document"]
    for d in documents:
        p, c = PROFILES[d["profile_id"]], PROFILES[d["current_profile_id"]]
        refs = sorted({f"alg:{a}" for a in p["kem"] + p["sig"] + c["kem"] + c["sig"]} | {"alg:AES-256-GCM", "alg:HKDF-SHA256"})
        pd = per_doc.get(d["id"], {})
        comps.append({"type": "data", "bom-ref": f"pkg:{d['id']}", "name": f"{d['document_type']} package",
                      "properties": [{"name": "pqdx:status", "value": d["status"]}, {"name": "pqdx:sent_at", "value": d["sent_at"]},
                                     {"name": "pqdx:origin_profile", "value": p["name"]}, {"name": "pqdx:current_profile", "value": c["name"]},
                                     {"name": "pqdx:shelf_life_years", "value": str(pd.get("shelf_life_years", 0))},
                                     {"name": "pqdx:exposure_permille_high", "value": str(pd.get("e_high", 0))},
                                     {"name": "pqdx:exposure_permille_low", "value": str(pd.get("e_low", 0))}]})
        deps.append({"ref": f"pkg:{d['id']}", "dependsOn": refs})
    comps.sort(key=lambda c: c["bom-ref"])
    deps.sort(key=lambda d: d["ref"])
    summary = {k: v for k, v in exposure_result.items() if k not in ("per_document", "top_exposed")}
    return {"bomFormat": "pqdx-cbom", "specVersion": "1.0", "serialNumber": f"urn:uuid:{serial}", "version": 1,
            "metadata": {"timestamp": generated_at, "scope": scope, "policy_version": policy_version, "risk_model_version": risk_model_version,
                         "note": "Vocabulary borrowed from CycloneDX 1.6 CBOM; not a schema-valid CycloneDX document."},
            "components": comps, "dependencies": deps, "pqdx:exposure": summary}


def cbom_hash_hex(cbom: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(cbom)).hexdigest()
```

**Mosca's inequality.** Let **X** = how many years the document must remain confidential (its *shelf life*), **Y** = how many years the institution needs to migrate to post-quantum protection, **Z** = the number of years until a cryptographically relevant quantum computer is assumed to exist. The data is **at risk** when `X + Y > Z`. **Z and Y are assumptions of the institution, not predictions**; the UI states this wherever they appear. Defaults (editable): `Z = 10`, `Y = 3`.

| Tier | Condition | Meaning | Acceptable profiles |
|---|---|---|---|
| 0 | `X + Y <= Z` | not at risk | every enabled profile allowed by the active policy |
| 1 | `X + Y > Z` | at risk | post-quantum key establishment **and** signatures, and the weaker side at NIST category 3 or higher → `LATTICE` (2), `HYBRID` (3), `CROSS_DUAL` (5), `LATTICE_L5` (7) |
| 2 | `X + Y >= Z + extreme_margin_years` (default margin 10) | at risk with a large margin | `HYBRID` (3), `CROSS_DUAL` (5), `LATTICE_L5` (7) only: two independent hardness assumptions, or NIST category 5 |

With the default model (Z = 10, Y = 3, margin 10) a circular (X = 2) is tier 0, a financial statement (X = 10) is tier 1, and a medical report (X = 30), degree certificate or transcript (X = 50) is tier 2. Block reasons returned to the UI: `MOSCA_CLASSICAL_BLOCKED`, `MOSCA_STRENGTH_BELOW_FLOOR`, `MOSCA_NEEDS_DEFENSE_IN_DEPTH`, `POLICY_NOT_ALLOWED`, `NOT_ENABLED`. The tier thresholds and the category floor are **research-prototype heuristics**, not regulatory guidance; they are constants in `risk.py`, and the report must say so.

**Selecting among acceptable profiles.** The advisor scores the acceptable profiles with the multi-criteria function of `scoring.py` (the same function that powers the Deployment Index of A11):

| Criterion | Definition | Source |
|---|---|---|
| `security` | 0–100: 16 points per NIST category step of the weaker side, +20 for two different hardness assumptions on both sides, cap 100 (`CLASSICAL` = 0) | static table `ALGORITHM_FACTS` |
| `maturity` | 100 = every component is a final standard; 70 = components combined by the experimental combiner of AD-06; 50 = a component (HQC) is not yet a final standard | static table |
| `size` | cryptographic bytes added to a package (KEM ciphertexts + signatures), lower is better, **log-scale** normalised across the candidates | measured `overhead_bytes` of the latest completed benchmark run at 102,400 bytes when it covers **every** candidate; otherwise the static table (`metrics_source` = `benchmark` / `static`) |
| `latency` | microseconds for one end-to-end transfer, lower is better, log-scale normalised | measured `e2e_total` median at 102,400 bytes (ms × 1000, rounded) or the static order-of-magnitude table |

Weight presets (integer percentages): `cost_first` (tier 0) security 20 / maturity 10 / size 35 / latency 35; `standard` (tier 1) 25 / 15 / 30 / 30; `archival` (tier 2) 55 / 20 / 15 / 10; also available to A11: `balanced` 35 / 15 / 25 / 25 and `bulk` 20 / 10 / 30 / 40. `urgency = "urgent"` moves 15 points from security to latency. **Large-file rule:** when the largest candidate overhead is at most 2 % of the file size, the size weight moves to security. Ties are broken by higher profile rank, then lower profile id. With the static tables the default recommendations are `CLASSICAL` for tier 0, `LATTICE` for tier 1 and `LATTICE_L5` for tier 2. Normalised values use integer arithmetic only (`log2_milli`), so a score is identical on every machine.

**Risk model** (table `risk_models`, 4.2): `version`, `threat_horizon_years` (Z, 1–100), `migration_years` (Y, 0–50), `extreme_margin_years` (1–100), `shelf_life_years` (default X per document type), `sensitivity` (exposure weight 1–100 per document type). Defaults are `DEFAULT_MODEL` in `risk.py`. Each version is signed by `admin_sig` (label `risk-model/v2`, ctx `u32(version)`, 5.0.4) and is immutable; the active model is the highest version. Version 1 is created by `bootstrap_platform.py`. **Tamper protection:** `RiskService` verifies the `admin_sig` signature of every model row it loads and uses the **highest version whose signature is valid**; an invalid row raises the `critical` alert `RISK_MODEL_TAMPERED` (a database attacker could otherwise raise Z to make every document "not at risk"). If no stored version verifies, the built-in `DEFAULT_MODEL` constant is used until an administrator publishes a new version.

**Enforcement rules** (added to 5.0.11):

| Rule | Statement | Error code |
|---|---|---|
| R-POL-9 | **Prepare time** (C5 prepare, A5 batch creation, A6 record issue, A4 migration target): the chosen profile MUST be in the `candidates` of the Mosca assessment for the document's type, shelf life and the active policy. Mode `RISK_ENFORCEMENT=enforce` (default) rejects a violation; `advise` accepts it but adds a warning to `reasons[]` and audits `risk.assessed` with `compliant=false`; `off` skips the rule (used only by the demo seed for legacy documents). | `RISK_POLICY_VIOLATION` (`details.reason`, `details.tier`, `details.candidates`) |
| R-POL-10 | **Send time**: the assessment is recomputed from the stored inputs and the **current** risk model and policy; the chosen profile MUST still be a candidate. | `RISK_POLICY_VIOLATION` with `details.reprepare = true` |
| R-POL-11 | If no profile is a candidate (for example the policy allows only classical profiles for a 30-year record), prepare fails instead of silently downgrading. | `RISK_NO_COMPLIANT_PROFILE` |

The rule is a **sender-side governance control**: it is checked by the platform at prepare and send time and recorded in `risk_assessments`; it does not change the signed manifest format, and a recipient's verification (5.0.12) still relies on R-POL-8.

**Quantum Exposure Score (QES).** Only classical key establishment is exposed to harvest-now-decrypt-later, so a document whose profile has a post-quantum KEM component has exposure 0. For every other document: `e = min(1000, ((remaining_secrecy_days + Y × 365) × 1000) / (Z × 365))` (integer arithmetic), where `remaining_secrecy_days = max(0, X × 365 − days since sent)`; `e = 1000` means Mosca's inequality is violated for that document. The score is the sensitivity-weighted mean: `QES = round(Σ w·e / (10 Σ w))`, 0–100 (0 when there are no documents). Bands: 0–9 LOW, 10–39 MODERATE, 40–69 HIGH, 70–100 CRITICAL. **Two bounds are reported, never one number:** `qes_high` assumes an attacker holds the **original** package copy (migration does not help; classical-origin documents count as exposed), `qes_low` assumes the attacker only ever sees the **current** protection (documents migrated by A4 count as protected). The truth lies between them, and the UI says so, because re-wrapping a key does not recall an already-captured copy (A4, "Honest limitation"). Scope: documents with status `SENT` or `REVOKED` (a revoked document's ciphertext still exists) where the caller's institution is sender or recipient; `platform_admin` sees all. `origin_pq_kem` = the document's `profile_id` contains a KEM component with NIST category > 0; `current_pq_kem` = **every** current wrap of the document in scope contains such a component.

**CBOM (cryptographic bill of materials).** `build_cbom` (reference code above) returns canonical-JSON-safe JSON that borrows the vocabulary of CycloneDX 1.6 CBOM (`cryptoProperties`, `assetType`, `algorithmProperties`, `relatedCryptoMaterialProperties`) but is **not** a schema-valid CycloneDX document (stated in `metadata.note`). Components: every algorithm in use (`assetType: algorithm`, `nistQuantumSecurityLevel`, property `pqdx:quantum_safe`), every key of the scope (`related-crypto-material`, public metadata and fingerprint only), and every protected package (`type: data`, origin and current profile, shelf life, per-document exposure in permille); `dependencies` link keys and packages to algorithms. It contains **no key material, titles, file names or user data**. Each export has a fresh `serialNumber`.

**Business logic**

1. `RiskService.assess(document_type, shelf_life_years|null, urgency, size_bytes, institution_scope)` loads the active risk model, the policy in force, `enabled_by_build` profiles and — when the latest `COMPLETED` benchmark run has `size`/`e2e` rows for 102,400 bytes — the measured figures, then calls `risk.assess`. `POST /risk/assess` exposes it statelessly (nothing is stored).
2. **Prepare integration** (C5): the request may carry `shelf_life_years` (1–100) and `urgency`; **the model default of the document type is a floor** — a shorter value is rejected with `422 VALIDATION_ERROR` (`details.fields[0].msg = "below the model default of N years"`), because otherwise staff could dodge the rule by typing "1 year"; a longer value is allowed. The stateless `POST /risk/assess` (Mosca Lab) accepts any value 1–100 because it only explains and stores nothing; the service assesses, stores/updates the single `risk_assessments` row of the document, appends `risk.assessed`, defaults `profile_id` to `recommended_profile_id` (when the caller names none), enforces R-POL-9/R-POL-11, and returns the assessment in `PrepareOut.risk`. **Send integration:** R-POL-10.
3. **Exposure and CBOM**: `GET /risk/exposure` (permission `risk.view`), `GET /cbom` (permission `cbom.export`, body = the canonical JSON bytes of the CBOM, so that `SHA-256(body)` equals the hash written to the audit event), `GET /cbom/download` (same bytes as a file `pqdx-cbom-<scope>-<date>.json`). Each CBOM export appends `cbom.exported` with the SHA-256 of the exported JSON, the scope and both QES values; because A9 seals the audit log, the hash of every exported CBOM becomes time-stamped, tamper-evident evidence.
4. **Risk-model management**: `GET /risk/models`, `GET /risk/models/active`, `POST /risk/models` (permission `risk.manage`, platform administrator): body = the full model without `version`; the service validates with `validate_model` (`422 RISK_MODEL_INVALID`), assigns `version = max + 1`, signs and inserts, appends `risk.model_created`. A new version affects only **future** assessments; documents already sent are re-scored by the exposure report using the model active at the time of the report.
5. **Fixing exposure**: the Crypto Inventory page lists exposed documents and links to the Migration Wizard (A4) with those documents preselected and the recommended target profile; the *Re-encrypt* mode is preselected for documents whose classical wrap may have been captured.
6. **Alerts:** a daily check (`status_list_worker`, shared schedule) raises `EXPOSURE_HIGH` (`warning`) for an institution whose `qes_high` is at least 40 and has changed band since the last alert.
7. **Benchmark relation:** the advisor and the Deployment Index read the same `benchmark_results` rows; running a new benchmark immediately changes the `metrics_source` of later assessments to `benchmark`.

**Edge cases & errors.** Unknown document type or `shelf_life_years` outside 1–100 → `422 VALIDATION_ERROR`. An explicitly chosen non-compliant profile → `409 RISK_POLICY_VIOLATION`. Emergency mode (A1) intersects with the Mosca candidates: a tier-1 document during emergency mode can only use `CROSS_DUAL`; if that profile is unavailable the document is blocked with `RISK_NO_COMPLIANT_PROFILE` and the UI explains why. Documents without a `risk_assessments` row (legacy or demo-seeded) use the model defaults for their document type in the exposure report. A model whose numbers make every document tier 0 is valid but the UI shows a banner "Your assumptions classify every document as not at risk". `qes_*` values are integers; an institution without documents shows `0` and the empty state.

**UI/UX**

1. *Risk Advisor panel* (step 2 of the New Document wizard, C5): a **Retention** slider (from the model default of the document type up to 100 years; it cannot go below the default) pre-set to that default with the caption "How long must this stay confidential?", an **Urgency** toggle (*Normal / Urgent*), and a live **Mosca gauge** — a horizontal timeline bar where X (blue) and Y (amber) are stacked and compared with the vertical marker Z; the bar turns green when `X + Y <= Z` and red otherwise, with the words "Not at risk" / "At risk — tier {n}" (colour is never the only signal). Under the gauge the profile cards show a **Recommended by risk engine** badge; blocked cards are disabled with the reason chip (for example "Blocked: classical-only is unsafe for 30 years"); the accordion **Why this profile?** lists the rationale sentences and a score table (security, maturity, size, latency, total) with the weights used and the `metrics_source` chip (*measured* / *typical values*).
2. *Mosca Lab* (`/advanced/risk`): three sliders X, Y, Z and a document-type selector with live gauge, tier badge, candidate list and the recommended profile — the classroom explanation of the inequality; the platform administrator additionally sees **Risk model** (form with all assumptions, a table of versions with signature ✓, a **Publish new version** button with a diff against the active version).
3. *Crypto Inventory & Exposure* (`/advanced/cbom`): an **Exposure gauge** (semicircle, 0–100) showing the range "`qes_low` – `qes_high`" with the band colour and the sentence "Migration protects future copies, not copies already captured"; summary cards (documents by protection: post-quantum / hybrid / classical; migrated; keys expiring in 90 days); a donut by profile; a table of **Top exposed documents** (type, profile chip, shelf life, years of secrecy left, exposure bar, **Migrate** button → A4); tabs *Algorithms* (name, primitive, NIST level, quantum-safe ✓/✗), *Keys* and *Packages* mirroring the CBOM; buttons **Download CBOM (JSON)**, **Copy SHA-256**; footer note "Vocabulary borrowed from CycloneDX 1.6; not a schema-valid CycloneDX file".
4. Dashboard posture strip gets a **Quantum exposure** chip (band colour + `low–high`); Key Directory rows show a small ⚠ for classical-only keys when the institution has tier-1/2 documents.

*Talking point:* "The platform asks one question — how long must this document stay secret? — compares the answer with the quantum threat horizon, and refuses to send a thirty-year medical record under protection that will not last."

#### A11 — Adversarial package fuzzer and multi-criteria Deployment Index ("Assurance Lab")

**Why this feature was added.** C12 runs a fixed list of hand-written attack tests (`SEC-xx`). A fixed list shows that the attacks its author thought of are rejected, but not that the verifier has no *other* weakness; and the benchmark of C11 produces many numbers without telling an administrator **which profile to deploy**. A11 adds two complementary tools: (1) a **mutation fuzzer** that attacks real packages produced by the platform with a catalogue of 22 systematic mutation operators plus seeded random bit flips, and reports a compliance matrix *operator × profile* with a reproducible, hashable report; (2) a **Deployment Index** that turns measured benchmark data into a ranked, explainable recommendation under several weighting presets. The fuzzer already paid for itself during specification: its design exposed that the reference base64url/hex decoders accepted malformed encodings (padding, whitespace, non-zero trailing bits, upper-case hex), so `canonical.py` (5.0.3) was hardened and the rule "protocol data MUST be decoded with `b64u_decode` / `hex_decode`" was added to section 7. This feature was **not** one of the eight agreed advanced features; it was added at the user's request after the omission was pointed out (source: Gemini chat, contribution 4 "Adversarial Package Fuzzer + Multi-Criteria Deployment Index"). The Gemini idea "composite binding / zero-re-encryption migration" is **not** repeated here: it is already delivered by A4 and A1 (AD-24).

**User story & goal.** As the platform administrator (or an examiner) I press one button and see a matrix showing that every systematic mutation of a package — flipped bits, swapped chunks, stripped signatures, downgraded profiles, substituted keys, replays, truncations, malformed encodings, tampered offline bundles — is rejected (or, for a stale revocation list, accepted only with a warning), for every profile; I can export a report whose hash is audit-logged. As an administrator choosing a deployment profile I see a ranked list with the reasoning, for my machine and for the cloud mode, under a preset that matches my use case.

**Reference code** (`backend/pqdx_core/fuzz_core.py`, verified reference code — copy unchanged; tests in section 8.1). It contains the operator catalogue, deterministic mutation helpers, the verdict logic and the matrix. The structure-aware mutators that parse a package live in `app/services/fuzz_service.py` and are specified below, operator by operator:

```python
"""backend/pqdx_core/fuzz_core.py - operator catalogue, deterministic mutation helpers, verdict logic and compliance matrix
for the adversarial package fuzzer (feature A11). Pure functions. Structure-aware mutators (which parse a package) live in
app/services/fuzz_service.py and are specified operator by operator in section A11."""
import hashlib
import random
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from .canonical import canonical_json

# Operator catalogue. `expect`: "reject" (the mutant MUST be rejected) or "warn" (MUST be accepted only with an explicit warning).
# `checks`: any ONE of these failing (or warning) counts as "as expected"; `errors`: error codes that count as rejected.
OPERATORS: Tuple[Dict[str, Any], ...] = (
    {"id": "FZ-01", "layer": "payload",   "title": "Flip one bit inside a chunk ciphertext",                    "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-02", "layer": "payload",   "title": "Flip one bit inside a chunk authentication tag",            "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-03", "layer": "payload",   "title": "Corrupt a chunk length prefix",                             "expect": "reject", "checks": ["CHK-01", "CHK-07"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-04", "layer": "payload",   "title": "Swap two chunks (reordering)",                              "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-05", "layer": "payload",   "title": "Drop the final chunk (truncation at a record boundary)",    "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-06", "layer": "payload",   "title": "Duplicate a chunk (insertion)",                             "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-07", "layer": "manifest",  "title": "Alter a manifest field (size, hash or title) without re-signing", "expect": "reject", "checks": ["CHK-08"], "errors": []},
    {"id": "FZ-08", "layer": "manifest",  "title": "Change nonce prefix or chunk parameters in the manifest",   "expect": "reject", "checks": ["CHK-08", "CHK-07"], "errors": []},
    {"id": "FZ-09", "layer": "signature", "title": "Strip one signature component",                             "expect": "reject", "checks": ["CHK-08"], "errors": []},
    {"id": "FZ-10", "layer": "signature", "title": "Profile downgrade: relabel the package as CLASSICAL and strip the post-quantum half", "expect": "reject", "checks": ["CHK-04", "CHK-08"], "errors": []},
    {"id": "FZ-11", "layer": "signature", "title": "Cross-institution key substitution (another institution's key id and signature)", "expect": "reject", "checks": ["CHK-05", "CHK-08"], "errors": []},
    {"id": "FZ-12", "layer": "wrap",      "title": "Substitute another recipient's key wrap",                   "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-13", "layer": "wrap",      "title": "Flip one bit inside a KEM ciphertext",                      "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-14", "layer": "wrap",      "title": "Flip one bit in the wrapped key or its nonce",              "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-15", "layer": "policy",    "title": "Roll the policy version back",                              "expect": "reject", "checks": ["CHK-04", "CHK-08"], "errors": []},
    {"id": "FZ-16", "layer": "transport", "title": "Submit the identical package twice (replay)",               "expect": "reject", "checks": [], "errors": ["PACKAGE_REPLAY"]},
    {"id": "FZ-17", "layer": "transport", "title": "Truncate the package at 64 evenly spaced offsets and at every header boundary", "expect": "reject", "checks": ["CHK-01"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-18", "layer": "sweep",     "title": "Random single-bit flips over the whole package (seeded)",   "expect": "reject", "checks": ["CHK-01", "CHK-04", "CHK-05", "CHK-07", "CHK-08"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-19", "layer": "encoding",  "title": "Non-canonical encodings: padding, whitespace, trailing bits, upper-case hex", "expect": "reject", "checks": ["CHK-01"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-20", "layer": "bundle",    "title": "Verify an offline bundle after its status list has expired (stale revocation data)", "expect": "warn", "checks": ["OFF-02"], "errors": []},
    {"id": "FZ-21", "layer": "bundle",    "title": "Replace a public key inside the bundle's key entries",      "expect": "reject", "checks": ["OFF-03"], "errors": []},
    {"id": "FZ-22", "layer": "bundle",    "title": "Present a different platform key as trust anchor",          "expect": "reject", "checks": ["OFF-01"], "errors": []},
)

PASS_VERDICTS = ("rejected_as_expected", "warned_as_expected")
# Severity order, worst first. `rejected_other_reason` is secure but does not match the specification and needs review.
VERDICT_ORDER = ("crashed", "accepted", "accepted_silently", "rejected_other_reason", "rejected_as_expected", "warned_as_expected")
FAIL_VERDICTS = ("crashed", "accepted", "accepted_silently")


def _rng(seed: int, label: str) -> random.Random:
    return random.Random(int.from_bytes(hashlib.sha256(f"{seed}|{label}".encode()).digest()[:8], "big"))


def bitflip_positions(seed: int, label: str, n_bytes: int, count: int) -> List[Tuple[int, int]]:
    """`count` DISTINCT (byte_offset, bit) positions, sorted; identical for identical (seed, label, n_bytes, count)."""
    if n_bytes <= 0:
        return []
    picks = _rng(seed, label).sample(range(n_bytes * 8), min(count, n_bytes * 8))
    return sorted((p // 8, p % 8) for p in picks)


def flip_bit(data: bytes, offset: int, bit: int) -> bytes:
    if not 0 <= offset < len(data) or not 0 <= bit < 8:
        raise ValueError("bit position out of range")
    out = bytearray(data)
    out[offset] ^= 1 << bit
    return bytes(out)


def truncation_offsets(length: int, parts: int, boundaries: Sequence[int]) -> List[int]:
    """Lengths to truncate to: `parts` evenly spaced lengths in [0, length) plus every boundary (and boundary - 1), sorted, unique."""
    pts = {length * i // parts for i in range(parts)}
    for b in boundaries:
        pts.update({b, max(0, b - 1)})
    return sorted(p for p in pts if 0 <= p < length)


def swap_ranges(data: bytes, a: Tuple[int, int], b: Tuple[int, int]) -> bytes:
    """Swap two non-overlapping [start, end) ranges (a before b)."""
    (a0, a1), (b0, b1) = a, b
    if not 0 <= a0 < a1 <= b0 < b1 <= len(data):
        raise ValueError("ranges must be ordered, non-empty and non-overlapping")
    return data[:a0] + data[b0:b1] + data[a1:b0] + data[a0:a1] + data[b1:]


def classify(expected: Mapping[str, Any], observed: Mapping[str, Any]) -> str:
    """expected: an OPERATORS entry. observed: {"outcome": "accepted"|"rejected", "failed_checks": [...], "warned_checks": [...],
    "error_code": str|None, "exception": str|None}. Returns one of VERDICT_ORDER."""
    if observed.get("exception"):
        return "crashed"
    failed, warned = set(observed.get("failed_checks", [])), set(observed.get("warned_checks", []))
    wanted_checks, wanted_errors = set(expected["checks"]), set(expected["errors"])
    if expected["expect"] == "warn":
        if observed["outcome"] == "rejected":
            return "rejected_other_reason"
        return "warned_as_expected" if warned & wanted_checks else "accepted_silently"
    if observed["outcome"] == "accepted":
        return "accepted"
    if failed & wanted_checks or observed.get("error_code") in wanted_errors:
        return "rejected_as_expected"
    return "rejected_other_reason"


def worst_verdict(verdicts: Sequence[str]) -> str:
    if not verdicts:
        raise ValueError("no verdicts")
    return min(verdicts, key=VERDICT_ORDER.index)


def build_matrix(results: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """results: {"operator_id", "profile_id", "verdict", "mutants": int, "accepted_mutants": int}. One row per executed mutant
    group; several rows with the same (operator, profile) are folded using the worst verdict."""
    cells: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for r in results:
        cell = cells.setdefault(r["operator_id"], {}).setdefault(str(r["profile_id"]), {"verdicts": [], "mutants": 0, "accepted_mutants": 0})
        cell["verdicts"].append(r["verdict"])
        cell["mutants"] += r["mutants"]
        cell["accepted_mutants"] += r["accepted_mutants"]
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    total = passed = failed = nonconforming = mutants = accepted = 0
    for op in sorted(cells):
        out[op] = {}
        for pid in sorted(cells[op], key=int):
            c = cells[op][pid]
            v = worst_verdict(c["verdicts"])
            out[op][pid] = {"verdict": v, "mutants": c["mutants"], "accepted_mutants": c["accepted_mutants"]}
            total += 1
            mutants += c["mutants"]
            accepted += c["accepted_mutants"]
            if v in PASS_VERDICTS:
                passed += 1
            elif v in FAIL_VERDICTS:
                failed += 1
            else:
                nonconforming += 1
    return {"operators": sorted(out), "cells": out,
            "summary": {"total_cells": total, "pass_cells": passed, "fail_cells": failed, "nonconforming_cells": nonconforming,
                        "mutants_total": mutants, "mutants_accepted": accepted,
                        "compliance_permille": 0 if total == 0 else passed * 1000 // total}}


def report_hash_hex(report: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical JSON of the report WITHOUT its own `report_sha256_hex` member."""
    body = {k: v for k, v in report.items() if k != "report_sha256_hex"}
    return hashlib.sha256(canonical_json(body)).hexdigest()
```

**Fuzzer design.**

1. **Sandbox and mode.** Exactly like C12: two temporary institutions, a temporary keystore and an in-memory SQLite database; the real database, keystore and storage are never touched, and — like C12 — it needs no `DEMO_MODE` because it never touches real data; access needs the permission `securitytest.run` (AD-25). The fuzzer runs in **cryptographic mode**: for every mutant the harness also rewrites the sandbox rows an attacker with database access could rewrite (`documents.manifest_json`, `payload_sha256_hex`, package size). Without this, CHK-01 (stored-hash comparison) would reject almost every mutant for a trivial reason and the cryptographic layers — AEAD tags, signatures, key directory, policy — would never be tested individually. The report states this mode.
2. **Subject package.** For every profile enabled by the build, the harness creates one package of a synthetic 3,000-byte document with `chunk_size=1024` (three chunks) for the recipient institution, and one offline bundle (E3). One additional package with a second recipient is created for FZ-12.
3. **Verification oracle.** Each mutant is passed to the production `VerificationService.verify` (and, for bundle operators, to the production offline verifier library). The observed result is `{outcome, failed_checks, warned_checks, error_code, exception}`; `classify` (reference code) compares it with the operator's `expect`/`checks`/`errors`.
4. **Verdicts.** `rejected_as_expected` and `warned_as_expected` pass. `rejected_other_reason` means "secure but nonconforming": the mutant was rejected but not by the check the specification names (it is listed as a **finding**, does not fail the run, and shows as amber). `accepted`, `accepted_silently` (a stale-data operator accepted without the required warning) and `crashed` (an unhandled exception) are failures (red) and set `fuzz_runs.failures > 0`.
5. **Determinism.** All randomness comes from `bitflip_positions(seed, label, n_bytes, count)`; the report stores the `seed` (default `FUZZ_DEFAULT_SEED`, an integer, or one chosen by the user), so any red cell can be reproduced exactly with `POST /assurance/fuzz/run` using the same seed and operator.
6. **Time and size limits.** `FUZZ_RANDOM_MUTANTS` (default 200, maximum 2,000) mutants per profile for FZ-18; `FUZZ_MAX_SECONDS` (default 120) is a wall-clock budget — when it is exceeded the run stops at the current mutant, the remaining mutants are counted in `report.skipped_mutants`, and the report carries `truncated=true` (the compliance figure then covers only executed cells, and the UI says so). The `quick` scope (profiles 1, 2 and 3, 20 random mutants, every operator) finishes in a few seconds on the reference laptop; the `full` scope runs all enabled profiles with `FUZZ_RANDOM_MUTANTS`.

**Operators** (identifiers, layers and expectations are in the reference code; this table fixes how each mutant is built). "Re-sign" is never done unless stated: the attacker does **not** hold the sender's private key.

| ID | Mutant construction |
|---|---|
| FZ-01 | Flip one seeded bit inside the ciphertext bytes of each chunk in turn (one mutant per chunk). |
| FZ-02 | Flip one seeded bit inside the last 16 bytes (the GCM tag) of each chunk. |
| FZ-03 | Replace the `u32` length prefix of chunk *k* by `len-1`, `len+1`, `0` and `0xFFFFFFFF` (four mutants per chunk); payload length fields are patched consistently where required to reach the AEAD layer. |
| FZ-04 | Swap chunks 0 and 1 (records swapped as a whole). |
| FZ-05 | Remove the last chunk record and fix `payload_len`/hash rows. |
| FZ-06 | Append a copy of chunk 0 at the end and fix `payload_len`/hash rows. |
| FZ-07 | Change `manifest.size_bytes`, `manifest.sha256_hex` and `manifest.title` in turn (three mutants) in header **and** `documents.manifest_json`, without re-signing. |
| FZ-08 | Change `nonce_prefix_b64u` (one mutant) and `chunk_size` / `chunk_count` (two mutants) in header and database row, without re-signing. |
| FZ-09 | Delete one entry of `signatures[]` (one mutant per component); for hybrid profiles, delete each component in turn. |
| FZ-10 | Set `profile_id` in the fixed header and manifest to 1 (`CLASSICAL`), replace `signatures[]` by the classical component only, update database rows; skipped for profile 1 itself. |
| FZ-11 | Replace `manifest.sender.key_ids` and `signatures[*].key_id` by the keys of the *other* sandbox institution and swap the signature bytes with a signature that institution made over another document. |
| FZ-12 | Replace the recipient's `key_wraps` entry by the second recipient's entry (two-recipient package). |
| FZ-13 | Flip one seeded bit in each `kem_ciphertexts_b64u[i]` after decoding. |
| FZ-14 | Flip one seeded bit in `wrapped_dek` and, in a second mutant, in `wrap_nonce`. |
| FZ-15 | Set `policy_version` in the fixed header and manifest to the previous version (the sandbox seeds two versions: v1 allows only `CLASSICAL`, v2 requires post-quantum profiles) — database row updated, no re-signing. Skipped for profile 1. |
| FZ-16 | Submit the unchanged package a second time through the receive path. |
| FZ-17 | Truncate the package at 64 evenly spaced lengths plus every header boundary and boundary−1 (`truncation_offsets`). |
| FZ-18 | `FUZZ_RANDOM_MUTANTS` single-bit flips at seeded positions over the entire package (`bitflip_positions`); the **cell verdict is `accepted` if even one mutant is accepted** and `accepted_mutants` counts them. A bit flip in a part that is semantically inert (none exists in the format — the header is canonical and every byte is covered by a signature, a hash or the AEAD) MUST also be rejected. |
| FZ-19 | Re-encode header fields in non-canonical but "equivalent" ways: base64url with `=` padding, with a newline, with a changed trailing bit, upper-case hex in `payload_sha256_hex`, a space inside a signature string (one mutant each). |
| FZ-20 | Build a bundle with a status list whose `valid_until` is in the past and run the offline verifier with the current time. Expected: `OFF-02` = `WARN`, overall not a hard failure. |
| FZ-21 | In the bundle, replace one `keys[*].entry.public_key_b64u` by another key's value, leaving the directory signature. |
| FZ-22 | Run the offline verifier with a trust anchor made from a different platform key. |

**Business logic.**

1. `POST /assurance/fuzz/run` (permission `securitytest.run`, rate class `heavy`): body `{scope: "quick"|"full", profile_ids?: [int], operator_ids?: ["FZ-01",…], seed?: int, random_mutants?: int}`. One run at a time (`409 CONFLICT`); returns `202` with the run id; execution is a background task. Appends audit `fuzz.started`.
2. Progress via `GET /assurance/fuzz/runs/{id}` (`{status, done_cells, total_cells, current_label}`), live cells via `GET /assurance/fuzz/runs/{id}/cells?after=` (polling every 1.5 s). While a run is `RUNNING` its cells are held **in memory** by `FuzzService` (a list; `after` is the index of the last cell already received); once `COMPLETED` the same endpoint reads them from `report_json`.
3. On completion the service builds `matrix = build_matrix(results)` and the report `{v:1, run_id, scope, seed, mode:"cryptographic", started_at, finished_at, duration_ms, truncated, skipped_mutants, profiles, environment:{python, liboqs_version, build_commit}, matrix, findings:[…≤200…], limits:[…], report_sha256_hex}` (all numbers are integers; durations in milliseconds); `report_sha256_hex = report_hash_hex(report)`. The service stores it in `fuzz_runs` and appends `fuzz.completed` with `{run_id, report_sha256_hex, compliance_permille, failures, nonconforming, truncated}`; because A9 seals the audit log the hash becomes tamper-evident evidence. A `failures > 0` result raises the `warning` alert `FUZZ_FAILURE`.
4. `GET /assurance/fuzz/runs`, `GET /assurance/fuzz/runs/{id}` (including `report_json`), `GET /assurance/fuzz/runs/{id}/report` (file download `pqdx-fuzz-<id>.json`), `GET /assurance/fuzz/operators` (the catalogue with descriptions and the construction table above).
5. **CLI:** `pqdx-verify fuzz-report <report.json>` recomputes `report_hash_hex`, re-folds the matrix from the `cells` and checks the stored `compliance_permille`; exit 0 = consistent, 1 = inconsistent, 2 = unreadable. This proves the report file was not edited after the run; it does not prove that the run itself was honest (stated in the UI).
6. **Honest limits** (printed in the report's `limits` and shown on the page): the fuzzer is **not coverage-guided**; mutations are systematic and seeded, not exhaustive; "all rejected" shows that these mutants were rejected, **not** that no flaw exists; operators on the offline bundle test the verifier, not the transport; hardware faults and side-channel leakage are out of scope.

**Deployment Index.**

1. **Inputs.** For each candidate profile (every profile enabled by the build, **not** filtered by the active policy, so the page can show "blocked by policy"): `security` and `maturity` from the static tables of `scoring.py`; `size` = the measured `overhead_bytes` mean at 102,400 bytes from a chosen `COMPLETED` benchmark run; `latency` = the measured `e2e_total` median at 102,400 bytes, in microseconds (ms × 1000, rounded). The run must contain **all** candidates for both metrics; otherwise the index falls back to the static values for **every** candidate and reports `source: "static"` (mixing sources is forbidden). A run with `storage_mode='cloud'` forms the *cloud* context and is never mixed with *local* numbers.
2. **Scoring.** `scoring.score_profiles` with a preset (`balanced` 35/15/25/25, `standard` 25/15/30/30, `archival` 55/20/15/10, `bulk` 20/10/30/40, `cost_first` 20/10/35/35 — security/maturity/size/latency) or custom integer weights summing to 100 (`weights` query parameter `security:35,maturity:15,size:25,latency:25`); integer scores 0–1000; size and latency are **log-scale** min-max normalised (a single slow outlier such as SLH-DSA no longer flattens every other difference). The result also contains `pareto_front` (profiles not dominated on security, size and latency) so the page can say "this profile is on the Pareto front".
3. **Not a candidate:** "chunked encryption". Every package is already chunked (E4); the chunk size is a parameter of every profile, not a separate deployment choice, and its trade-off is shown in the existing chunking benchmark (AD-26).
4. `GET /assurance/index?run_id=&context=local|cloud&preset=&weights=` (permission `benchmark.view`): without `run_id` the latest `COMPLETED` run of the context is used (static values when none exists). Returns `{source, run_id|null, context, preset, weights, size_bytes: 102400, ranking:[{rank, profile_id, profile_name, score, norm, metrics, on_pareto, policy_status:"allowed"|"blocked", metric_source}], pareto_front, notes[]}`.
5. **Explainability.** `notes[]` states in plain words: the top profile and its margin over the second, which criterion dominates its score, and — when the top profile differs between two presets — "recommendation changes with the preset". The page never shows the index as a "quality" number of a profile in isolation; it is always "under preset X, with this machine's measurements".
6. **Honest limits:** the index is a **decision aid**, not a security proof; security and maturity points are editable assumptions in a static table (HQC is a draft standard, AD-06), not measurements; static fallback numbers (for example SLH-DSA and HQC costs) are order-of-magnitude figures taken from published parameter sizes and must be replaced by measured values before they are quoted.

**Edge cases & errors.** A profile unavailable in the build is absent from the matrix (not "passed"). An operator that cannot apply to a profile (FZ-10 and FZ-15 for profile 1) produces **no cell** in the matrix (the UI draws a grey **–** tile) and is therefore not counted in the compliance denominator. If liboqs is missing the run fails at start with `409 PROFILE_NOT_AVAILABLE`. A server restart during a run marks it `FAILED` with `interrupted by restart`. A mutant that makes the verifier exceed 20 s is recorded as `crashed` with exception `Timeout`. The fuzzer never writes outside its temporary directory and deletes it at the end. Report size is bounded (findings ≤ 200, mutant details only for non-passing cells).

**UI/UX — Assurance Lab** (`/advanced/assurance`, tabs; the fuzzer tab is shown to roles with `securitytest.run`):

1. *Fuzzer*: a **Scope** switch (*Quick · 3 profiles* / *Full · all profiles*), a seed field with a "random seed" dice button, optional operator multi-select, **Start fuzzing**, and a live progress card ("FZ-07 on HYBRID — 120 of 154 cells"). The centrepiece is the **Compliance matrix**: rows = operators (with layer icon and one-line title), columns = profiles; each cell is a small coloured tile with an icon *and* a letter (**✓** green rejected as expected, **!** blue warned as expected, **~** amber secure but nonconforming, **✗** red accepted / accepted silently, **💥** red crashed, **–** grey not applicable) so colour is never the only signal; tiles appear live as the run proceeds. A donut shows the compliance percentage (`compliance_permille / 10`, one decimal) beside the counts of mutants executed and accepted. Clicking a cell opens a **Mutant inspector** drawer: operator description, what was changed (a byte-level hex diff of the first 64 differing bytes with the changed byte highlighted), the observed outcome, the failing check, and **Copy reproduction command** (`seed`, `operator_id`, `profile_id`). The *Findings* list names all amber and red cells with a suggested fix location. Footer: the report SHA-256, **Download report**, the limits text, and the sentence "All rejected means these mutants were rejected — not that no flaw exists."
2. *Deployment Index*: a **Preset** selector with a one-line explanation per preset (e.g. "Archival: security counts 55 %"), four weight sliders that switch the preset to *Custom* and keep the total at 100, a **Local / Cloud** toggle, a **source chip** (*Measured on this machine, run #n* or *Typical values — run a benchmark*), and the ranked **profile cards** (rank, name, score bar 0–1000, a small radar of the four normalised criteria, *Pareto front* badge, *Blocked by policy* chip). A scatter plot (size on x, latency on y, bubble = security, log axes) marks the Pareto front. Changing the preset re-ranks the cards with an animated reorder; the sentence under the list says why the winner won. A **Compare presets** button shows a table: preset → top profile.
3. *Run history*: previous fuzz runs and benchmark-based index snapshots with date, scope, seed, compliance and hash, and **Compare** between two fuzz runs (cells that changed).
4. The **Security Tests** page (C12) gets a link "Go deeper: fuzz the verifier"; the Dashboard posture strip gets a chip "Fuzz: last run {n} % · {age}".

*Talking point:* "Besides our own attack list, a machine attacks the verifier with hundreds of systematic and random mutations of a real package, and shows a table that every one is rejected — for every algorithm profile. Then it tells you which profile to deploy for your situation, and why."

---

### 5.6 Not Implemented (documented decisions)

These two items MUST **not** be implemented by any developer or AI agent. They exist only as documentation (`docs/FUTURE_WORK.md`, a chapter of the final report) and as plain-text references in the UI's *About → Limitations* page (no feature UI).

#### N1 — Custom lattice multi-recipient KEM (mKEM) — not implemented

**What it is.** Published research on multi-recipient key encapsulation shows that when one sender encrypts a key for many recipients, parts of the random values and public-matrix computations in a lattice scheme can be shared, shrinking the total ciphertext and encapsulation time compared with running ML-KEM separately for every recipient. We studied a prototype that modifies the internal polynomial operations of ML-KEM.

**Why it is not implemented**

1. *Not a standardised primitive.* FIPS 203 defines ML-KEM for one recipient. Sharing randomness across recipients changes the construction; its security rests on a separate multi-recipient chosen-ciphertext proof, and the NIST test vectors for ML-KEM cannot validate it. We would have no independent way to check correctness or security.
2. *Cannot be built on liboqs.* liboqs exposes ML-KEM as sealed key generation / encapsulation / decapsulation functions; the internal steps (sampling, the number-theoretic transform, compression, the Fujisaki–Okamoto transform) are not available, so all of them would have to be re-implemented.
3. *High implementation risk.* Small mistakes in modular arithmetic, sampling or the re-encryption check can silently break decryption or leak key material; timing and memory-access side channels are a recognised danger of hand-written lattice code.
4. *Conflicts with project scope.* The abstract states that no new cryptography is invented and that only standardised algorithms from established libraries are used; a custom scheme would also need expert review that is not available.
5. *Limited benefit.* A8 already stores the document once and adds only about 1.15 KB of raw cryptographic data per recipient; a custom scheme would shrink only that per-recipient part.

**Constraints if ever attempted (future work only).** Separate research branch, never in the production path, compared against liboqs and labelled experimental, validated only against its own security argument. **Agent guardrail: do not create any file, class or endpoint for this item.**

#### N2 — Pure-Python FIPS 203 (ML-KEM) reference module — not in the platform

**What it is.** An implementation of ML-KEM written from the public FIPS 203 text in pure Python, checked against official known-answer tests and compared with liboqs, to show understanding of the algorithm. It would be a teaching/comparison tool and would never protect real documents.

**Why it is not part of the platform.** Measured on the project laptop (Intel Core i3-N305, 8 GB RAM) with a third-party pure-Python implementation (`kyber-py`, `dilithium-py`) against liboqs, 10 pure-Python repetitions versus 200 liboqs repetitions: ML-KEM-768 key generation / encapsulation / decapsulation took about **4.6 / 6.1 / 8.2 ms** in pure Python versus about **0.036 / 0.037 / 0.043 ms** in liboqs (**127–190 times slower**); ML-DSA-65 signing took a median of about **55 ms** (95th percentile about **208 ms**) versus about **0.21 ms** (about **257 times slower**); a complete 100 KB transfer took about **117 ms** versus about **1.2 ms**. A module written from scratch would not be faster than an existing tuned pure-Python library. It is also not constant-time (Python integers and branches leak timing), so it must never hold real keys; passing known-answer tests shows functional correctness only, not side-channel resistance; and a hand-written module adds maintenance burden and the risk of silent bugs.

**Decision.** Not built. If it is ever included, it would be an optional benchmark-only backend named `reference`, disabled in every production policy and never used for stored documents, with a *Backend Comparison* panel on the Benchmark page under a permanent banner "Educational only — not for real documents". **Agent guardrail: do not implement, and never import `kyber_py`/`dilithium_py` from `app/` or `pqdx_core/`** (they are permitted only inside `scripts/pqdx_benchmark.py`, the standalone smoke-test tool).

---

## 6. API Contracts & Integrations

### 6.1 Conventions

- **Base path** `/api/v1`. JSON request/response bodies (`Content-Type: application/json`) except multipart uploads and file downloads. All field names are `snake_case`. Unknown request fields are rejected (`extra="forbid"`).
- **Authentication**: `Authorization: Bearer <access_token>` on every route except those marked *public*. Cookie-authenticated routes (`/auth/refresh`, `/auth/logout`) additionally require the header `X-Requested-With: pqdx`.
- **Standard responses.** Every route can return these; they are **not repeated** in the endpoint tables:

| Status | Code(s) | When |
|---|---|---|
| 400 | `BAD_REQUEST` | Unparseable body |
| 401 | `UNAUTHENTICATED` | Missing/invalid/expired token (not on public routes) |
| 403 | `FORBIDDEN`, `FORBIDDEN_CROSS_INSTITUTION`, `INSTITUTION_NOT_APPROVED` | Permission / ownership / institution status |
| 422 | `VALIDATION_ERROR` | Schema or value validation |
| 429 | `RATE_LIMITED` | Rate limit, with `Retry-After` |
| 500 | `INTERNAL_ERROR` | Unhandled error |

  The endpoint tables list **only route-specific** codes (404, 409, 413, 415, 423, 503 and specific 4xx). "404" always means `NOT_FOUND`, "409" lists the exact code. Every endpoint's **Permission** column is enforced by `require(permission)`.
- **Success statuses**: `200` read/update, `201` create, `202` accepted background job, `204` no content.
- **Lists** follow 5.0.1 (`limit`, `offset`, `sort`) and return `Page[T]`.
- **Headers returned on every response**: `X-Request-Id`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` (all API responses), `Referrer-Policy: no-referrer`.
- **Timestamps** are ISO-8601 strings per AD-12; **ids** are UUID strings; hex/base64url as in AD-13.

### 6.2 Schemas (Pydantic v2, `backend/app/schemas/`)

All models inherit `class Base(BaseModel): model_config = ConfigDict(extra="forbid")`. `T | None` means optional with default `None`.

```python
# ---------- common ----------
class Page(Base, Generic[T]):  items: list[T]; total: int; limit: int; offset: int
class Message(Base):           message: str
class InstitutionRef(Base):    id: str; slug: str; name: str
class ProfileRef(Base):        id: int; name: str

# ---------- auth / users ----------
class RegisterInstitutionRequest(Base):
    name: str                         # 3..120
    slug: str | None                  # ^[a-z0-9-]{3,40}$ ; derived if omitted
    institution_type: Literal["college","university","hospital","government","other"]
    contact_email: EmailStr
    admin_display_name: str           # 2..80
    admin_email: EmailStr
    admin_password: str               # PASSWORD_MIN_LENGTH.. 128
class InstitutionRegisteredOut(Base):  institution_id: str; slug: str; status: Literal["pending"]
class LoginRequest(Base):              email: EmailStr; password: str
class UserOut(Base):
    id: str; institution: InstitutionRef; institution_status: str; email: str; display_name: str
    role: Literal["platform_admin","inst_admin","officer","staff","auditor"]
    officer_role: str | None; is_active: bool; last_login_at: str | None; permissions: list[str]
class TokenResponse(Base):
    access_token: str; token_type: Literal["bearer"]; expires_in: int; user: UserOut; pwd_change_required: bool
class ChangePasswordRequest(Base):     current_password: str; new_password: str
class UserCreateRequest(Base):
    institution_id: str | None        # platform_admin only; defaults to caller's institution
    email: EmailStr; display_name: str; password: str
    role: Literal["inst_admin","officer","staff","auditor"]; officer_role: str | None
class UserPatchRequest(Base):
    display_name: str | None; role: Literal["inst_admin","officer","staff","auditor"] | None
    officer_role: str | None; is_active: bool | None

# ---------- institutions ----------
class InstitutionOut(Base):
    id: str; slug: str; name: str; institution_type: str; contact_email: str; officer_roles: list[str]
    status: Literal["pending","approved","rejected","suspended"]; review_note: str | None
    created_at: str; reviewed_at: str | None; key_summary: dict[str, int]   # {"active_keys":n,"standby_keys":n}
class InstitutionDirectoryItem(Base):  id: str; slug: str; name: str; institution_type: str; usable_kem: bool; usable_sig: bool
class ReviewRequest(Base):             note: str | None                       # required (3..500) for reject and suspend
class InstitutionMePatch(Base):        officer_roles: list[str] | None; contact_email: EmailStr | None
class SendPermissionItem(Base):        sender_institution_id: str; recipient_institution_id: str; allowed: bool
class SendPermissionsPut(Base):        items: list[SendPermissionItem]          # 1..400

# ---------- keys / directory ----------
class RevocationOut(Base):             reason: str; note: str | None; effective_at: str; revoked_at: str
class KeyOut(Base):
    id: str; institution: InstitutionRef; owner_user_id: str | None; purpose: str; algorithm: str; family: str
    public_key_b64u: str; fingerprint_hex: str; fingerprint_grouped: str
    status: Literal["active","retired","revoked","expired"]; is_standby: bool
    valid_from: str; valid_until: str; created_at: str; retired_at: str | None; supersedes_key_id: str | None
    directory_signature_valid: bool; tlog_leaf_index: int | None; revocation: RevocationOut | None
    unlocked_until: str | None        # only for the caller's own keys
class GenerateKeyRequest(Base):
    purpose: Literal["kem","sig","officer_sig"]; algorithm: str
    passphrase: str                   # 12..128
    valid_days: int | None            # 1..1825
    is_standby: bool = False
class RotateKeyRequest(Base):          passphrase: str; valid_days: int | None
class RevokeKeyRequest(Base):
    reason: Literal["key_compromise","superseded","affiliation_changed","cessation_of_operation","other"]
    note: str | None; effective_at: str | None
class UnlockRequest(Base):             key_ids: list[str]; passphrase: str      # 1..20 ids
class UnlockedKey(Base):               key_id: str; expires_at: str | None
class UnlockOut(Base):                 unlocked: list[UnlockedKey]
class CoverageGap(Base):               purpose: str; algorithm: str
class CoverageItem(Base):              profile: ProfileRef; ready: bool; missing: list[CoverageGap]
class VerifyEntryOut(Base):            key_id: str; directory_signature_valid: bool; within_validity: bool; not_revoked: bool; tlog_included: bool | None
class RotatePlatformKeyRequest(Base):  purpose: Literal["admin_sig","tlog_sig","archive_sig","witness_sig"]
class TrustAnchorOut(Base):            format: Literal["pqdx-trust-anchor/1"]; algorithm: str; key_id: str; public_key_b64u: str; fingerprint_hex: str
class StatusListOut(Base):             list: dict; signature_b64u: str; signing_key_id: str; issued_at: str; valid_until: str

# ---------- policy ----------
class ProfileSizes(Base):              kem_public_key: int; kem_ciphertext: int; sig_public_key: int; signature: int; estimated_overhead_bytes: int
class ProfileOut(Base):
    id: int; name: str; rank: int; kem: list[str]; sig: list[str]; category: str
    enabled: bool; disabled_reason: str | None; allowed_by_policy: bool; sizes: ProfileSizes | None
class PolicyOut(Base):
    version: int; effective_from: str; allowed_profile_ids: list[int]; default_profile_id: int; min_rank: int
    emergency_mode: bool; lowered_min_rank: bool; reason: str; created_by: str; signature_valid: bool
class PolicyCreateRequest(Base):
    allowed_profile_ids: list[int]; default_profile_id: int; min_rank: int; reason: str
    allow_lowering: bool = False; confirm_text: str | None
class EmergencyActivateRequest(Base):  profile: Literal[4,5] = 4; confirm_text: str; acknowledge_missing: bool = False
class EmergencyLiftRequest(Base):      confirm_text: str
class ReadinessItem(Base):
    institution: InstitutionRef; kem_standby: bool; sig_standby: bool; officers_missing: list[str]
    ready_profile_4: bool; ready_profile_5: bool

# ---------- documents ----------
class ApprovalSummary(Base):           policy_id: str; threshold_t: int; allowed_roles: list[str]; signed_roles: list[str]; pending: int; rejected: int
class ReceiptSummary(Base):            verdict: Literal["verified","rejected","failed"]; signed_at: str; signature_valid: bool
class RecipientOut(Base):
    institution: InstitutionRef; status: str; delivered_at: str; accepted_at: str | None; rejected_at: str | None
    reject_reason: str | None; verified_at: str | None; last_downloaded_at: str | None; receipt: ReceiptSummary | None
class DocumentListItem(Base):
    id: str; title: str; document_type: str; kind: Literal["file","record"]; status: str; counterparty: InstitutionRef | None
    profile: ProfileRef | None; recipient_status: str | None; size_bytes: int; created_at: str; sent_at: str | None
    approvals: dict | None; receipt_state: Literal["none","signed","rejected"]
class DocumentOut(Base):
    id: str; kind: str; title: str; document_type: str; original_filename: str; mime_type: str; size_bytes: int; sha256_hex: str
    status: str; sender: InstitutionRef; profile: ProfileRef | None; policy_version: int | None
    created_at: str; prepared_at: str | None; sent_at: str | None; revoked_at: str | None; revoke_reason: str | None
    package_size_bytes: int | None; chunk_size: int | None; chunk_count: int | None
    recipients: list[RecipientOut]; approval: ApprovalSummary | None; batch: dict | None
    has_evidence: bool; seal_status: str; my_role: Literal["sender","recipient","observer"]; draft_available: bool
class PrepareRequest(Base):            recipient_institution_ids: list[str]; profile_id: int | None; shelf_life_years: int | None; urgency: Literal["normal","urgent"] = "normal"     # 1..20 ids; shelf_life_years 1..100 (A10)
class SizePreview(Base):               payload_bytes: int; header_bytes: int; package_bytes: int; overhead_bytes: int; per_recipient_wrap_bytes: int
class PrepareOut(Base):                document: DocumentOut; manifest_hash_hex: str; size_preview: SizePreview; approval_required: bool; reasons: list[str]; risk: "RiskAssessmentOut"
class SendOut(Base):                   document_id: str; sent_at: str; recipients: list[str]; package_bytes: int; overhead_bytes: int; timings_ms: dict[str, float]
class RejectRequest(Base):             reason: str                                                       # 3..500
class RevokeDocumentRequest(Base):     reason: Literal["sender_withdrawn","error","other"]; note: str | None; confirm_text: str   # must equal "REVOKE"
class CheckOut(Base):                  id: str; name: str; status: Literal["pass","fail","warn","skipped","not_applicable"]; detail: str
class VerifyOut(Base):                 verification_id: str; overall: Literal["verified","failed"]; performed_at: str; duration_ms: float; summary: str; checks: list[CheckOut]; report: dict
class VerificationListItem(Base):      id: str; performed_at: str; overall: str; duration_ms: float
class TimelineEvent(Base):             at: str; event_type: str; actor: str | None; detail: str
class AddRecipientsRequest(Base):      recipient_institution_ids: list[str]                              # 1..19
class RemoveRecipientRequest(Base):    confirm_text: str                                                  # "REMOVE"

# ---------- approvals / receipts ----------
class ApprovalPolicyCreate(Base):      document_type: str; threshold_t: int; allowed_roles: list[str]
class ApprovalPolicyOut(Base):         id: str; institution_id: str; document_type: str; threshold_t: int; allowed_roles: list[str]; version: int; is_active: bool; created_at: str; signature_valid: bool
class ApprovalRequestIn(Base):         officer_user_ids: list[str]
class ApprovalOut(Base):               id: str; document_id: str; officer_user_id: str; officer_name: str; officer_role: str; status: Literal["PENDING","SIGNED","REJECTED"]; reject_reason: str | None; requested_at: str; decided_at: str | None
class ApprovalDecisionRejectIn(Base):  reason: str
class MyApprovalOut(Base):             approval: ApprovalOut; document: DocumentListItem; manifest_summary: dict
class ReceiptCreateRequest(Base):      verdict: Literal["verified","rejected","failed"]
class ReceiptOut(Base):                id: str; document_id: str; recipient: InstitutionRef; verdict: str; signed_at: str; signature_valid: bool; platform_attested_download_at: str | None; receipt: dict

# ---------- archive / bundles / migration / batch / records ----------
class SealOut(Base):                   seq: int; sealed_at: str; algorithm: str; key_id: str; key_valid_until: str; seal_hash_hex: str; valid: bool
class ArchiveOut(Base):
    status: Literal["unavailable","unsealed","valid","renewal_due","chain_broken"]
    evidence: dict | None; seals: list[SealOut]; checks: list[CheckOut]; days_to_key_expiry: int | None; can_seal: bool; cannot_seal_reason: str | None
class ArchiveSummaryOut(Base):         counts: dict[str, int]; items: list[DocumentListItem]
class BundleOut(Base):                 id: str; document_id: str; file_name: str; bundle_sha256_hex: str; status_list_issued_at: str; size_bytes: int; cli_command: str; created_at: str
class MigrationPreviewRequest(Base):   document_ids: list[str]; target_profile_id: int; mode: Literal["rewrap","reencrypt"]     # 1..50 ids
class MigrationPreviewItem(Base):      document_id: str; title: str; size_bytes: int; current_profile: ProfileRef; old_wrap: dict; new_wrap_preview: dict; warnings: list[str]; migratable: bool; reason: str | None
class MigrationRunRequest(MigrationPreviewRequest): pass
class MigrationItemOut(Base):          document_id: str; status: str; error_code: str | None; elapsed_ms: float | None; bytes_processed: int | None
class MigrationOut(Base):              id: str; mode: str; target_profile: ProfileRef; status: str; started_at: str; finished_at: str | None; document_count: int; total_ms: float | None; items: list[MigrationItemOut]
class BatchOut(Base):                  id: str; status: str; leaf_count: int; merkle_root_hex: str | None; profile: ProfileRef; policy_version: int; created_at: str; signing_ms: float | None; naive_estimate_ms: float | None; done: int; total: int; documents: list[dict]
class BatchProofOut(Base):             document_id: str; batch_id: str; leaf_index: int; leaf_count: int; salt_b64u: str; path_hex: list[str]; proof_bytes: int; root_hex: str
class RecordField(Base):               name: str; value: str | int | bool | None
class RecordIssueRequest(Base):        title: str; document_type: str; schema_id: str; recipient_institution_id: str; profile_id: int | None; shelf_life_years: int | None; fields: list[RecordField]; pad_to: int | None
class DisclosurePreviewRequest(Base):  reveal_positions: list[int]
class DisclosureFieldView(Base):       position: int; name: str | None; value: str | int | bool | None; revealed: bool
class DisclosurePreviewOut(Base):      fields: list[DisclosureFieldView]; hidden_count: int
class DisclosureExportRequest(Base):   reveal_positions: list[int]; verifier_name: str | None; sign_context: bool = False

# ---------- transparency ----------
class SthOut(Base):                    tree_size: int; root_hash_hex: str; timestamp: str; signature_b64u: str; signing_key_id: str; witness_signature_b64u: str | None; witness_key_id: str | None; signature_valid: bool
class TlogEntryOut(Base):              seq: int; event_type: str; institution_id: str; key_id: str; event: dict; leaf_hash_hex: str; created_at: str
class InclusionProofOut(Base):         leaf_index: int; tree_size: int; root_hash_hex: str; path_hex: list[str]; entry: dict
class ConsistencyProofOut(Base):       first: int; second: int; first_root_hex: str; second_root_hex: str; path_hex: list[str]
class MonitorResult(Base):
    ok: bool; kind: str | None; head_before: dict | None; head_after: dict | None
    inclusion: list[dict]; consistency: dict; gossip: dict; checked_at: str; warnings: list[str]
class PostHeadRequest(Base):           tree_size: int; root_hash_hex: str; sth_timestamp: str; sth_signature_b64u: str
class AttackSimRequest(Base):          mode: Literal["key_swap","rewrite_history","split_view"]; target_key_id: str | None

# ---------- audit / benchmarks / tests / misc ----------
class AuditEntryOut(Base):             seq: int; ts: str; actor_user_id: str | None; actor_institution_id: str | None; event_type: str; entity_type: str | None; entity_id: str | None; payload: dict; prev_hash_hex: str; entry_hash_hex: str
class AuditVerifyOut(Base):            ok: bool; checked: int; first_bad_seq: int | None; reason: str | None; duration_ms: float
class BenchmarkRunRequest(Base):
    profile_ids: list[int] | None; sizes: list[int] | None; runs: int | None; warmup: int | None; micro_iterations: int | None
    storage_mode: Literal["local","cloud"] = "local"; include_merkle: bool = True; include_migration: bool = True; include_chunking: bool = True; include_audit: bool = True
class BenchmarkRunOut(Base):           id: str; status: str; started_at: str; finished_at: str | None; storage_mode: str; system: dict; settings: dict; progress: dict | None; error_message: str | None
class BenchmarkResultOut(Base):        profile_id: int; category: str; metric: str; size_bytes: int | None; unit: str; n: int; min: float | None; median: float | None; mean: float | None; p95: float | None; max: float | None; stdev: float | None
class SecurityTestRunRequest(Base):    features: list[str] | None
class SecurityTestResult(Base):        test_id: str; feature: str; name: str; attack: str; expected: str; actual: str; verdict: Literal["pass","fail","skipped"]
class SecurityTestRunOut(Base):        id: str; status: str; started_at: str; finished_at: str | None; total: int; passed: int; failed: int; skipped: int; results: list[SecurityTestResult]
class AlertOut(Base):                  id: str; severity: str; kind: str; message: str; detail: dict; created_at: str; acknowledged_at: str | None
class DashboardOut(Base):              cards: dict[str, int | str | None]; policy: PolicyOut; posture: dict; alerts: list[AlertOut]
class PublicConfigOut(Base):           max_upload_bytes: int; chunk_size_bytes: int; allowed_extensions: list[str]; demo_mode: bool; app_version: str
class SystemInfoOut(Base):             app_version: str; demo_mode: bool; db_backend: str; storage_backend: str; liboqs_version: str; enabled_kem: list[str]; enabled_sig: list[str]; policy_version: int; max_upload_bytes: int
class DemoScenarioOut(Base):           id: str; feature: str; type: Literal["server","guided"]; title: str; steps: list[str]; expected: str; talking_point: str; available: bool; unavailable_reason: str | None
class DemoRunOut(Base):                steps: list[dict]; verdict: Literal["detected","not_detected"]

# ---------- audit seals (A9) ----------
class AuditEpochOut(Base):
    epoch_no: int; first_seq: int; last_seq: int; leaf_count: int; merkle_root_hex: str; prev_epoch_root_hex: str; chain_head_hex: str
    sealed_at: str; trigger: Literal["worker","manual","bundle","startup"]; signing_key_id: str; signature_b64u: str; signature_valid: bool
class AuditSealOut(Base):              sealed: list[AuditEpochOut]; pending_entries: int
class AuditEpochStatusOut(Base):
    sealed_epochs: int; sealed_through_seq: int; pending_entries: int; oldest_pending_at: str | None
    last_sealed_at: str | None; last_chain_check_ok: bool | None
class AuditProofPath(Base):            leaf_index: int; leaf_count: int; path_hex: list[str]
class AuditProofOut(Base):
    event: AuditEntryOut; seal: dict; seal_signature_b64u: str; seal_signing_key_id: str; proof: AuditProofPath
class DocumentAuditProofsOut(Base):    document_id: str; proofs: list[AuditProofOut]; pending: int
class AuditEpochVerifyOut(Base):       ok: bool; epochs_checked: int; entries_checked: int; first_bad_epoch: int | None; reason: str | None; duration_ms: float
class AuditSealMonitorResult(Base):
    ok: bool; kind: Literal["first_contact","same","advanced","rollback","fork","chain","signature","unreachable"]
    stored: dict | None; latest: dict | None; checked_at: str; warnings: list[str]
class VerifyAuditProofIn(Base):        proof: AuditProofOut
class VerifyAuditProofOut(Base):       verdict: Literal["VERIFIED","NOT_VERIFIED"]; checks: list[CheckOut]       # ids AP-01 … AP-05

# ---------- risk engine, exposure, CBOM (A10) ----------
class RiskModel(Base):
    version: int; threat_horizon_years: int; migration_years: int; extreme_margin_years: int
    shelf_life_years: dict[str, int]; sensitivity: dict[str, int]      # keys = the six document types
class RiskModelOut(Base):              model: RiskModel; signature_valid: bool; signing_key_id: str; created_at: str; created_by: str | None; note: str | None
class RiskModelCreateRequest(Base):
    threat_horizon_years: int; migration_years: int; extreme_margin_years: int
    shelf_life_years: dict[str, int]; sensitivity: dict[str, int]; note: str | None     # note 3..300; version is assigned by the server
class RiskAssessRequest(Base):
    document_type: Literal["degree_certificate","transcript","medical_report","financial_statement","circular","other"]
    shelf_life_years: int | None; urgency: Literal["normal","urgent"] = "normal"; size_bytes: int = 102400      # size_bytes 1..26214400
class RiskBlockedItem(Base):           profile_id: int; reason: Literal["NOT_ENABLED","POLICY_NOT_ALLOWED","MOSCA_CLASSICAL_BLOCKED","MOSCA_STRENGTH_BELOW_FLOOR","MOSCA_NEEDS_DEFENSE_IN_DEPTH"]
class RiskRankingItem(Base):           profile_id: int; score: int; norm: dict[str, int]; metrics: dict[str, int]
class RiskAssessmentOut(Base):
    model_version: int; document_type: str; urgency: str; size_bytes: int; mosca: dict            # x_years, y_years, z_years, sum_years, at_risk, tier, margin_years
    weights_preset: Literal["cost_first","standard","archival"]; weights: dict[str, int]; metrics_source: Literal["static","benchmark"]
    candidates: list[int]; blocked: list[RiskBlockedItem]; ranking: list[RiskRankingItem]
    recommended_profile_id: int | None; rationale: list[str]
class DocumentRiskOut(Base):
    document_id: str; assessment: RiskAssessmentOut | None; chosen_profile_id: int | None; compliant: bool | None
    enforcement: Literal["enforce","advise","off"] | None; assessed_at: str | None
class ExposureOut(Base):
    scope: Literal["institution","platform"]; model_version: int; document_count: int; qes_high: int; qes_low: int
    band_high: Literal["LOW","MODERATE","HIGH","CRITICAL"]; band_low: Literal["LOW","MODERATE","HIGH","CRITICAL"]
    exposed_high: int; exposed_low: int; migrated_count: int; top_exposed: list[dict]; by_profile: dict[str, int]; keys_expiring_90d: int

# ---------- assurance lab (A11) ----------
class FuzzRunRequest(Base):
    scope: Literal["quick","full"] = "quick"; profile_ids: list[int] | None; operator_ids: list[str] | None      # "FZ-01"…"FZ-22"
    seed: int | None; random_mutants: int | None                                                                   # random_mutants 1..2000
class FuzzOperatorOut(Base):           id: str; layer: str; title: str; expect: Literal["reject","warn"]; checks: list[str]; errors: list[str]; construction: str
class FuzzCellOut(Base):               seq: int; operator_id: str; profile_id: int; verdict: str; mutants: int; accepted_mutants: int; detail: str | None
class FuzzRunOut(Base):
    id: str; status: Literal["RUNNING","COMPLETED","FAILED"]; scope: str; seed: int; started_at: str; finished_at: str | None
    progress: dict | None; compliance_permille: int | None; failures: int; nonconforming: int; mutants_total: int; truncated: bool
    report_sha256_hex: str | None; report: dict | None; error_message: str | None
class IndexRankingItem(Base):
    rank: int; profile_id: int; profile_name: str; score: int; norm: dict[str, int]; metrics: dict[str, int]; on_pareto: bool
    policy_status: Literal["allowed","blocked"]; metric_source: Literal["benchmark","static"]
class DeploymentIndexOut(Base):
    source: Literal["benchmark","static"]; run_id: str | None; context: Literal["local","cloud"]; preset: str; weights: dict[str, int]
    size_bytes: int; ranking: list[IndexRankingItem]; pareto_front: list[int]; notes: list[str]
```

### 6.3 Endpoint Contracts

Legend: *Public* = no token. `Perm` = permission code (1.3). "Req" = request schema/params; "Res" = success status and schema; "Errors" = route-specific codes.

#### 6.3.1 Auth (`routers/auth.py`)

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `POST /auth/register-institution` | Public (rate `login`) | `RegisterInstitutionRequest` | `201 InstitutionRegisteredOut` | 409 `CONFLICT` (`details.field` = `slug`\|`admin_email`) |
| `POST /auth/login` | Public (rate `login`) | `LoginRequest` | `200 TokenResponse` + `Set-Cookie: pqdx_refresh` | 401 `INVALID_CREDENTIALS`; 423 `ACCOUNT_LOCKED`; 403 `INSTITUTION_NOT_APPROVED` (rejected institution) |
| `POST /auth/refresh` | Cookie + `X-Requested-With: pqdx` | none | `200 TokenResponse` (rotated cookie) | 401 `UNAUTHENTICATED` |
| `POST /auth/logout` | Authenticated | none | `204` (cookie cleared, keys locked) | — |
| `GET /auth/me` | Authenticated | — | `200 UserOut` | — |
| `POST /auth/change-password` | Authenticated | `ChangePasswordRequest` | `204` | 401 `INVALID_CREDENTIALS` (current password wrong); 422 policy violation |

#### 6.3.2 Institutions, send permissions, users

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /institutions` | `institution.view_all` | `status`, `q`, list params | `200 Page[InstitutionOut]` | — |
| `GET /institutions/directory` | authenticated | `q` | `200 list[InstitutionDirectoryItem]` (approved only, excluding the caller's institution) | — |
| `GET /institutions/{id}` | `institution.view_all` or own | — | `200 InstitutionOut` | 404 |
| `POST /institutions/{id}/approve` | `institution.review` | `ReviewRequest` | `200 InstitutionOut` | 404; 409 `INVALID_STATE` |
| `POST /institutions/{id}/reject` | `institution.review` | `ReviewRequest` (note required) | `200 InstitutionOut` | 404; 409 `INVALID_STATE` |
| `POST /institutions/{id}/suspend` | `institution.review` | `ReviewRequest` (note required) | `200 InstitutionOut` | 404; 409 `INVALID_STATE` (also for `platform`) |
| `POST /institutions/{id}/reinstate` | `institution.review` | `ReviewRequest` | `200 InstitutionOut` | 404; 409 `INVALID_STATE` |
| `PATCH /institutions/me` | `user.manage_own` | `InstitutionMePatch` | `200 InstitutionOut` | 409 `CONFLICT` (role in use) |
| `GET /send-permissions` | `send_permission.manage` (all) or authenticated (own outgoing) | — | `200 list[SendPermissionItem]` | — |
| `PUT /send-permissions` | `send_permission.manage` | `SendPermissionsPut` | `200 list[SendPermissionItem]` | 404 (unknown institution); 422 (sender == recipient) |
| `POST /send-permissions/allow-all` | `send_permission.manage` | none | `200 {"updated": int}` | — |
| `GET /users` | `user.manage_own`/`user.manage_all` | `institution_id`, `role`, `q`, list | `200 Page[UserOut]` | — |
| `POST /users` | `user.manage_own`/`user.manage_all` | `UserCreateRequest` | `201 UserOut` | 409 `CONFLICT` (email) |
| `GET /users/{id}` | same | — | `200 UserOut` | 404 |
| `PATCH /users/{id}` | same | `UserPatchRequest` | `200 UserOut` | 404; 409 `CONFLICT` (last inst_admin) |
| `POST /users/{id}/deactivate` | same | none | `200 UserOut` | 404; 409 `CONFLICT` (last inst_admin) |

#### 6.3.3 Keys and directory (`routers/keys.py`)

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /keys` | `key.view_directory` | `institution_id`, `purpose`, `algorithm`, `status`, list | `200 Page[KeyOut]` | — |
| `GET /keys/mine` | `key.view_directory` | — | `200 list[KeyOut]` (caller institution; officers: own officer keys) | — |
| `GET /keys/{id}` | `key.view_directory` | — | `200 KeyOut` | 404 |
| `GET /keys/{id}/verify-entry` | `key.view_directory` | — | `200 VerifyEntryOut` | 404 |
| `POST /keys/generate` | `key.manage_own` (officers: `key.unlock_own`, `officer_sig` only) | `GenerateKeyRequest` | `201 KeyOut` | 409 `CONFLICT` (active key exists), `PROFILE_NOT_AVAILABLE`; 422 passphrase |
| `POST /keys/{id}/rotate` | `key.manage_own` | `RotateKeyRequest` | `201 KeyOut` (the new key) | 404; 409 `INVALID_STATE`, `KEY_NOT_USABLE` |
| `POST /keys/{id}/revoke` | `key.manage_own` | `RevokeKeyRequest` | `200 KeyOut` | 404; 409 `INVALID_STATE` |
| `POST /keys/unlock` | `key.unlock_own` | `UnlockRequest` | `200 UnlockOut` | 403 `INVALID_PASSPHRASE`; 404; 429 `KEY_UNLOCK_THROTTLED`; 500 `KEYFILE_PERMISSIONS` |
| `POST /keys/lock` | `key.unlock_own` | `{"key_ids": list[str] \| null}` | `204` | — |
| `GET /keys/unlocked` | authenticated | — | `200 list[UnlockedKey]` | — |
| `GET /keys/coverage` | `key.view_directory` | — | `200 list[CoverageItem]` (caller institution, all profiles) | — |
| `POST /admin/keys/rotate-platform` | `key.admin` | `RotatePlatformKeyRequest` | `201 KeyOut` | 409 `INVALID_STATE` |
| `POST /admin/status-list/issue` | `key.admin` | none | `201 StatusListOut` | — |

#### 6.3.4 Policy (`routers/policy.py`)

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /policy/current` | `policy.view` | — | `200 PolicyOut` | — |
| `GET /policy/versions` | `policy.view` | list | `200 Page[PolicyOut]` | — |
| `POST /policy/versions` | `policy.manage` | `PolicyCreateRequest` | `201 PolicyOut` | 409 `POLICY_VERSION_ORDER`, `POLICY_PROFILE_NOT_ALLOWED`, `POLICY_LOWERING_FORBIDDEN`; 422 `POLICY_CONFIRMATION_REQUIRED` |
| `GET /policy/profiles` | `policy.view` | — | `200 list[ProfileOut]` | — |
| `GET /policy/readiness` | `policy.view` | — | `200 list[ReadinessItem]` | — |
| `POST /policy/emergency/activate` | `policy.manage` | `EmergencyActivateRequest` | `201 PolicyOut` | 409 `EMERGENCY_NOT_READY`, `PROFILE_NOT_AVAILABLE`, `INVALID_STATE`; 422 `POLICY_CONFIRMATION_REQUIRED` |
| `POST /policy/emergency/lift` | `policy.manage` | `EmergencyLiftRequest` | `201 PolicyOut` | 409 `INVALID_STATE`; 422 `POLICY_CONFIRMATION_REQUIRED` |

#### 6.3.5 Documents (`routers/documents.py`)

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `POST /documents` | `doc.upload` | multipart: `file`, `title`, `document_type` | `201 DocumentOut` (+ header `X-Duplicate-Of` if applicable) | 413 `FILE_TOO_LARGE`; 415 `FILE_TYPE_NOT_ALLOWED`; 422 `FILE_EMPTY` |
| `GET /documents` | `doc.view_box` | `box=inbox\|outbox` (required), filters, list | `200 Page[DocumentListItem]` | — |
| `GET /documents/{id}` | `doc.view_box` | — | `200 DocumentOut` | 404 |
| `POST /documents/{id}/prepare` | `doc.send` | `PrepareRequest` | `200 PrepareOut` | 404; 403 `SEND_NOT_PERMITTED`; 409 `INVALID_STATE`, `KEY_COVERAGE_MISSING`, `STANDBY_KEYS_MISSING`, `PROFILE_NOT_AVAILABLE`, `POLICY_PROFILE_NOT_ALLOWED`, `TLOG_VERIFICATION_FAILED`, `RISK_POLICY_VIOLATION`, `RISK_NO_COMPLIANT_PROFILE`; 422 `TOO_MANY_RECIPIENTS` |
| `POST /documents/{id}/send` | `doc.send` (rate `heavy`) | none | `200 SendOut` | 404; 409 `INVALID_STATE`, `POLICY_CHANGED`, `MANIFEST_STALE`, `KEY_LOCKED`, `KEY_NOT_USABLE`, `APPROVALS_INCOMPLETE`, `PACKAGE_REPLAY`, `TLOG_VERIFICATION_FAILED`, `PROFILE_NOT_AVAILABLE`, `RISK_POLICY_VIOLATION`; 503 `CLOUD_UNAVAILABLE` |
| `POST /documents/{id}/accept` | `doc.recipient_actions` | none | `200 DocumentOut` | 404; 409 `INVALID_STATE`, `DOCUMENT_REVOKED` |
| `POST /documents/{id}/reject` | `doc.recipient_actions` | `RejectRequest` | `200 DocumentOut` | 404; 409 `INVALID_STATE`, `DOCUMENT_REVOKED` |
| `POST /documents/{id}/verify` | `doc.recipient_actions` (rate `heavy`) | none | `200 VerifyOut` | 404; 409 `INVALID_STATE`, `KEY_LOCKED` |
| `GET /documents/{id}/verifications` | `doc.view_box` | list | `200 Page[VerificationListItem]` | 404 |
| `GET /documents/{id}/report` | `doc.view_box` (recipient/sender) | — | `200 VerifyOut` (latest) | 404 (no verification yet) |
| `GET /documents/{id}/report.pdf` | same | — | `200 application/pdf` | 404 |
| `GET /documents/{id}/plaintext` | `doc.recipient_actions` | — | `200` streamed file, `Content-Disposition: attachment` | 404; 409 `VERIFICATION_REQUIRED`, `DOCUMENT_REVOKED`, `KEY_LOCKED` |
| `GET /documents/{id}/package` | `doc.view_box` (sender or recipient institution) | — | `200 application/octet-stream` (ciphertext package) | 404; 409 `DOCUMENT_REVOKED` for recipients |
| `GET /documents/{id}/timeline` | `doc.view_box` | — | `200 list[TimelineEvent]` | 404 |
| `GET /documents/{id}/envelope` | `doc.view_box` | — | `200 dict` (envelope inspector model, A4) | 404 |
| `GET /documents/{id}/risk` | `doc.view_box` | — | `200 DocumentRiskOut` (A10) | 404 |
| `POST /documents/{id}/revoke` | `doc.revoke` | `RevokeDocumentRequest` | `200 DocumentOut` | 404; 409 `INVALID_STATE`; 422 confirm text |
| `POST /documents/{id}/recipients` | `doc.send` | `AddRecipientsRequest` | `200 DocumentOut` | 404; 409 `INVALID_STATE`, `KEY_LOCKED`, `KEY_COVERAGE_MISSING`, `DOCUMENT_REVOKED`; 403 `SEND_NOT_PERMITTED`; 422 `TOO_MANY_RECIPIENTS` |
| `DELETE /documents/{id}/recipients/{institution_id}` | `doc.send` | `RemoveRecipientRequest` (body) | `200 DocumentOut` | 404; 409 `INVALID_STATE` |

#### 6.3.6 Approvals and receipts

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /approval-policies` | `approval.policy_manage` or `doc.send` | `document_type`, `active` | `200 list[ApprovalPolicyOut]` | — |
| `POST /approval-policies` | `approval.policy_manage` | `ApprovalPolicyCreate` | `201 ApprovalPolicyOut` | 422 (t > n, role not configured) |
| `PUT /approval-policies/{id}/deactivate` | `approval.policy_manage` | none | `200 ApprovalPolicyOut` | 404; 409 `INVALID_STATE` |
| `GET /documents/{id}/approvals` | `doc.view_box` | — | `200 list[ApprovalOut]` | 404 |
| `POST /documents/{id}/approvals/request` | `doc.send` | `ApprovalRequestIn` | `200 list[ApprovalOut]` | 404; 409 `INVALID_STATE`; 422 |
| `GET /approvals/mine` | `approval.sign` | `status` | `200 Page[MyApprovalOut]` | — |
| `POST /documents/{id}/approvals/sign` | `approval.sign` | none | `200 ApprovalOut` | 404; 409 `KEY_LOCKED`, `KEY_COVERAGE_MISSING`, `INVALID_STATE`; 403 `APPROVAL_NOT_ALLOWED` |
| `POST /documents/{id}/approvals/reject` | `approval.sign` | `ApprovalDecisionRejectIn` | `200 ApprovalOut` | 404; 403 `APPROVAL_NOT_ALLOWED` |
| `POST /documents/{id}/receipt` | `receipt.sign` | `ReceiptCreateRequest` | `201 ReceiptOut` | 404; 409 `INVALID_STATE`, `CONFLICT` (already signed), `KEY_LOCKED`, `KEY_COVERAGE_MISSING` |
| `GET /documents/{id}/receipts` | `doc.view_box` | — | `200 list[ReceiptOut]` | 404 |
| `GET /documents/{id}/receipts/{institution_id}/proof` | `doc.view_box` | — | `200 application/json` receipt proof file | 404 |

#### 6.3.7 Archive, bundles, migration

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /documents/{id}/archive` | `archive.view` | — | `200 ArchiveOut` | 404 |
| `POST /documents/{id}/archive/seal` | `archive.seal` | none | `201 ArchiveOut` | 404; 409 `ARCHIVE_UNAVAILABLE`, `SEAL_CHAIN_INVALID`, `DOCUMENT_REVOKED`, `CONFLICT` |
| `POST /documents/{id}/archive/renew` | `archive.seal` | none | `201 ArchiveOut` | 404; 409 `ARCHIVE_UNAVAILABLE`, `SEAL_CHAIN_INVALID`, `DOCUMENT_REVOKED` |
| `GET /archive/summary` | `archive.view` | `status`, list | `200 ArchiveSummaryOut` | — |
| `POST /archive/renewal-scan` | `archive.seal` (platform scope: `key.admin`) | none | `200 {"checked": int, "renewed": int, "alerts": int}` | — |
| `POST /documents/{id}/bundle` | `bundle.export` | none | `201 BundleOut` | 404; 409 `INVALID_STATE` |
| `GET /bundles/{id}/download` | `bundle.export` | — | `200 application/json` file | 404 |
| `GET /migration/candidates` | `migration.run` | `target_profile_id`, list | `200 Page[DocumentListItem]` | — |
| `POST /migration/preview` | `migration.run` | `MigrationPreviewRequest` | `200 list[MigrationPreviewItem]` | 409 `PROFILE_NOT_AVAILABLE`, `POLICY_PROFILE_NOT_ALLOWED`, `RISK_POLICY_VIOLATION` |
| `POST /migration/run` | `migration.run` (rate `heavy`) | `MigrationRunRequest` | `202 MigrationOut` | 409 `KEY_LOCKED`, `PROFILE_NOT_AVAILABLE`, `POLICY_PROFILE_NOT_ALLOWED`, `RISK_POLICY_VIOLATION`, `MIGRATION_NOT_ALLOWED`, `CONFLICT` (another migration running for the institution) |
| `GET /migration` | `migration.run` | list | `200 Page[MigrationOut]` | — |
| `GET /migration/{id}` | `migration.run` | — | `200 MigrationOut` | 404 |

#### 6.3.8 Batches, records, disclosure

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `POST /batches` | `batch.issue` (rate `heavy`) | multipart: `files[]`, `document_type`, `recipient_institution_id` or `mapping_csv`, `profile_id`, `shelf_life_years` | `202 BatchOut` | 413 `BATCH_TOO_LARGE`, `FILE_TOO_LARGE`; 415 `FILE_TYPE_NOT_ALLOWED`; 422 `BATCH_FEATURE_CONFLICT`; 409 `KEY_LOCKED`, `KEY_COVERAGE_MISSING`, `POLICY_PROFILE_NOT_ALLOWED`, `RISK_POLICY_VIOLATION`; 403 `SEND_NOT_PERMITTED` |
| `GET /batches` | `batch.issue` | list | `200 Page[BatchOut]` | — |
| `GET /batches/{id}` | `batch.issue` | — | `200 BatchOut` | 404 |
| `GET /batches/{id}/documents/{document_id}/proof` | `doc.view_box` | — | `200 BatchProofOut` | 404 |
| `POST /records` | `record.issue` (rate `heavy`) | `RecordIssueRequest` | `201 DocumentOut` | 422 `RECORD_INVALID`; 403 `SEND_NOT_PERMITTED`; 409 `KEY_LOCKED`, `KEY_COVERAGE_MISSING`, `POLICY_PROFILE_NOT_ALLOWED`, `RISK_POLICY_VIOLATION` |
| `GET /records/received` | `disclosure.export` | list | `200 Page[DocumentListItem]` | — |
| `POST /documents/{id}/disclosure/preview` | `disclosure.export` | `DisclosurePreviewRequest` | `200 DisclosurePreviewOut` | 404; 409 `VERIFICATION_REQUIRED`, `KEY_LOCKED`; 422 `RECORD_INVALID` |
| `POST /documents/{id}/disclosure/export` | `disclosure.export` | `DisclosureExportRequest` | `200 application/json` bundle (`Content-Disposition: attachment; filename="<doc_id>.disclosure.json"`) | 404; 409 `VERIFICATION_REQUIRED`, `KEY_LOCKED`, `KEY_COVERAGE_MISSING`; 422 `RECORD_INVALID` |

#### 6.3.9 Transparency

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /transparency/head` | `tlog.view` | — | `200 SthOut` | 404 (empty log) |
| `GET /transparency/entries` | `tlog.view` | `from_seq`, `limit`, `key_id`, `institution_id` | `200 list[TlogEntryOut]` | — |
| `GET /transparency/proof/inclusion` | `tlog.view` | `leaf_index`, `tree_size?` | `200 InclusionProofOut` | 404 (no STH for that size) |
| `GET /transparency/proof/consistency` | `tlog.view` | `first`, `second` | `200 ConsistencyProofOut` | 404; 422 (`first` > `second`) |
| `POST /transparency/monitor/pin` | `tlog.monitor` | `{"fingerprint_hex": str}` | `200 {"pinned": true}` | 409 `CONFLICT` (fingerprint differs from the server's anchor) |
| `POST /transparency/monitor/check` | `tlog.monitor` | `{"key_ids": list[str] \| null}` | `200 MonitorResult` | 409 `TLOG_VERIFICATION_FAILED` is **not** returned here; failure is in the body (`ok=false`) |
| `GET /transparency/monitor/status` | `tlog.view` | — | `200 {"last_result": MonitorResult \| null, "stored_head": dict \| null, "pinned": bool}` | — |
| `POST /transparency/heads` | `tlog.monitor` | `PostHeadRequest` | `201 {"id": str}` | 409 `CONFLICT` (already posted for that size) |
| `GET /transparency/heads` | `tlog.view` | — | `200 list[dict]` | — |
| `POST /admin/transparency/attack-simulation` | `tlog.attack_sim` | `AttackSimRequest` | `200 DemoRunOut` | 404 `DEMO_MODE_DISABLED`; 409 `CONFLICT` (a real simulation is already running) |
| `POST /admin/transparency/attack-simulation/restore` | `tlog.attack_sim` | none | `200 {"restored": bool}` | 404 `DEMO_MODE_DISABLED` |

#### 6.3.10 Audit, benchmarks, security tests, alerts, dashboard

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /audit` | `audit.view_own` / `audit.view_all` | `event_type[]`, `actor_user_id`, `actor_institution_id`, `entity_id`, `from`, `to`, list | `200 Page[AuditEntryOut]` | — |
| `GET /audit/verify` | `audit.verify` | `from_seq?`, `to_seq?` | `200 AuditVerifyOut` | — |
| `GET /audit/export` | `audit.view_own` / `audit.view_all` | `format=jsonl`, filters | `200 application/x-ndjson` stream | — |
| `POST /benchmarks/run` | `benchmark.run` (rate `heavy`) | `BenchmarkRunRequest` | `202 BenchmarkRunOut` | 409 `CONFLICT` (a run is active), `PROFILE_NOT_AVAILABLE`; 422 size/limit |
| `GET /benchmarks/runs` | `benchmark.view` | list | `200 Page[BenchmarkRunOut]` | — |
| `GET /benchmarks/runs/{id}` | `benchmark.view` | — | `200 BenchmarkRunOut` | 404 |
| `GET /benchmarks/runs/{id}/results` | `benchmark.view` | `category`, `profile_id`, `metric` | `200 list[BenchmarkResultOut]` | 404 |
| `GET /benchmarks/runs/{id}/export` | `benchmark.view` | `format=csv\|json` | `200` file | 404 |
| `GET /benchmarks/compare` | `benchmark.view` | `run_a`, `run_b` | `200 list[{profile_id, category, metric, size_bytes, a_median, b_median, ratio}]` | 404 |
| `GET /benchmarks/parameter-comparison` | `benchmark.view` | `run_id?` | `200 {"run_id": str \| null, "profiles": list[dict], "missing_profile_ids": list[int]}` | — |
| `POST /security-tests/run` | `securitytest.run` (rate `heavy`) | `SecurityTestRunRequest` | `202 SecurityTestRunOut` | 409 `CONFLICT` |
| `GET /security-tests/catalogue` | `securitytest.run` | — | `200 list[{test_id, feature, name, attack, expected}]` | — |
| `GET /security-tests/runs` | `securitytest.run` | list | `200 Page[SecurityTestRunOut]` | — |
| `GET /security-tests/runs/{id}` | `securitytest.run` | — | `200 SecurityTestRunOut` | 404 |
| `GET /alerts` | `alerts.view_own` | `acknowledged`, `severity`, list | `200 Page[AlertOut]` | — |
| `POST /alerts/{id}/ack` | `alerts.view_own` | none | `200 AlertOut` | 404 |
| `GET /dashboard/summary` | authenticated | — | `200 DashboardOut` | — |

#### 6.3.11 Public and admin/system/demo

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /public/health` | Public | — | `200 {"status": "ok", "time": str}` | 503 if the database is unreachable |
| `GET /public/config` | Public | — | `200 PublicConfigOut` | — |
| `GET /public/trust-anchor` | Public | — | `200 TrustAnchorOut` | — |
| `GET /public/key-status-list` | Public | — | `200 StatusListOut` | 404 (none issued) |
| `POST /public/verify-bundle` | Public (rate `login`) | multipart: `bundle` (JSON, ≤ 2 MiB), optional `file` (≤ `MAX_UPLOAD_BYTES`) | `200 {"verdict": "VERIFIED"\|"NOT_VERIFIED", "checks": list[CheckOut], "status_list_issued_at": str}` | 413; 422 (`format` unknown) |
| `POST /public/verify-disclosure` | Public (rate `login`) | JSON body: the disclosure bundle (≤ 256 KiB) | `200 {"verdict": "VERIFIED"\|"NOT_VERIFIED", "checks": list[CheckOut], "summary": str}` | 413; 422 |
| `POST /public/verify-audit-proof` | Public (rate `login`) | `VerifyAuditProofIn` (body ≤ 64 KiB) | `200 VerifyAuditProofOut` (uses the server's own `admin_sig` key; stateless, nothing stored) | 413; 422 |
| `GET /admin/system/info` | `key.admin` | — | `200 SystemInfoOut` | — |
| `POST /admin/cloud/ping` | `key.admin` | none | `200 {"latencies_ms": list[float]}` | 503 `CLOUD_UNAVAILABLE`; 409 `CONFLICT` (cloud mode off) |
| `POST /admin/cloud/integrity-check` | `key.admin` | none | `200 {"directory_signatures": CheckOut, "transparency_root": CheckOut, "audit_chain": CheckOut}` | — |
| `GET /admin/demo/scenarios` | `admin.demo_tools` | — | `200 list[DemoScenarioOut]` | 404 `DEMO_MODE_DISABLED` |
| `POST /admin/demo/ensure-seed` | `admin.demo_tools` | none | `200 {"institutions": int, "users": int, "keys": int, "documents": int}` | 404 `DEMO_MODE_DISABLED` |
| `POST /admin/demo/scenarios/{id}/run` | `admin.demo_tools` | optional JSON `{"mode": str, "params": dict}` | `200 DemoRunOut` | 404 `DEMO_MODE_DISABLED`/`NOT_FOUND`; 409 `PROFILE_NOT_AVAILABLE` |
| `POST /admin/demo/expire-key` | `admin.demo_tools` | `{"key_id": str}` | `200 KeyOut` | 404; 409 `INVALID_STATE` (platform keys cannot be expired) |

#### 6.3.12 Audit seals (A9, `routers/audit.py`)

Static paths (`status`, `proof`, `verify`, `seal`, `monitor`) MUST be declared **before** `/audit/epochs/{epoch_no}`; `epoch_no` is an integer path parameter.

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /audit/epochs` | `audit.view_own` / `audit.view_all` | list | `200 Page[AuditEpochOut]` (newest first) | — |
| `GET /audit/epochs/status` | `audit.view_own` / `audit.view_all` | — | `200 AuditEpochStatusOut` | — |
| `POST /audit/epochs/seal` | `audit.seal` (rate `heavy`) | none | `201 AuditSealOut` | 409 `NOTHING_TO_SEAL`, `AUDIT_CHAIN_INVALID`, `KEY_LOCKED`, `CONFLICT` |
| `GET /audit/epochs/proof` | `audit.view_own` / `audit.view_all` | `seq` | `200 AuditProofOut` (also appends `audit.epoch_proof_exported`) | 404 (unknown or invisible entry); 409 `EVENT_NOT_SEALED`, `AUDIT_CHAIN_INVALID` |
| `GET /audit/epochs/verify` | `audit.verify` | — | `200 AuditEpochVerifyOut` (failure is in the body: `ok=false`) | — |
| `POST /audit/epochs/monitor` | `tlog.monitor` | none | `200 AuditSealMonitorResult` (failure is in the body) | — |
| `GET /audit/epochs/monitor/status` | `tlog.view` | — | `200 {"last_result": AuditSealMonitorResult \| null, "stored_seal": dict \| null}` | — |
| `GET /audit/epochs/{epoch_no}` | `audit.view_own` / `audit.view_all` | — | `200 AuditEpochOut` | 404 |
| `GET /audit/documents/{document_id}/proofs` | `doc.view_box` | — | `200 DocumentAuditProofsOut` (sealed events of the document, newest first, at most `AUDIT_PROOF_MAX_EVENTS`) | 404 |

#### 6.3.13 Risk engine and CBOM (A10, `routers/risk.py`)

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `POST /risk/assess` | `risk.view` | `RiskAssessRequest` | `200 RiskAssessmentOut` (stateless, nothing stored) | 422 |
| `GET /risk/models` | `risk.view` | list | `200 Page[RiskModelOut]` (newest first) | — |
| `GET /risk/models/active` | `risk.view` | — | `200 RiskModelOut` | — |
| `POST /risk/models` | `risk.manage` | `RiskModelCreateRequest` | `201 RiskModelOut` (new version, signed) | 409 `KEY_LOCKED`; 422 `RISK_MODEL_INVALID` |
| `GET /risk/exposure` | `risk.view` | `scope=institution\|platform` (`platform` only for `platform_admin`; default `institution`) | `200 ExposureOut` | 403 `FORBIDDEN` (platform scope without the role) |
| `GET /cbom` | `cbom.export` | `scope=institution\|platform` | `200 application/json` (CBOM, `bomFormat: "pqdx-cbom"`; appends `cbom.exported`) | 403 `FORBIDDEN` (platform scope without the role) |
| `GET /cbom/download` | `cbom.export` | same | `200 application/json` file `pqdx-cbom-<scope>-<date>.json` (`Content-Disposition: attachment`) | 403 |

#### 6.3.14 Assurance Lab (A11, `routers/assurance.py`)

| Method & path | Perm | Req | Res | Errors |
|---|---|---|---|---|
| `GET /assurance/fuzz/operators` | `securitytest.run` | — | `200 list[FuzzOperatorOut]` | — |
| `POST /assurance/fuzz/run` | `securitytest.run` (rate `heavy`) | `FuzzRunRequest` | `202 FuzzRunOut` | 409 `CONFLICT` (a run is active), `PROFILE_NOT_AVAILABLE`; 422 |
| `GET /assurance/fuzz/runs` | `securitytest.run` | list | `200 Page[FuzzRunOut]` (without `report`) | — |
| `GET /assurance/fuzz/runs/{id}` | `securitytest.run` | — | `200 FuzzRunOut` (with `report` when `COMPLETED`) | 404 |
| `GET /assurance/fuzz/runs/{id}/cells` | `securitytest.run` | `after` (int, default 0) | `200 {"cells": list[FuzzCellOut], "next": int}` | 404 |
| `GET /assurance/fuzz/runs/{id}/report` | `securitytest.run` | — | `200 application/json` file `pqdx-fuzz-<id>.json` | 404; 409 `INVALID_STATE` (not completed) |
| `GET /assurance/index` | `benchmark.view` | `run_id?`, `context=local\|cloud` (default `local`), `preset` (default `balanced`), `weights?` (`security:35,maturity:15,size:25,latency:25`) | `200 DeploymentIndexOut` | 404 (unknown `run_id`); 422 (weights do not sum to 100) |

### 6.4 Example payloads

**Login** — `POST /api/v1/auth/login`

```json
{"email": "staff@college-a.test", "password": "Demo-Pass-2026!"}
```

`200`:

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs…",
  "token_type": "bearer",
  "expires_in": 900,
  "pwd_change_required": false,
  "user": {
    "id": "5d1c7f0e-6c3b-4d83-9f55-0d2f7a41b001",
    "institution": {"id": "…", "slug": "college-a", "name": "Government College A"},
    "institution_status": "approved",
    "email": "staff@college-a.test",
    "display_name": "College A Staff",
    "role": "staff",
    "officer_role": null,
    "is_active": true,
    "last_login_at": "2026-12-22T09:00:00.000000Z",
    "permissions": ["doc.upload","doc.send","doc.view_box","doc.recipient_actions","doc.revoke","receipt.sign","bundle.export","batch.issue","record.issue","disclosure.export","key.view_directory","key.unlock_own","policy.view","archive.view","tlog.view","benchmark.view","alerts.view_own"]
  }
}
```

**Prepare** — `POST /api/v1/documents/{id}/prepare`

```json
{"recipient_institution_ids": ["8e0b4f3a-1c0d-4e6e-b0a5-3f2d9c7a1b22"], "profile_id": 2, "shelf_life_years": 10, "urgency": "normal"}
```

`200`:

```json
{
  "document": {"id": "0b6f3c52-3a0f-4c2b-a2f2-7e0d5a1c9e11", "status": "READY", "profile": {"id": 2, "name": "LATTICE"}, "policy_version": 1, "…": "…"},
  "manifest_hash_hex": "4c1d…(64 hex)…",
  "size_preview": {"payload_bytes": 48347, "header_bytes": 9120, "package_bytes": 57491, "overhead_bytes": 9280, "per_recipient_wrap_bytes": 1830},
  "approval_required": false,
  "reasons": [],
  "risk": "<risk assessment object (A10), see the Risk assessment example below>"
}
```

**Risk assessment (A10)** — `POST /api/v1/risk/assess`

```json
{"document_type": "medical_report", "shelf_life_years": 30, "urgency": "normal", "size_bytes": 48347}
```

`200` (values produced by the reference code with the default model and static cost figures; all profiles enabled and allowed):

```json
{
  "model_version": 1, "document_type": "medical_report", "urgency": "normal", "size_bytes": 48347,
  "mosca": {"x_years": 30, "y_years": 3, "z_years": 10, "sum_years": 33, "at_risk": true, "tier": 2, "margin_years": 23},
  "weights_preset": "archival", "weights": {"security": 55, "maturity": 20, "size": 15, "latency": 10},
  "metrics_source": "static",
  "candidates": [3, 5, 7],
  "blocked": [
    {"profile_id": 1, "reason": "MOSCA_CLASSICAL_BLOCKED"},
    {"profile_id": 2, "reason": "MOSCA_NEEDS_DEFENSE_IN_DEPTH"},
    {"profile_id": 4, "reason": "MOSCA_STRENGTH_BELOW_FLOOR"},
    {"profile_id": 6, "reason": "MOSCA_STRENGTH_BELOW_FLOOR"}
  ],
  "ranking": [
    {"profile_id": 7, "score": 859, "norm": {"security": 800, "maturity": 1000, "size": "…", "latency": "…"}, "metrics": {"security": 80, "maturity": 100, "size": "…", "latency": "…"}},
    {"profile_id": 3, "score": 760, "norm": "…", "metrics": "…"},
    {"profile_id": 5, "score": 474, "norm": "…", "metrics": "…"}
  ],
  "recommended_profile_id": 7,
  "rationale": [
    "Mosca: X=30 + Y=3 = 33 years versus Z=10 years -> AT RISK (tier 2).",
    "Profiles without post-quantum key establishment AND signatures are blocked, and the weaker side must reach NIST category 3.",
    "Margin is large: only profiles with defence in depth or NIST category 5 are accepted.",
    "Recommended LATTICE_L5: best weighted score under preset 'archival' (static cost figures)."
  ]
}
```

Choosing profile 1 for this document in `POST /documents/{id}/prepare` returns `409`:

```json
{"error": {"code": "RISK_POLICY_VIOLATION", "message": "This protection will not last as long as the document must stay secret.", "details": {"reason": "MOSCA_CLASSICAL_BLOCKED", "tier": 2, "candidates": [3, 5, 7]}, "request_id": "…"}}
```

**Audit proof (A9)** — `GET /api/v1/audit/epochs/proof?seq=137` → `200` (abridged; `event.payload` is the parsed audit payload)

```json
{
  "event": {"seq": 137, "ts": "2026-12-23T09:30:01.204117Z", "actor_user_id": "…", "actor_institution_id": "…", "event_type": "document.sent",
            "entity_type": "document", "entity_id": "0b6f3c52-3a0f-4c2b-a2f2-7e0d5a1c9e11", "payload": {"profile_id": 2, "recipients": ["…"]},
            "prev_hash_hex": "…(64 hex)…", "entry_hash_hex": "…(64 hex)…"},
  "seal": {"v": 2, "epoch_no": 2, "first_seq": 101, "last_seq": 200, "leaf_count": 100, "merkle_root_hex": "…(64 hex)…",
           "prev_epoch_root_hex": "…(64 hex)…", "chain_head_hex": "…(64 hex)…", "sealed_at": "2026-12-23T09:41:00.000000Z"},
  "seal_signature_b64u": "…", "seal_signing_key_id": "…",
  "proof": {"leaf_index": 36, "leaf_count": 100, "path_hex": ["…(64 hex)…", "…", "…", "…", "…", "…", "…"]}
}
```

For a 100-entry epoch the path has at most 7 hashes. `POST /api/v1/public/verify-audit-proof` with `{"proof": <the object above>}` returns `{"verdict": "VERIFIED", "checks": [{"id": "AP-01", "name": "entry_hash", "status": "pass", "detail": "…"}, "…", {"id": "AP-05", "name": "signer_trust", "status": "pass", "detail": "…"}]}`.

**Fuzz run (A11)** — `POST /api/v1/assurance/fuzz/run`

```json
{"scope": "quick", "seed": 20261223}
```

`202` → `FuzzRunOut` with `status: "RUNNING"`; when finished, `GET /assurance/fuzz/runs/{id}` returns (abridged):

```json
{
  "id": "…", "status": "COMPLETED", "scope": "quick", "seed": 20261223, "started_at": "…Z", "finished_at": "…Z",
  "compliance_permille": 1000, "failures": 0, "nonconforming": 0, "mutants_total": "<integer>", "truncated": false,
  "report_sha256_hex": "…(64 hex)…",
  "report": {"v": 1, "mode": "cryptographic", "matrix": {"operators": ["FZ-01", "…", "FZ-22"],
             "cells": {"FZ-01": {"2": {"verdict": "rejected_as_expected", "mutants": 3, "accepted_mutants": 0}}},
             "summary": {"total_cells": "<integer>", "pass_cells": "<integer>", "fail_cells": 0, "nonconforming_cells": 0,
                         "mutants_total": "<integer>", "mutants_accepted": 0, "compliance_permille": 1000}},
             "findings": [], "limits": ["Not coverage-guided …"], "report_sha256_hex": "…"}
}
```

A `compliance_permille` of 1000 means that every executed cell had a passing verdict; it does **not** mean that the verifier has no flaw.

**Key locked error** — any crypto endpoint

```json
{"error": {"code": "KEY_LOCKED", "message": "Unlock your key to continue.", "details": {"key_ids": ["7a2e…", "91bc…"]}, "request_id": "b7e2c1d0-3a44-4c3f-8c4c-77f2a6f7e0aa"}}
```

**Verify** — `POST /api/v1/documents/{id}/verify` → `200` (abridged)

```json
{
  "verification_id": "c0a8…",
  "overall": "verified",
  "performed_at": "2026-12-22T09:41:12.482113Z",
  "duration_ms": 6.91,
  "summary": "Verified. Government College A sent this on 2026-12-22 09:30 UTC. It is signed with ML-DSA-65, the sender's key was approved and not revoked, and the contents match the signed fingerprint.",
  "checks": [
    {"id": "CHK-01", "name": "structure", "status": "pass", "detail": "Package parsed; manifest matches."},
    {"id": "CHK-05", "name": "issuer_key_trusted", "status": "pass", "detail": "Key 7a2e… valid 2026-12-01..2027-12-01, directory signature valid."},
    {"id": "CHK-06", "name": "key_transparency", "status": "warn", "detail": "First contact: head stored (size 17)."},
    {"id": "CHK-09", "name": "cosignatures", "status": "not_applicable", "detail": "No approval policy."}
  ],
  "report": {"profile": "LATTICE", "algorithms": {"kem": ["ML-KEM-768"], "sig": ["ML-DSA-65"]}, "timings_ms": {"decaps": 0.04, "decrypt": 0.9, "sig_verify": 0.1}}
}
```

### 6.5 External Integrations

| Integration | Direction | Authentication | Timeout / retry | Failure behaviour |
|---|---|---|---|---|
| **liboqs / `liboqs-python`** (in-process library) | backend → library | none | n/a (CPU bound; each call < 1 s except SLH-DSA signing ≤ 30 s watchdog) | Startup refuses to run without it (3.1 rule 6). Per-call exceptions become `PACKAGE_INVALID`/`CHK-xx fail`, never HTTP 500 for bad input. |
| **Cloudflare Worker proxy → D1 / R2** (E5) | backend → Worker (HTTPS) | `Authorization: Bearer CLOUD_WORKER_TOKEN` | `CLOUD_REQUEST_TIMEOUT_SECONDS` (15 s); `CLOUD_MAX_RETRIES` (3) with delays 0.5 s, 1 s, 2 s on connection errors, timeouts and HTTP 502/503/504 only; never retried after a received 4xx/5xx other than those | `503 CLOUD_UNAVAILABLE` + alert `CLOUD_UNAVAILABLE`; startup aborts if unreachable. |
| **Cloudflare Wrangler CLI** | developer → Cloudflare | `npx wrangler login` (browser OAuth) | n/a | Only used by `cloud/worker/scripts/setup.sh`. |
| **LLM or other third-party APIs** | none | — | — | The project has **no** external AI, e-mail, SMS or webhook integrations. Do not add any. |

Webhooks: none. Outbound network access from the backend occurs **only** to `CLOUD_WORKER_URL` and only when cloud mode is configured.

---

## 7. Security, Performance & Coding Conventions

### 7.1 Authentication and authorization implementation

| Topic | Exact rule |
|---|---|
| Password hashing | `argon2.PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)` (tests: `time_cost=1, memory_cost=8192, parallelism=1`). Store the encoded hash string. On login call `check_needs_rehash` and upgrade silently. Never log or return hashes. |
| Access token | JWT, `HS256`, signed with `SECRET_KEY`. Claims: `sub` (user id), `inst` (institution id), `role`, `pwd_change` (bool), `jti` (session id), `iat`, `exp`. Decode with `PyJWT` using `algorithms=["HS256"]`, `options={"require": ["sub","exp","iat","jti"]}`, `leeway=5`. After decoding, load the user and session from the database (reject inactive users, revoked or expired sessions). Tokens are kept **only in JavaScript memory** (never `localStorage`/`sessionStorage`). |
| Refresh token | 32 random bytes (`secrets.token_bytes`), base64url; cookie `pqdx_refresh` with `HttpOnly; SameSite=Strict; Path=/api/v1/auth` and `Secure` on HTTPS; only `SHA-256` hex stored. Rotation on every refresh; reuse of a revoked token revokes all sessions of the user. |
| CSRF | Bearer-token routes are not CSRF-prone (the browser never attaches the token automatically). Cookie routes (`/auth/refresh`, `/auth/logout`) require `X-Requested-With: pqdx` **and**, when an `Origin` header is present, `Origin == FRONTEND_ORIGIN`; otherwise `403 FORBIDDEN`. |
| CORS | `CORSMiddleware(allow_origins=[FRONTEND_ORIGIN], allow_credentials=True, allow_methods=["GET","POST","PUT","PATCH","DELETE","OPTIONS"], allow_headers=["Authorization","Content-Type","X-Requested-With"], expose_headers=["X-Request-Id","Content-Disposition","Retry-After","X-Duplicate-Of"], max_age=600)`. No wildcard origins. |
| Authorization | `require(permission)` dependency; permission map is the single constant `ROLE_PERMISSIONS` in `app/core/permissions.py` generated from the matrix in 1.3 (a unit test asserts every row of the matrix). Ownership checks live in services (`assert_same_institution`). |
| Unauthorized existence leaks | Foreign document/key/batch ids return `404`, not `403` (except where the table in section 6 states `FORBIDDEN_CROSS_INSTITUTION`). |
| Security headers | Middleware adds: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` on API responses; `Strict-Transport-Security: max-age=31536000` **only** over HTTPS. `frontend/index.html` ships a CSP `<meta>`: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' {API origin}; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`. |
| Rate limiting | In-process sliding window (`app/core/ratelimit.py`) keyed by IP (class `login`) or user id (`default`, `heavy`); returns `429` with `Retry-After`. State is in memory (documented limitation of AD-14). |

### 7.2 Input sanitization and validation rules

1. All request bodies are Pydantic models with `extra="forbid"`; string fields have explicit `min_length`/`max_length`; ids are validated as UUID strings; enums are `Literal`s; integers have bounds.
2. Control characters (`\x00–\x08`, `\x0b`, `\x0c`, `\x0e–\x1f`, `\x7f`) are rejected in every string field (`422`).
3. SQL: only `?` placeholders (4.4). Dynamic `ORDER BY` uses an allow-list map from public sort names to column names.
4. Filenames: sanitized per C4; never used to build filesystem paths — storage paths are derived only from ids.
5. Uploads: size, extension, MIME and magic-bytes checks (C4); multipart parser limits `max_files=200`, `max_fields=50`; request body size middleware rejects `Content-Length` above `MAX_UPLOAD_BYTES + 64 KiB` (single upload) or `MAX_BATCH_TOTAL_BYTES + 1 MiB` (batch) before reading.
6. Output encoding: React escapes by default; **no** `dangerouslySetInnerHTML`; document titles and filenames are rendered as text only; downloads use `Content-Disposition: attachment` with an RFC 5987 encoded filename.
7. JSON signed/hashed objects: only through `canonical_json`; floats rejected; unknown manifest keys rejected.
8. Cryptographic inputs: length checks before every library call (5.0.2 rule 3).
9. Logging redaction: the JSON log formatter removes values for keys matching `(?i)(password|passphrase|secret|token|authorization|cookie|private)` at any depth and truncates any string over 512 characters. Plaintext document content, secret keys and passphrases are **never** passed to logging calls (a test greps the source for `logger.*passphrase`).
10. **Strict decoding (AD-28).** Every base64url value that comes from a package, header, manifest, bundle, proof or request is decoded with `pqdx_core.canonical.b64u_decode`, every hex value with `hex_decode`. `bytes.fromhex`, `binascii.unhexlify`, `base64.b64decode` and `base64.urlsafe_b64decode` MUST NOT be applied to protocol data (`tests/unit/test_layering.py` greps for them outside `pqdx_core/canonical.py`). Canonical forms only: no padding, whitespace, non-zero trailing bits or upper-case hex; anything else is rejected as malformed (fail closed).
11. **Public-metadata-only outputs.** Risk assessments, the Quantum Exposure Score, the CBOM and fuzz reports are built from allow-listed fields (algorithm names, key ids, fingerprints, profile ids, sizes, counts, hashes, timestamps). They never contain key material, passphrases, plaintext, document titles, file names or user e-mail addresses; test `SEC-A10-03` scans every exported CBOM for such content.

### 7.3 Secrets and key handling

- `.env`, `keystore/`, `data/`, `logs/` are in `.gitignore`; a pre-commit check (`scripts/check_no_secrets.py`) fails if a file under `keystore/` or any `*.keyfile.json` is staged.
- Key files: `0600`, directories `0700`; vault refuses looser modes (`KEYFILE_PERMISSIONS`). Argon2id parameters 64 MiB / 3 / 1 in normal use.
- Passphrases: minimum 12 characters, never stored; the *Unlock* request body is excluded from request logging.
- The `PLATFORM_KEY_PASSPHRASE` environment variable exists only for the prototype's unattended platform keys; the report states that production would use an HSM or managed key service.
- Backups (documented in the user guide): copy `keystore/` and `data/` together; a lost passphrase means the key is unrecoverable by design.

### 7.4 Cryptographic hygiene (hard rules)

1. Use only the algorithms, names and parameters of section 5.0.2/5.0.5. Never fall back to another algorithm when one is unavailable — mark the profile disabled.
2. Never reuse a (key, nonce) pair: the only AES-GCM keys are per-document DEKs (random) and per-wrap KEKs (HKDF output); nonces come from `os.urandom` (wrap) or the prefix+counter scheme (chunks).
3. Compare secrets and tags only through library calls or `hmac.compare_digest`. Never use `==` on MACs/tokens (hash comparisons of public values may use `==`).
4. Random values only from `os.urandom` / `secrets`. Never `random`.
5. The tag check precedes any use of plaintext: decrypted bytes are not exposed until the chunk authenticates (inherent in `AESGCM.decrypt`).
6. A verifier **fails closed**: any exception inside a check yields `fail` for that check, never `pass`.
7. All `verify` paths return `False`/`fail` on malformed input rather than raising to the client.
8. Do not add compression before encryption.
9. **Seals are append-only and never produced from unverified rows.** An audit epoch is sealed only after `verify_epoch_entries` returns `ok` for its rows; `audit_epochs` and `risk_models` rows are never updated or deleted by application code (the repository module exposes no `update_*` or `delete_*` function for them).
10. Attack operators (fuzzer, attack simulations) work only on sandbox objects or documented auto-restoring rows; they never run against real keys, real packages or real storage outside `DEMO_MODE` rules.

### 7.5 Performance targets (reference machine: Intel Core i3-N305, 8 GB RAM, Ubuntu 24.10, liboqs backend, SQLite, local storage)

| Operation | Target |
|---|---|
| `POST /auth/login` | p95 ≤ 600 ms (Argon2 dominated) |
| Prepare (1 recipient) | p95 ≤ 100 ms |
| Send 1 MiB, 1 recipient, profile 2 | p95 ≤ 400 ms (excluding SLH-DSA profiles) |
| Verify 1 MiB, profile 2 | p95 ≤ 300 ms |
| Verify with profile 4/5 (SLH-DSA) | p95 ≤ 3,000 ms |
| Batch of 100 × 20 KiB documents (A5) | total ≤ 20 s |
| Audit append | p95 ≤ 20 ms (SQLite) |
| Seal one audit epoch of 100 entries (including one ML-DSA-65 signature) | p95 ≤ 100 ms |
| Verify one audit inclusion proof (hash path only, 100-entry epoch) | ≤ 1 ms; with the ML-DSA-65 seal signature ≤ 50 ms |
| `GET /audit/epochs/proof` | p95 ≤ 100 ms |
| `POST /risk/assess` | p95 ≤ 50 ms |
| `GET /cbom` for 1,000 documents | ≤ 2 s |
| `GET /assurance/index` | p95 ≤ 100 ms |
| Fuzzer, scope `quick` (profiles 1, 2, 3; 20 random mutants) | ≤ 60 s |
| Fuzzer, scope `full` | stops at `FUZZ_MAX_SECONDS` (default 120) plus report building ≤ 30 s |
| Peak memory (RSS) during a 25 MiB send/verify (test profile) | ≤ baseline + 64 MiB + 4 × chunk size |
| Locust: 20 concurrent users, 5 minutes, SQLite | 0 responses with status ≥ 500; send p95 ≤ 1.5 s; verify p95 ≤ 1 s |
| Frontend | Initial JS ≤ 400 KB gzipped; route-level code splitting for `advanced/*`, `admin/*`, `demo/*`; Largest Contentful Paint ≤ 2.5 s on localhost |

Performance tests record results in the benchmark tables; a miss is reported in `docs/BENCHMARK_REPORT.md`, not hidden.

### 7.6 Coding standards and conventions

**Python (`backend/`)**

- Formatter/linter: `ruff` (line length 100; rule sets `E,F,I,B,UP,S,ASYNC,C4,SIM`); type checker `mypy --strict` on `pqdx_core` and `app`.
- Naming: modules and functions `snake_case`; classes `PascalCase`; constants `UPPER_SNAKE`; private helpers prefixed `_`. Pydantic models end with `Request`, `Out`, or `Item`. Repository functions are named `get_*`, `list_*`, `insert_*`, `update_*`.
- Async: all I/O in `app` is `async`. CPU-bound crypto calls go through `asyncio.to_thread`. No blocking calls in request handlers.
- Layering (enforced by `tests/unit/test_layering.py`, which parses imports): `pqdx_core` imports nothing from `app`; `routers` import `services` and `schemas` only; `services` import `repositories`, `pqdx_core`, other services; `repositories` import `db` only.
- Errors: services raise `ApiError(code, message, details)`; never raise `HTTPException` outside `core/errors.py`. No bare `except:`; `except Exception` only at documented fail-closed points, always logging the exception class (not its message when it may contain secrets).
- Public functions in `pqdx_core` have docstrings stating inputs, outputs and failure modes.
- Global state is limited to: settings, DB/storage singletons, `KeyVault`, rate limiter, audit/tlog locks, algorithm registry — all created in `lifespan` and held on `app.state`.
- Dates: only `app.core.clock`. IDs: only `new_id()`.

**TypeScript (`frontend/`)**

- `strict: true`; ESLint (`@typescript-eslint/recommended`, `react-hooks`); Prettier (100 cols, single quotes, trailing commas). No `any` (use `unknown` + zod parsing at the API boundary).
- Components `PascalCase.tsx`, hooks `useThing.ts`, API modules `api/<router>.ts`. One component per file; pages under `pages/`. Server state only through TanStack Query; query keys `[resource, params]` (e.g., `['documents', 'inbox', filters]`). Mutations invalidate affected keys. No global store library.
- Types mirror section 6.2 exactly (`src/types/api.ts`), validated with zod in dev builds.
- Every page implements the loading/empty/error/success states of 5.1 with shared components.
- Accessibility lint: `eslint-plugin-jsx-a11y` (error level).

**Git/commits**: Conventional Commits (`feat(A5): …`), one feature ID per commit where possible; `main` always green.

### 7.7 Guardrails — what AI agents and developers MUST NOT do

1. **Do not invent or modify cryptography.** No custom ciphers, KEMs, signatures, hash constructions, nonce schemes or combiners beyond those specified. Do not "optimise" the reference code in 5.0.3/5.0.8/5.0.9/5.0.10 or in the reference modules of A9, A10 and A11.
2. Do not implement N1 or N2, and do not import `kyber_py` or `dilithium_py` outside `scripts/pqdx_benchmark.py`.
3. Do not accept pre-standard algorithm names (`Kyber*`, `Dilithium*`, `SPHINCS+*`) anywhere.
4. Do not store private keys, passphrases, plaintext documents or secret material in the database, logs, API responses, frontend storage, R2, or D1.
5. Do not weaken, skip or mock signature/tag verification — not even "temporarily" or "in tests". Tests use real keys generated with low-cost Argon2 parameters.
6. Do not replace failures with fallbacks to classical algorithms.
7. Do not use floats in signed data; do not serialize signed data with anything other than `canonical_json`.
8. Do not use an ORM, string-formatted SQL, or `SELECT *` in repositories.
9. Do not add third-party services, analytics, telemetry, e-mail, or LLM calls.
10. Do not store access tokens in `localStorage`/`sessionStorage`/cookies readable by JavaScript.
11. Do not hide permission checks only in the UI; every route must declare `require(<permission code>)`.
12. Do not modify applied migration files; add a new numbered file.
13. Do not write to R2 anything except encrypted packages (`packages/<institution_id>/<document_id>.pqdx`).
14. Do not call liboqs objects from multiple threads or share one instance.
15. Do not leave `TODO`, `FIXME`, commented-out code, `print` debugging, or `pass` stubs in committed code.
16. Do not mark a task done unless its Definition-of-Done checklist (section 8.5) passes.
17. Do not claim "quantum-proof" or "certified" anywhere in UI text, reports or code comments; use "post-quantum" and "research prototype".
18. Do not run Locust or benchmarks against the cloud backend or against real data.
19. Do not auto-run destructive demo actions outside `DEMO_MODE` or without the documented restore.
20. Do not seal an audit epoch from rows that fail verification, and do not delete, edit or re-sign a stored seal or risk model (A9, A10).
21. Do not decode protocol hex or base64url data with `bytes.fromhex` or the `base64` module; use `hex_decode` / `b64u_decode` (AD-28).
22. Do not run the fuzzer or any mutation operator against the real database, keystore or package storage (A11).
23. Do not show the Quantum Exposure Score without its two bounds, present Mosca assumptions as facts, call the CBOM a schema-valid CycloneDX file, or state that fuzzing proves the absence of flaws (A10, A11).

---

## 8. Testing & Validation Strategy

**Tooling**: backend `pytest` + `pytest-asyncio` (mode `auto`) + `hypothesis`; HTTP tests with `httpx.AsyncClient(transport=ASGITransport(app))`; frontend `vitest` + Testing Library; end-to-end `Playwright` against the running dev servers with the seeded demo data; load `Locust`.

**Fixtures (`backend/tests/conftest.py`)**: `settings_test` (loads `.env.test`), `db` (fresh migrated SQLite per test), `storage` (temp dir), `app_client` (ASGI client with platform bootstrapped using Argon2 `time_cost=1, memory_kib=8192`), `make_institution(slug, approved=True)`, `make_user(inst, role)`, `make_keys(inst, profile_ids=[1,2,3,6,7])` (+4/5 if available), `login(user) -> headers`, `unlock(user, key_ids)`, `sample_file(size)`, and `frozen_clock` (set/advance time). Tests marked `@pytest.mark.pq` require liboqs and are skipped (reported as skipped, never silently passed) if an algorithm is unavailable.

**Coverage gates**: `pqdx_core` ≥ 95 % line coverage, `app` ≥ 85 %, frontend components ≥ 70 %. `make test` fails below the gates.

### 8.1 Reference tests (verified) — `backend/tests/ref/test_ref.py`

Copy unchanged. They test canonical encoding, the Merkle engine (inclusion for every leaf of every tree size 1–40, consistency for every `(m, n)` with `n ≤ 40`, history rewrite detection), KEK derivation and wrapping, chunk attacks (reorder, duplicate, removal, truncation, extra record, bit flip, wrong document, wrong manifest hash, wrong chunk count, empty payload) and key files (round trip, wrong passphrase, modified metadata, KDF-parameter abuse). The file also contains the strict-decoding tests added in revision 1.1.0 (`b64u_decode` rejects padding, whitespace, a length ≡ 1 mod 4, characters outside the alphabet and non-zero trailing bits; `hex_decode` rejects upper case and odd length). All 109 tests of this file must pass before any other work starts.

```python
import hashlib, os, random, struct
import pytest
from cryptography.exceptions import InvalidTag
from pqdx_core.canonical import canonical_json, build_signed_message, b64u_encode, b64u_decode, hex_decode, lp
from pqdx_core.merkle import (leaf_hash, root_from_leaf_hashes, audit_path, verify_inclusion, consistency_proof,
                        verify_consistency, EMPTY_ROOT)
from pqdx_core.envelope_core import (derive_kek, wrap_dek, unwrap_dek, split_plaintext, encrypt_chunks, decrypt_chunks)


def test_canonical_json():
    assert canonical_json({"b": 1, "a": [1, {"d": "é", "c": None}]}) == '{"a":[1,{"c":null,"d":"é"}],"b":1}'.encode()
    with pytest.raises(ValueError):
        canonical_json({"x": 1.5})
    with pytest.raises(ValueError):
        canonical_json({"x": [float("nan")]})


def test_b64u_roundtrip():
    for n in range(0, 40):
        d = os.urandom(n)
        assert b64u_decode(b64u_encode(d)) == d


@pytest.mark.parametrize("bad", ["AAAAAA=", "AA\nAAA", "AAAA AAAA", "AA*AAA", "A", "AAAAA", "AAAAAB", "AA+/", "AA==", "é"])
def test_b64u_decode_rejects_non_canonical_forms(bad):
    with pytest.raises(ValueError):
        b64u_decode(bad)


def test_b64u_decode_accepts_canonical_three_byte_group():
    assert b64u_decode("AAAB") == b"\x00\x00\x01"


def test_b64u_decode_rejects_trailing_bit_malleability():
    # "AA" decodes to one zero byte; "AB" has a non-zero unused trailing bit and must NOT decode to the same byte.
    assert b64u_decode("AA") == b"\x00"
    with pytest.raises(ValueError):
        b64u_decode("AB")


def test_hex_decode_is_strict():
    assert hex_decode("00ff") == b"\x00\xff"
    assert hex_decode("") == b""
    assert hex_decode("ab" * 32, 32) == bytes.fromhex("ab" * 32)
    for bad in ["00FF", "0g", "abc", "ab cd", "0xab", "ab\n", " ab"]:
        with pytest.raises(ValueError):
            hex_decode(bad)
    with pytest.raises(ValueError):
        hex_decode("ab" * 31, 32)


def test_signed_message_is_domain_separated():
    m = b"manifest"
    a = build_signed_message(b"manifest/v2", b"ctx1", m)
    assert a != build_signed_message(b"cosign/v2", b"ctx1", m)
    assert a != build_signed_message(b"manifest/v2", b"ctx2", m)
    assert a != build_signed_message(b"manifest/v2", b"ctx1", m + b"x")


@pytest.mark.parametrize("n", list(range(1, 41)))
def test_inclusion_all_leaves(n):
    lh = [leaf_hash(b"e%d" % i) for i in range(n)]
    root = root_from_leaf_hashes(lh)
    for i in range(n):
        p = audit_path(i, lh)
        assert verify_inclusion(lh[i], i, n, p, root)
        # negative: wrong index / wrong leaf / wrong size / tampered path
        if n > 1:
            assert not verify_inclusion(lh[i], (i + 1) % n, n, p, root) or (i + 1) % n == i
        assert not verify_inclusion(leaf_hash(b"x"), i, n, p, root)
        if p:
            bad = list(p); bad[0] = bytes(32)
            assert not verify_inclusion(lh[i], i, n, bad, root)
            assert not verify_inclusion(lh[i], i, n, p[:-1], root)


def test_inclusion_proof_length_log():
    n = 1000
    lh = [leaf_hash(b"e%d" % i) for i in range(n)]
    assert max(len(audit_path(i, lh)) for i in range(0, n, 37)) <= 10


@pytest.mark.parametrize("n", list(range(1, 41)))
def test_consistency_all_pairs(n):
    lh = [leaf_hash(b"e%d" % i) for i in range(n)]
    second_root = root_from_leaf_hashes(lh)
    for m in range(1, n + 1):
        first_root = root_from_leaf_hashes(lh[:m])
        proof = consistency_proof(m, lh)
        assert verify_consistency(m, n, first_root, second_root, proof)
        if m < n:
            assert not verify_consistency(m, n, bytes(32), second_root, proof)
            assert not verify_consistency(m, n, first_root, bytes(32), proof)
            bad = list(proof); bad[-1] = bytes(32)
            assert not verify_consistency(m, n, first_root, second_root, bad)
            assert not verify_consistency(m, n, first_root, second_root, proof + [bytes(32)])


def test_rewrite_history_detected():
    lh = [leaf_hash(b"e%d" % i) for i in range(12)]
    old_root = root_from_leaf_hashes(lh[:7])
    forged = list(lh); forged[2] = leaf_hash(b"evil")
    new_root = root_from_leaf_hashes(forged)
    proof = consistency_proof(7, forged)
    assert not verify_consistency(7, 12, old_root, new_root, proof)


def test_empty_root():
    assert root_from_leaf_hashes([]) == EMPTY_ROOT == hashlib.sha3_256(b"").digest()


def test_kek_wrap_roundtrip_and_binding():
    ss = [os.urandom(32), os.urandom(32)]; cts = [os.urandom(32), os.urandom(1088)]; pks = [os.urandom(32), os.urandom(1184)]
    kek = derive_kek(ss, "HYBRID", "doc1", "A", "B", "keyB", cts, pks)
    assert len(kek) == 32
    assert kek != derive_kek(ss, "LATTICE", "doc1", "A", "B", "keyB", cts, pks)
    assert kek != derive_kek(ss, "HYBRID", "doc2", "A", "B", "keyB", cts, pks)
    assert kek != derive_kek(ss, "HYBRID", "doc1", "A", "B", "keyB", [cts[0], os.urandom(1088)], pks)
    dek, nonce = os.urandom(32), os.urandom(12)
    w = wrap_dek(kek, dek, "doc1", "B", nonce)
    assert len(w) == 48 and unwrap_dek(kek, w, "doc1", "B", nonce) == dek
    with pytest.raises(InvalidTag):
        unwrap_dek(kek, w, "doc1", "C", nonce)


@pytest.mark.parametrize("size", [0, 1, 255, 256, 257, 1000, 4096])
def test_chunk_roundtrip(size):
    dek, pre, mh = os.urandom(32), os.urandom(4), hashlib.sha256(b"m").digest()
    data = os.urandom(size)
    chunks = split_plaintext(data, 256)
    payload = b"".join(encrypt_chunks(dek, pre, "doc", mh, chunks))
    out = b"".join(decrypt_chunks(dek, pre, "doc", mh, payload, len(chunks)))
    assert out == data


def _records(payload):
    off, recs = 0, []
    while off < len(payload):
        (n,) = struct.unpack(">I", payload[off:off + 4]); recs.append(payload[off:off + 4 + n]); off += 4 + n
    return recs


def test_chunk_attacks_rejected():
    dek, pre, mh = os.urandom(32), os.urandom(4), hashlib.sha256(b"m").digest()
    chunks = split_plaintext(os.urandom(256 * 5), 256)
    recs = _records(b"".join(encrypt_chunks(dek, pre, "doc", mh, chunks)))
    assert len(recs) == 5

    def run(rs, count=5, doc="doc", mhash=mh):
        return b"".join(decrypt_chunks(dek, pre, doc, mhash, b"".join(rs), count))
    run(recs)
    with pytest.raises(InvalidTag):            # reorder
        run([recs[1], recs[0]] + recs[2:])
    with pytest.raises(InvalidTag):            # duplicate
        run(recs[:2] + [recs[1]] + recs[2:], 6)
    with pytest.raises(InvalidTag):            # remove middle
        run(recs[:2] + recs[3:], 4)
    with pytest.raises(InvalidTag):            # truncate at a chunk boundary (drop last)
        run(recs[:-1], 4)
    with pytest.raises((ValueError, InvalidTag)):  # truncate inside a record
        run(recs[:-1] + [recs[-1][:-3]])
    with pytest.raises(InvalidTag):            # append extra record
        run(recs + [recs[0]], 6)
    bad = bytearray(recs[2]); bad[10] ^= 1
    with pytest.raises(InvalidTag):            # bit flip
        run(recs[:2] + [bytes(bad)] + recs[3:])
    with pytest.raises(InvalidTag):            # other document id
        run(recs, doc="other")
    with pytest.raises(InvalidTag):            # other manifest hash
        run(recs, mhash=hashlib.sha256(b"x").digest())
    with pytest.raises(ValueError):            # wrong expected chunk count
        run(recs, count=4)
    with pytest.raises(ValueError):            # empty payload
        run([], 1)


# ---------------- key files ----------------
from pqdx_core.keyfile import encrypt_keyfile, decrypt_keyfile, InvalidPassphrase, KeyfileError


def test_keyfile_roundtrip_and_failures():
    sk = os.urandom(4032)
    kf = encrypt_keyfile(sk, "correct horse battery", "k1", "ML-DSA-65", "sig", time_cost=1, memory_kib=8192)
    assert decrypt_keyfile(kf, "correct horse battery") == sk
    with pytest.raises(InvalidPassphrase):
        decrypt_keyfile(kf, "wrong passphrase!!")
    for field, value in (("key_id", "k2"), ("algorithm", "ML-DSA-87"), ("purpose", "kem")):
        bad = dict(kf); bad[field] = value
        with pytest.raises(InvalidPassphrase):
            decrypt_keyfile(bad, "correct horse battery")
    bad = dict(kf); bad["kdf"] = dict(kf["kdf"], memory_kib=10 ** 7)
    with pytest.raises(KeyfileError):
        decrypt_keyfile(bad, "correct horse battery")
    with pytest.raises(KeyfileError):
        decrypt_keyfile({"format": "x"}, "correct horse battery")
    with pytest.raises(ValueError):
        encrypt_keyfile(sk, "short", "k1", "ML-DSA-65", "sig")
```

**Reference tests of A9, A10 and A11 (verified) — `backend/tests/ref/test_ref_assurance.py`.** Copy unchanged. 34 tests covering: epoch seals and event proofs for epoch sizes 1, 2, 3, 7, 8 and 100 (every leaf), every tamper case of a proof (entry, seal, path, index, count), seal-chain validation (gap, broken root link, bad genesis), the seal-monitor progress states (`first_contact`, `same`, `advanced`, `rollback`, `fork`), epoch-versus-rows verification, the linear-chain baseline; the static algorithm tables, weight helpers, integer log-scale normalisation, scoring determinism and presets, the Pareto front; risk-model validation, Mosca tiers, the advisor (a 30-year medical report blocks `CLASSICAL`, a circular gets `CLASSICAL`, a financial statement gets `LATTICE`, emergency-mode intersection, no-compliant case, urgency and large-file rules, measured-versus-static metrics), exposure maths, the two exposure bounds, CBOM determinism and absence of secrets; the 22-operator catalogue, deterministic bit-flip positions, mutation helpers, verdict classification, matrix folding and the report hash. All 34 must pass (total of both reference files: 143).

```python
import copy
import hashlib
import math
import re

import pytest

from pqdx_core.canonical import canonical_json
from pqdx_core.audit_epoch import (ZERO_HASH_HEX, build_seal_body, check_seal_progress, entry_hash_hex, make_event_proof,
                             synthetic_log, verify_epoch_entries, verify_event_proof, verify_linear_chain, verify_seal_chain)
from pqdx_core.scoring import (log2_milli, PROFILES, WEIGHT_PRESETS, apply_urgency, maturity_points, normalise_weights, pareto_front,
                         score_profiles, security_points, shift_size_weight_if_negligible, static_latency_us,
                         static_metrics, static_size_bytes)
from pqdx_core.risk import (DEFAULT_MODEL, DOCUMENT_TYPES, assess, band, build_cbom, cbom_hash_hex, check_choice, exposure,
                      exposure_permille, mosca, validate_model)
from pqdx_core.fuzz_core import (OPERATORS, bitflip_positions, build_matrix, classify, flip_bit, report_hash_hex, swap_ranges,
                           truncation_offsets, worst_verdict)

ALL = list(PROFILES)
NOW = "2026-12-22T09:30:00.000000Z"


# ============================ A9: epoch seals ============================

def _seal(entries, epoch_no=1, prev_root=ZERO_HASH_HEX):
    return build_seal_body(epoch_no=epoch_no, first_seq=entries[0]["seq"], entry_hashes_hex=[e["entry_hash_hex"] for e in entries],
                           prev_epoch_root_hex=prev_root, sealed_at=NOW)


def test_entry_hash_matches_documented_formula():
    e = synthetic_log(1)[0]
    body = {k: e[k] for k in ("seq", "id", "ts", "actor_user_id", "actor_institution_id", "event_type", "entity_type", "entity_id", "payload", "prev_hash_hex")}
    assert e["entry_hash_hex"] == hashlib.sha256(canonical_json(body)).hexdigest() == entry_hash_hex(e)
    assert e["prev_hash_hex"] == "0" * 64


@pytest.mark.parametrize("n", [1, 2, 3, 7, 8, 100])
def test_every_event_has_a_valid_proof_of_logarithmic_size(n):
    log = synthetic_log(n)
    seal = _seal(log)
    hashes = [e["entry_hash_hex"] for e in log]
    assert seal["leaf_count"] == n and seal["last_seq"] == n and seal["chain_head_hex"] == hashes[-1]
    for e in log:
        proof = make_event_proof(seal, hashes, e["seq"])
        assert verify_event_proof(e, seal, proof) == (True, "ok")
        assert len(proof["path_hex"]) <= max(1, math.ceil(math.log2(n))) if n > 1 else proof["path_hex"] == []


def test_event_proof_rejects_every_tampering():
    log = synthetic_log(20)
    seal = _seal(log)
    hashes = [e["entry_hash_hex"] for e in log]
    e, proof = log[5], make_event_proof(seal, hashes, 6)
    assert verify_event_proof(e, seal, proof)[0]
    # 1 payload changed, hash left alone
    bad = copy.deepcopy(e); bad["payload"] = {"n": 999}
    assert verify_event_proof(bad, seal, proof) == (False, "entry_hash_mismatch")
    # 2 payload changed AND the attacker recomputes the entry hash: the Merkle root no longer matches
    bad["entry_hash_hex"] = entry_hash_hex(bad)
    assert verify_event_proof(bad, seal, proof) == (False, "inclusion_failed")
    # 3 wrong position / count / sibling
    assert verify_event_proof(e, seal, {**proof, "leaf_index": proof["leaf_index"] + 1}) == (False, "leaf_index_mismatch")
    assert verify_event_proof(e, seal, {**proof, "leaf_count": 21}) == (False, "leaf_count_mismatch")
    swapped = {**proof, "path_hex": [proof["path_hex"][1], proof["path_hex"][0]] + proof["path_hex"][2:]}
    assert verify_event_proof(e, seal, swapped) == (False, "inclusion_failed")
    # 4 non-canonical hex in the path (upper case) is rejected, not silently accepted
    upper = {**proof, "path_hex": [proof["path_hex"][0].upper()] + proof["path_hex"][1:]}
    assert verify_event_proof(e, seal, upper) == (False, "path_invalid")
    # 5 an event from another epoch / forged seal fields
    other = synthetic_log(5, start_seq=500)[0]
    assert verify_event_proof(other, seal, proof) == (False, "seq_out_of_range")
    forged = {**seal, "merkle_root_hex": "00" * 32}
    assert verify_event_proof(e, forged, proof) == (False, "inclusion_failed")
    assert verify_event_proof(e, {**seal, "extra": 1}, proof) == (False, "seal_malformed")
    assert verify_event_proof(e, {**seal, "leaf_count": 3}, proof) == (False, "seal_malformed")


def test_make_event_proof_refuses_inconsistent_inputs():
    log = synthetic_log(10)
    seal = _seal(log)
    hashes = [e["entry_hash_hex"] for e in log]
    with pytest.raises(ValueError):
        make_event_proof(seal, hashes, 11)
    tampered = list(hashes); tampered[3] = "11" * 32
    with pytest.raises(ValueError):
        make_event_proof(seal, tampered, 4)


def test_seal_chain_rules():
    log = synthetic_log(250)
    s1 = _seal(log[:100], 1)
    s2 = _seal(log[100:200], 2, s1["merkle_root_hex"])
    s3 = _seal(log[200:], 3, s2["merkle_root_hex"])
    assert verify_seal_chain([s1, s2, s3]) == (True, "ok")
    assert verify_seal_chain([s2, s3]) == (True, "ok")           # a window that starts later is fine
    assert verify_seal_chain([]) == (False, "empty")
    assert verify_seal_chain([s1, s3]) == (False, "epoch_gap")
    gap = _seal(log[110:200], 2, s1["merkle_root_hex"])
    assert verify_seal_chain([s1, gap]) == (False, "seq_gap")
    relinked = _seal(log[100:200], 2, "ab" * 32)
    assert verify_seal_chain([s1, relinked]) == (False, "root_link_broken")
    assert verify_seal_chain([_seal(log[:100], 1, "ab" * 32)]) == (False, "genesis_invalid")
    assert verify_seal_chain([_seal(log[1:100], 1)]) == (False, "genesis_invalid")


def test_monitor_progress_decisions():
    log = synthetic_log(30)
    a = _seal(log[:10], 1)
    b = _seal(log[10:20], 2, a["merkle_root_hex"])
    forked = _seal(synthetic_log(10, start_seq=1, prev_hash_hex="ff" * 32), 1)
    assert check_seal_progress(None, a) == "first_contact"
    assert check_seal_progress(a, a) == "same"
    assert check_seal_progress(a, b) == "advanced"
    assert check_seal_progress(b, a) == "rollback"
    assert check_seal_progress(a, forked) == "fork"


def test_verify_epoch_entries_against_stored_rows():
    log = synthetic_log(30)
    s1, s2 = _seal(log[:10], 1), _seal(log[10:], 2)
    assert verify_epoch_entries(s1, log[:10], None) == (True, "ok")
    assert verify_epoch_entries(s2, log[10:], log[9]["entry_hash_hex"]) == (True, "ok")
    assert verify_epoch_entries(s2, log[10:], "00" * 32) == (False, "chain_link_broken")
    bad = copy.deepcopy(log[:10]); bad[4]["payload"] = {"n": 0}
    assert verify_epoch_entries(s1, bad, None) == (False, "entry_hash_mismatch")
    assert verify_epoch_entries(s1, log[:9], None) == (False, "entry_count")
    rehashed = copy.deepcopy(log[:10]); rehashed[4]["payload"] = {"n": 0}
    for i in range(4, 10):   # attacker rewrites the chain from the changed row onward
        if i > 4:
            rehashed[i]["prev_hash_hex"] = rehashed[i - 1]["entry_hash_hex"]
        rehashed[i]["entry_hash_hex"] = entry_hash_hex(rehashed[i])
    assert verify_epoch_entries(s1, rehashed, None)[1] in ("head_mismatch", "root_mismatch")


def test_linear_chain_baseline_finds_first_bad_entry():
    log = synthetic_log(1000)
    assert verify_linear_chain(log) == (True, None)
    bad = copy.deepcopy(log); bad[417]["payload"] = {"n": -1}
    assert verify_linear_chain(bad) == (False, 418)
    assert verify_linear_chain(log[500:], log[499]["entry_hash_hex"]) == (True, None)


def test_proof_size_is_independent_of_log_length():
    sizes = []
    for n_epochs_events in (100, 100):          # the epoch size is fixed; the log may be arbitrarily long
        log = synthetic_log(n_epochs_events)
        seal = _seal(log)
        sizes.append(len(make_event_proof(seal, [e["entry_hash_hex"] for e in log], 50)["path_hex"]))
    assert sizes == [7, 7]


# ============================ scoring (shared by A10 and A11) ============================

def test_static_tables_have_the_documented_values():
    assert {p: security_points(p) for p in ALL} == {1: 0, 2: 48, 3: 68, 4: 16, 5: 68, 6: 16, 7: 80}
    assert {p: maturity_points(p) for p in ALL} == {1: 100, 2: 100, 3: 70, 4: 50, 5: 50, 6: 100, 7: 100}
    assert static_size_bytes(1) == 104 and static_size_bytes(2) == 1088 + 3309 and static_size_bytes(5) == 1088 + 9042 + 3309 + 7856
    assert static_latency_us(4) > 100 * static_latency_us(2)    # SLH-DSA signing dominates


def test_integer_log2_is_accurate_and_monotonic():
    for v in (1, 2, 3, 100, 1088, 4397, 21295, 151500, 10**9):
        assert abs(log2_milli(v) - math.log2(v) * 1000) < 3
    assert [log2_milli(v) for v in (1, 2, 4, 1024)] == [0, 1000, 2000, 10000]
    with pytest.raises(ValueError):
        log2_milli(0)


def test_weights_helpers():
    assert all(sum(w.values()) == 100 for w in WEIGHT_PRESETS.values())
    assert normalise_weights({"security": 1, "maturity": 1, "size": 1, "latency": 1}) == {"security": 25, "maturity": 25, "size": 25, "latency": 25}
    assert sum(normalise_weights({"security": 1, "maturity": 1, "size": 1, "latency": 0}).values()) == 100
    for bad in ({"security": 1}, {"security": -1, "maturity": 1, "size": 1, "latency": 1}, {"security": 0, "maturity": 0, "size": 0, "latency": 0},
                {"security": 1.5, "maturity": 1, "size": 1, "latency": 1}):
        with pytest.raises(ValueError):
            normalise_weights(bad)
    w = apply_urgency(WEIGHT_PRESETS["balanced"], "urgent")
    assert w["security"] == 20 and w["latency"] == 40 and sum(w.values()) == 100
    assert apply_urgency(WEIGHT_PRESETS["balanced"], "normal") == WEIGHT_PRESETS["balanced"]
    with pytest.raises(ValueError):
        apply_urgency(WEIGHT_PRESETS["balanced"], "later")
    big = shift_size_weight_if_negligible(WEIGHT_PRESETS["balanced"], 21295, 10_000_000)
    assert big["size"] == 0 and big["security"] == 60 and sum(big.values()) == 100
    assert shift_size_weight_if_negligible(WEIGHT_PRESETS["balanced"], 21295, 100_000) == WEIGHT_PRESETS["balanced"]


def test_scores_are_deterministic_and_respond_to_presets():
    metrics = {p: static_metrics(p) for p in ALL}
    arch = score_profiles(metrics, WEIGHT_PRESETS["archival"])
    bulk = score_profiles(metrics, WEIGHT_PRESETS["bulk"])
    assert arch == score_profiles(metrics, WEIGHT_PRESETS["archival"])
    assert all(0 <= r["score"] <= 1000 for r in arch + bulk)
    assert arch[-1]["profile_id"] in (1, 4) and arch[0]["profile_id"] in (3, 7, 2)      # security-heavy: classical at the bottom
    assert bulk[0]["profile_id"] == 1                                                 # cost-heavy: classical on top
    assert {bulk[-1]["profile_id"], bulk[-2]["profile_id"]} == {4, 5}                 # SLH-DSA profiles are slowest and largest
    assert score_profiles({}, WEIGHT_PRESETS["balanced"]) == []
    with pytest.raises(ValueError):
        score_profiles(metrics, {"security": 50, "maturity": 0, "size": 0, "latency": 0})
    single = score_profiles({2: static_metrics(2)}, WEIGHT_PRESETS["balanced"])
    assert single[0]["norm"]["size"] == 1000 and single[0]["norm"]["latency"] == 1000


def test_pareto_front_excludes_dominated_profiles():
    front = pareto_front({p: static_metrics(p) for p in ALL})
    assert 1 in front and 2 in front and 7 in front
    assert 4 not in front and 5 not in front      # NONLATTICE and CROSS_DUAL are dominated by LATTICE / HYBRID on all three axes
    assert front == sorted(front)


# ============================ A10: Mosca, advisor, exposure, CBOM ============================

def test_default_model_is_valid_and_invalid_models_are_rejected():
    validate_model(DEFAULT_MODEL)
    assert set(DEFAULT_MODEL["shelf_life_years"]) == set(DOCUMENT_TYPES) == set(DEFAULT_MODEL["sensitivity"])
    for patch in ({"threat_horizon_years": 0}, {"migration_years": -1}, {"extreme_margin_years": 101}, {"version": 0},
                  {"shelf_life_years": {"circular": 2}}, {"sensitivity": {**DEFAULT_MODEL["sensitivity"], "circular": 0}},
                  {"threat_horizon_years": True}):
        with pytest.raises(ValueError):
            validate_model({**DEFAULT_MODEL, **patch})


def test_mosca_inequality_and_tiers():
    assert mosca(2, 3, 10, 10)["tier"] == 0 and not mosca(2, 3, 10, 10)["at_risk"]
    assert mosca(7, 3, 10, 10)["tier"] == 0                      # X + Y == Z is not at risk (strict inequality)
    assert mosca(8, 3, 10, 10) == {"x_years": 8, "y_years": 3, "z_years": 10, "sum_years": 11, "at_risk": True, "tier": 1, "margin_years": 1}
    assert mosca(16, 3, 10, 10)["tier"] == 1 and mosca(17, 3, 10, 10)["tier"] == 2


def test_advisor_blocks_classical_for_a_thirty_year_medical_record():
    a = assess(DEFAULT_MODEL, document_type="medical_report", shelf_life_years=None, urgency="normal", size_bytes=50_000,
               allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    assert a["mosca"]["x_years"] == 30 and a["mosca"]["tier"] == 2 and a["mosca"]["at_risk"]
    assert a["candidates"] == [3, 5, 7]
    reasons = {b["profile_id"]: b["reason"] for b in a["blocked"]}
    assert reasons[1] == "MOSCA_CLASSICAL_BLOCKED" and reasons[2] == "MOSCA_NEEDS_DEFENSE_IN_DEPTH"
    assert reasons[6] == reasons[4] == "MOSCA_STRENGTH_BELOW_FLOOR"
    assert a["recommended_profile_id"] == 7 and a["weights_preset"] == "archival"
    assert check_choice(a, 1) == {"ok": False, "reason": "MOSCA_CLASSICAL_BLOCKED"}
    assert check_choice(a, 7) == {"ok": True, "reason": "ok"}
    assert check_choice(a, 99) == {"ok": False, "reason": "NOT_ENABLED"}
    assert canonical_json(a)        # no floats anywhere


def test_advisor_low_risk_document_picks_the_cheapest_profile():
    a = assess(DEFAULT_MODEL, document_type="circular", shelf_life_years=None, urgency="normal", size_bytes=10_000,
               allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    assert a["mosca"]["tier"] == 0 and a["candidates"] == ALL and a["weights_preset"] == "cost_first"
    assert a["recommended_profile_id"] == 1


def test_advisor_tier_one_and_policy_intersection():
    fin = assess(DEFAULT_MODEL, document_type="financial_statement", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                 allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    assert fin["mosca"]["tier"] == 1 and fin["candidates"] == [2, 3, 5, 7] and fin["recommended_profile_id"] == 2
    assert fin["weights_preset"] == "standard"
    emergency = assess(DEFAULT_MODEL, document_type="financial_statement", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                       allowed_profile_ids=[4, 5], enabled_profile_ids=ALL)
    assert emergency["candidates"] == [5] and emergency["recommended_profile_id"] == 5          # category floor: only the dual profile qualifies
    low_risk_emergency = assess(DEFAULT_MODEL, document_type="circular", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                                allowed_profile_ids=[4, 5], enabled_profile_ids=ALL)
    assert low_risk_emergency["candidates"] == [4, 5]
    nothing = assess(DEFAULT_MODEL, document_type="degree_certificate", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                     allowed_profile_ids=[1, 2], enabled_profile_ids=ALL)
    assert nothing["candidates"] == [] and nothing["recommended_profile_id"] is None and nothing["ranking"] == []
    disabled = assess(DEFAULT_MODEL, document_type="circular", shelf_life_years=None, urgency="normal", size_bytes=1,
                      allowed_profile_ids=ALL, enabled_profile_ids=[1, 2, 3])
    assert {"profile_id": 4, "reason": "NOT_ENABLED"} in disabled["blocked"]


def test_advisor_urgency_size_and_measured_costs():
    base = dict(model=DEFAULT_MODEL, document_type="financial_statement", shelf_life_years=None, size_bytes=10_000,
                allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    normal = assess(urgency="normal", **base)
    urgent = assess(urgency="urgent", **base)
    assert urgent["weights"]["latency"] == normal["weights"]["latency"] + 15
    large = assess(urgency="normal", **{**base, "size_bytes": 50_000_000})
    assert large["weights"]["size"] == 0 and sum(large["weights"].values()) == 100
    cands = normal["candidates"]
    partial = {cands[0]: {"size": 1, "latency": 1}}
    assert assess(urgency="normal", measured=partial, **base)["metrics_source"] == "static"
    full = {p: {"size": static_size_bytes(p), "latency": static_latency_us(p)} for p in cands}
    assert assess(urgency="normal", measured=full, **base)["metrics_source"] == "benchmark"
    with pytest.raises(ValueError):
        assess(urgency="normal", **{**base, "shelf_life_years": 0})
    with pytest.raises(ValueError):
        assess(urgency="normal", **{**base, "document_type": "memo"})


def test_exposure_permille_and_bands():
    assert exposure_permille(30, 0, 3, 10) == 1000                       # Mosca violated: fully exposed
    assert exposure_permille(2, 0, 3, 10) == 500
    assert exposure_permille(30, 29 * 365, 3, 10) == 400                  # one year of secrecy left: (1 + 3) / 10
    assert exposure_permille(30, 10_000_000, 3, 10) == 300                # secrecy need over: only migration time remains
    assert [band(v) for v in (0, 9, 10, 39, 40, 69, 70, 100)] == ["LOW", "LOW", "MODERATE", "MODERATE", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]


def _doc(i, typ, origin_pq, current_pq, sent="2026-12-01T00:00:00.000000Z", shelf=None):
    return {"id": f"d{i}", "document_type": typ, "shelf_life_years": shelf, "sent_at": sent, "origin_pq_kem": origin_pq, "current_pq_kem": current_pq}


def test_exposure_score_bounds_and_migration():
    assert exposure(DEFAULT_MODEL, [], NOW)["qes_high"] == 0
    classical = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, False)], NOW)
    assert classical["qes_high"] == classical["qes_low"] == 100 and classical["band_high"] == "CRITICAL"
    pq = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", True, True)], NOW)
    assert pq["qes_high"] == 0 and pq["band_high"] == "LOW" and pq["top_exposed"] == []
    migrated = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, True)], NOW)
    assert migrated["qes_high"] == 100 and migrated["qes_low"] == 0 and migrated["migrated_count"] == 1
    mixed = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, False), _doc(2, "circular", False, False), _doc(3, "transcript", True, True)], NOW)
    # weights 100, 10, 80 ; exposures 1000, 500, 0  ->  (100*1000 + 10*500) / (190 * 10) = 55.26 -> 55
    assert mixed["qes_high"] == 55 and mixed["band_high"] == "HIGH" and mixed["exposed_high"] == 2
    assert [t["id"] for t in mixed["top_exposed"]] == ["d1", "d2"]
    future = exposure(DEFAULT_MODEL, [_doc(1, "circular", False, False, sent="2027-06-01T00:00:00.000000Z")], NOW)
    assert future["per_document"]["d1"]["e_high"] == 500          # a sent_at in the future never reduces the exposure
    assert canonical_json(mixed)


def _cbom_inputs():
    keys = [{"id": "k1", "purpose": "sig", "algorithm": "ML-DSA-65", "status": "active", "valid_from": "2026-01-01T00:00:00.000000Z",
             "valid_until": "2027-01-01T00:00:00.000000Z", "fingerprint_hex": "ab" * 32},
            {"id": "k0", "purpose": "kem", "algorithm": "X25519", "status": "revoked", "valid_from": "2025-01-01T00:00:00.000000Z",
             "valid_until": "2026-01-01T00:00:00.000000Z", "fingerprint_hex": "cd" * 32}]
    docs = [{"id": "d1", "document_type": "medical_report", "profile_id": 1, "current_profile_id": 2, "sent_at": "2026-01-02T00:00:00.000000Z", "status": "SENT"}]
    ex = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, True, sent="2026-01-02T00:00:00.000000Z")], NOW)
    return keys, docs, ex


def test_cbom_is_deterministic_sorted_and_free_of_secrets():
    keys, docs, ex = _cbom_inputs()
    kw = dict(serial="5b0c1f7e-5d2d-4c55-9c0a-1d6c2f6f6a10", generated_at=NOW, scope="institution:demo", policy_version=1, risk_model_version=1,
              exposure_result=ex)
    a = build_cbom(keys=keys, documents=docs, **kw)
    b = build_cbom(keys=list(reversed(keys)), documents=docs, **kw)
    assert a == b and cbom_hash_hex(a) == cbom_hash_hex(b) and re.fullmatch(r"[0-9a-f]{64}", cbom_hash_hex(a))
    refs = [c["bom-ref"] for c in a["components"]]
    assert refs == sorted(refs) and "alg:X25519" in refs and "alg:ML-DSA-65" in refs and "alg:AES-256-GCM" in refs and "key:k1" in refs and "pkg:d1" in refs
    x25519 = next(c for c in a["components"] if c["bom-ref"] == "alg:X25519")
    assert {"name": "pqdx:quantum_safe", "value": "false"} in x25519["properties"]
    dep = next(d for d in a["dependencies"] if d["ref"] == "pkg:d1")
    assert "alg:X25519" in dep["dependsOn"] and "alg:ML-KEM-768" in dep["dependsOn"]
    text = canonical_json(a).decode()
    assert "title" not in text and "secret" not in text and "private" not in text and "per_document" not in text
    assert a["pqdx:exposure"]["qes_high"] == 100 and a["pqdx:exposure"]["qes_low"] == 0


# ============================ A11: fuzzer core ============================

def test_operator_catalogue_is_well_formed():
    ids = [o["id"] for o in OPERATORS]
    assert ids == [f"FZ-{i:02d}" for i in range(1, len(ids) + 1)] and len(ids) >= 10
    for o in OPERATORS:
        assert o["expect"] in ("reject", "warn") and o["title"]
        assert all(re.fullmatch(r"(CHK|OFF)-\d\d", c) for c in o["checks"])
        assert o["checks"] or o["errors"]
    assert {o["layer"] for o in OPERATORS} >= {"payload", "manifest", "signature", "wrap", "policy", "transport", "sweep", "encoding", "bundle"}


def test_bitflip_positions_are_deterministic_distinct_and_in_range():
    a = bitflip_positions(7, "FZ-18|2", 5000, 200)
    assert a == bitflip_positions(7, "FZ-18|2", 5000, 200) and a != bitflip_positions(8, "FZ-18|2", 5000, 200)
    assert a != bitflip_positions(7, "FZ-18|3", 5000, 200)
    assert len(a) == len(set(a)) == 200 and a == sorted(a) and all(0 <= o < 5000 and 0 <= b < 8 for o, b in a)
    assert len(bitflip_positions(1, "x", 1, 50)) == 8 and bitflip_positions(1, "x", 0, 5) == []


def test_flip_truncate_swap_helpers():
    data = bytes(range(32))
    flipped = flip_bit(data, 3, 5)
    assert flipped != data and sum(bin(a ^ b).count("1") for a, b in zip(data, flipped)) == 1 and flip_bit(flipped, 3, 5) == data
    for off, bit in ((-1, 0), (32, 0), (0, 8)):
        with pytest.raises(ValueError):
            flip_bit(data, off, bit)
    t = truncation_offsets(1000, 64, [16, 400])
    assert t == sorted(set(t)) and t[0] == 0 and all(0 <= x < 1000 for x in t) and {15, 16, 399, 400} <= set(t)
    assert swap_ranges(b"AABBCC", (0, 2), (4, 6)) == b"CCBBAA" and swap_ranges(b"AABBCC", (0, 2), (2, 4)) == b"BBAACC"
    with pytest.raises(ValueError):
        swap_ranges(b"AABBCC", (0, 3), (2, 4))


def test_verdict_classification():
    rej = next(o for o in OPERATORS if o["id"] == "FZ-01")
    warn = next(o for o in OPERATORS if o["id"] == "FZ-20")
    replay = next(o for o in OPERATORS if o["id"] == "FZ-16")
    assert classify(rej, {"outcome": "rejected", "failed_checks": ["CHK-07"]}) == "rejected_as_expected"
    assert classify(rej, {"outcome": "rejected", "failed_checks": ["CHK-01"]}) == "rejected_other_reason"
    assert classify(rej, {"outcome": "accepted"}) == "accepted"
    assert classify(rej, {"outcome": "rejected", "failed_checks": ["CHK-07"], "exception": "KeyError"}) == "crashed"
    assert classify(replay, {"outcome": "rejected", "error_code": "PACKAGE_REPLAY"}) == "rejected_as_expected"
    assert classify(warn, {"outcome": "accepted", "warned_checks": ["OFF-02"]}) == "warned_as_expected"
    assert classify(warn, {"outcome": "accepted"}) == "accepted_silently"
    assert classify(warn, {"outcome": "rejected", "failed_checks": ["OFF-05"]}) == "rejected_other_reason"
    assert worst_verdict(["rejected_as_expected", "accepted", "rejected_other_reason"]) == "accepted"
    assert worst_verdict(["rejected_as_expected", "rejected_other_reason"]) == "rejected_other_reason"
    with pytest.raises(ValueError):
        worst_verdict([])


def test_compliance_matrix_folding_and_summary():
    rows = [
        {"operator_id": "FZ-01", "profile_id": 2, "verdict": "rejected_as_expected", "mutants": 1, "accepted_mutants": 0},
        {"operator_id": "FZ-18", "profile_id": 2, "verdict": "rejected_as_expected", "mutants": 200, "accepted_mutants": 0},
        {"operator_id": "FZ-18", "profile_id": 2, "verdict": "accepted", "mutants": 1, "accepted_mutants": 1},
        {"operator_id": "FZ-18", "profile_id": 3, "verdict": "rejected_as_expected", "mutants": 200, "accepted_mutants": 0},
        {"operator_id": "FZ-20", "profile_id": 3, "verdict": "rejected_other_reason", "mutants": 1, "accepted_mutants": 0},
    ]
    m = build_matrix(rows)
    assert m["operators"] == ["FZ-01", "FZ-18", "FZ-20"]
    assert m["cells"]["FZ-18"]["2"] == {"verdict": "accepted", "mutants": 201, "accepted_mutants": 1}
    assert m["summary"] == {"total_cells": 4, "pass_cells": 2, "fail_cells": 1, "nonconforming_cells": 1,
                            "mutants_total": 403, "mutants_accepted": 1, "compliance_permille": 500}
    assert build_matrix([])["summary"]["compliance_permille"] == 0 and canonical_json(m)


def test_report_hash_ignores_its_own_field_and_key_order():
    r = {"b": 2, "a": {"x": [1, 2]}, "settings": {"seed": 7}}
    h = report_hash_hex(r)
    assert h == report_hash_hex({"settings": {"seed": 7}, "a": {"x": [1, 2]}, "b": 2, "report_sha256_hex": "anything"})
    assert h != report_hash_hex({**r, "b": 3}) and re.fullmatch(r"[0-9a-f]{64}", h)
```

### 8.2 Unit tests (`backend/tests/unit/`)

Every row is one or more `test_*` functions; IDs are used in section 9 task lists.

| ID | Module | Scenarios (each asserted) |
|---|---|---|
| UT-01 | `core/permissions` | `ROLE_PERMISSIONS` equals the matrix of 1.3 cell by cell; unknown permission raises |
| UT-02 | `core/security` | password hash/verify/rehash; JWT round trip; expired token rejected; wrong algorithm (`none`, `HS512`) rejected; refresh token rotation and reuse detection |
| UT-03 | `core/ratelimit` | window slides; separate keys independent; `Retry-After` value correct under a frozen clock |
| UT-04 | `core/errors` | every code in 5.0.13 maps to its HTTP status; envelope shape; `request_id` present |
| UT-05 | `pqdx_core/algorithms` | availability detection; exact lengths for ML-KEM-768 (1184/2400/1088/32) and ML-DSA-65 (1952/4032/3309); **pre-standard names are never selected**; wrong-length public key/ciphertext/signature rejected without calling the library; per-call object creation (no shared instances); X25519 low-order point rejected; ECDSA DER strictness |
| UT-06 | `pqdx_core/profiles` | registry values (ids, ranks, components); `enabled_by_build` toggling when an algorithm is missing; coverage computation |
| UT-07 | `pqdx_core/manifest` | builder output equals the 5.0.6 example structure; unknown key rejected; recipients sorted; `chunk_count` formula (0, 1, chunk, chunk+1, 25 MiB); float rejected; hash stable across runs |
| UT-08 | `pqdx_core/package` | build → parse round trip for 1, 3 and 20 recipients and for every profile; magic/version/length checks; non-canonical header rejected; `payload_len` mismatch rejected; header size > 4 MiB rejected |
| UT-09 | `pqdx_core/signing` | component order; missing component → `component_count`; algorithm mismatch; key mismatch; each component tampered individually; ctx binds profile id (signature moved to another profile fails); label separation (`manifest/v2` signature does not verify as `cosign/v2`) |
| UT-10 | `pqdx_core/policy_rules` | R-POL-1…R-POL-8 each with a passing and a failing case; `policy_in_force` boundary at exactly `effective_from` |
| UT-11 | `pqdx_core/cosign` | table of cases: exactly t distinct roles → ok; t signatures but two same role → not ok; duplicate officer; role not allowed; wrong policy; order independence |
| UT-12 | `pqdx_core/batch` | for n in 1…64 and n in {100, 1000}: every leaf's proof verifies; salt changes leaf; wrong index/size/root fail; proof length ≤ ceil(log2 n); header signature required |
| UT-13 | `pqdx_core/redaction` | leaf construction determinism; reveal subsets (first, last, all but one); wrong salt/value/name/position fail; padding hides count; dummy reveal rejected; disclosure verification with and without presentation context |
| UT-14 | `pqdx_core/tlog` | STH body canonical; monitor logic against an in-memory log: first contact, growth, rollback, rewrite, key mismatch, status mismatch, witness required, split view between two monitors |
| UT-15 | `pqdx_core/evidence` | chain validation for 1, 2, 3 seals; each failing rule S1/S2 and `EV-01…SL-k-04` individually; status calculation boundaries around `SEAL_RENEWAL_WINDOW_DAYS` |
| UT-16 | `pqdx_core/bundle` | build and verify bundle for plain, batch, record, sealed documents; every `OFF-xx` positive and negative; stale status list warning |
| UT-17 | `pqdx_core/verify` | each `CHK-01…CHK-12` pass and fail individually; failing `CHK-07` skips dependents; fail-closed on exceptions |
| UT-18 | `db/sqlite` | `batch` atomic rollback on a failing statement; `?` params only; partial unique index (`ux_key_wraps_current`); foreign keys enforced |
| UT-19 | `db/migrator` | applies in order; idempotent; checksum mismatch aborts; schema files identical (backend vs `cloud/worker/schema`) |
| UT-20 | layering | import-graph test of 7.6; grep test that no repository contains f-string SQL; grep test that no log call mentions passphrase/secret |
| UT-21 | `services/audit` | 200 concurrent appends → gap-free sequence and valid chain; tamper payload / delete row / reorder → `verify_chain` reports the exact first bad sequence |
| UT-22 | `services/key_vault` | unlock/lock; TTL expiry under frozen clock; throttle after 5 failures; scope isolation between users; platform keys never expire; permission checks (officer keys only by owner) |
| UT-23 | `services/key_service` | generate (atomic file+DB), rotate (supersede chain), revoke (effective-time rules), expiry worker, status list contents and signature, coverage report |
| UT-24 | `services/send_service` | full send per profile (1–7) into in-memory storage; wraps count = recipients + sender copy; DB rows; draft deleted; each pre-check error code (`POLICY_CHANGED`, `MANIFEST_STALE`, `KEY_NOT_USABLE`, `APPROVALS_INCOMPLETE`, `KEY_LOCKED`) |
| UT-25 | `services/verify_service` | verification with each profile; report model; plain-language summaries for every failed check id (exact strings of C7) |
| UT-26 | `services/transfer_service` | every legal transition and every illegal transition (`INVALID_STATE`) of the recipient and document state machines |
| UT-27 | `services/policy_service` | version creation, lowering with/without confirmation, emergency activate/lift, readiness, standby flag flips |
| UT-28 | `services/archive_service` | seal, renew, rule S1/S2 violations, worker renewal, demo key expiry then verification |
| UT-29 | `services/migration_service` | rewrap and reencrypt per direction (classical→lattice, lattice→hybrid), skipped/failed items, atomicity, witness chain, non-owner rejection |
| UT-30 | `services/batch_service` | batch of 10; background statuses; partial failure; BATCH_FEATURE_CONFLICT; naive estimate stored |
| UT-31 | `services/record_service` + `disclosure_service` | issue, padding, preview rules, export bundle structure, hidden count, presentation signature |
| UT-32 | `services/transparency_service` | atomic append with key insert; root equals recomputation; STH per size; startup self-check; proof endpoints |
| UT-33 | `services/benchmark_service` | statistics (median/p95/stdev) against hand-computed values; run lifecycle; restart marks `RUNNING` runs failed |
| UT-34 | `storage/local` + `storage/r2` (fake worker) | put/get/range/stream/exists/delete; key regex enforcement |
| UT-35 | `db/d1` (fake worker) | query modes, atomic batch, retry on 503, no retry after response, 50-statement limit, timeout mapping to `CLOUD_UNAVAILABLE` |
| UT-36 | `routers/*` | every route declares a permission (introspect `app.routes`); every route in the section 6 tables exists with the stated method and path |
| UT-37 | `services/audit_epoch_service` (A9) | seal splits a backlog into epochs of `AUDIT_EPOCH_MAX_EVENTS`; every sealed entry yields a proof that `verify_event_proof` accepts; the `audit.epoch_sealed` event lands in the **next** epoch; worker triggers by count and by age under a frozen clock (`AUDIT_EPOCH_MAX_MINUTES=0` disables the age trigger); `NOTHING_TO_SEAL`; two concurrent seals → exactly one epoch per range; sealing refuses tampered rows (`AUDIT_CHAIN_INVALID`, nothing written); `epochs/verify` detects an edited row, a deleted epoch, a re-signed seal with a wrong key; start-up catch-up |
| UT-38 | `services/audit_seal_monitor` (A9) | `first_contact` (stored, `warn`), `same`, `advanced` (chain verified), `rollback`, `fork`, bad signature, unreachable; atomic write of `last_audit_seal.json`; failure raises `AUDIT_SEAL_FORK` and does **not** block `prepare`/`send` |
| UT-39 | `services/risk_service` (A10) | assessment uses the policy in force, emergency intersection and the benchmark figures only when they cover every candidate; R-POL-9/10/11 in `enforce`, `advise` and `off`; shelf-life floor (below default → `422`); model publication (validation, version = max + 1, signature verifies, immutable); a tampered model row is skipped and raises `RISK_MODEL_TAMPERED`; exposure scoping per institution; migration lowers `qes_low` but not `qes_high` |
| UT-40 | `services/cbom_service` (A10) | export is deterministic apart from `serialNumber`/`timestamp`; the `cbom.exported` hash equals `SHA-256` of the returned bytes; scope filtering; no key material, title, filename or e-mail in the output |
| UT-41 | `services/fuzz_service` (A11) | each of the 22 mutators changes the baseline exactly as the construction table says (byte-diff properties); same seed → identical mutants; time box sets `truncated`; one run at a time; sandbox isolation (hash of the real keystore listing, database row counts and storage listing unchanged); harness negative control: a fake oracle that accepts everything (a test-only constructor argument of `FuzzService`, absent from production configuration, replacing only the oracle the fuzzer calls) turns every cell red and `failures` equals the number of cells |
| UT-42 | `services/index_service` (A11) | measured source only when one run covers every candidate for both metrics (else static for all); local and cloud contexts never mixed; presets and custom weights; weights not summing to 100 → `422`; Pareto flags; `policy_status` blocked for profiles outside the policy |
| UT-43 | `tests/unit/test_layering.py` (extension) | no `bytes.fromhex`, `binascii.unhexlify`, `base64.b64decode`, `base64.urlsafe_b64decode` in `app/` or `pqdx_core/` outside `pqdx_core/canonical.py` (rule 10 of 7.2); no `update_`/`delete_` repository function for `audit_epochs` and `risk_models` (rule 9 of 7.4) |

### 8.3 Integration tests (`backend/tests/integration/`)

All run through HTTP against the ASGI app with real crypto.

| ID | Flow | Assertions |
|---|---|---|
| IT-01 | Register institution → platform admin approves → admin logs in | statuses, audit events, `INSTITUTION_NOT_APPROVED` before approval |
| IT-02 | Generate keys (all demo purposes) → unlock → coverage → directory verify-entry | directory signatures valid; tlog entries and STHs created; coverage ready |
| IT-03 | Upload → prepare → send → inbox → accept → verify → plaintext | plaintext equals original; report 12 checks; audit trail; statuses |
| IT-04 | IT-03 repeated for each enabled profile 1–7 | all verify; package sizes ordered classical < lattice < hybrid; sizes match registry |
| IT-05 | Document revoke | verify returns `CHK-03 fail`; plaintext `409`; status list contains the doc id |
| IT-06 | Key rotate and revoke (effective time rules) | old documents still verify after rotation; revoked-before-send fails; revoked-after-send passes with warning |
| IT-07 | 2-of-3 approval policy | send blocked at 1/2 (`APPROVALS_INCOMPLETE`), succeeds at 2/3; CHK-09 pass; duplicate role does not count |
| IT-08 | Receipts | verified and rejected receipts; unique per recipient; proof download verifies independently |
| IT-09 | Broadcast to 3 institutions | one package object; 3 wraps + sender copy; each recipient verifies; remove one recipient; add one via addendum; storage saved figure |
| IT-10 | Batch of 10 | one header signature; every document verifies; proof sizes; naive estimate stored |
| IT-11 | Record + disclosure | reveal 3 of 7; CLI verify passes; modify a value → fails |
| IT-12 | Emergency mode | activate (with readiness), prepared docs get `POLICY_CHANGED`, send under profile 4, old LATTICE doc still verifies, downgrade replay fails `CHK-04`, lift |
| IT-13 | Archive | seal, expire key (demo), export bundle, CLI `verify` passes via seals; renewal worker creates seal 2 |
| IT-14 | Migration | classical archive → lattice rewrap (stored object unchanged: compare SHA-256) and reencrypt (new private object); both verify; timing recorded |
| IT-15 | Key swap | direct DB change of a key row → monitor reports `key_mismatch`; send blocked `TLOG_VERIFICATION_FAILED`; restore → ok |
| IT-16 | Audit | integrity check ok; tamper a copy → detected |
| IT-17 | Benchmark run (`runs=3`, size 4096, profiles 1,2) | run completes; rows present; export CSV |
| IT-18 | Security test runner | all `SEC-*` tests pass (none failed) |
| IT-19 | Large file (25 MiB, test profile) | send + verify + download; chunk count 100; memory growth within the 7.5 bound |
| IT-20 | Cloud mode via fake Worker | whole IT-03 flow with `DB_BACKEND=d1` and `STORAGE_BACKEND=r2` pointing at `tests/fakes/fake_worker.py` (a FastAPI app implementing the Worker contract on SQLite + a temp dir) |
| IT-21 | Offline bundle public endpoint | `POST /public/verify-bundle` agrees with the CLI on a good and a tampered bundle |
| IT-22 | Rate limiting and body limits | login limiter, heavy limiter, oversize upload `413` |
| IT-23 | Demo endpoints | disabled when `DEMO_MODE=false` (`404 DEMO_MODE_DISABLED`); S02–S06, S15–S18, S20 return `detected`; S13 restores |
| IT-24 | A9 proofs end to end | send a document, `POST /audit/epochs/seal`, `GET /audit/documents/{id}/proofs`; `POST /public/verify-audit-proof` returns `VERIFIED`; export a bundle (auto-seal) and run `pqdx-verify verify` → `OFF-12 PASS`; a bundle without `audit_proofs` → `OFF-12 SKIP`; unsealed events are excluded and counted as `audit_proofs_pending`; `pqdx-verify audit-proof` agrees with the public endpoint on a good and a tampered proof |
| IT-25 | A9 tamper detection | SQL-edit one sealed audit row, delete one epoch row, replace a seal signature: `GET /audit/epochs/verify` reports `ok=false` with the right reason each time; the monitor reports `rollback` and `fork` for a rewound or forked head and raises `AUDIT_SEAL_FORK` |
| IT-26 | A10 enforcement | with `RISK_ENFORCEMENT=enforce`: circular → `CLASSICAL` accepted; 30-year medical report + `CLASSICAL` → `409 RISK_POLICY_VIOLATION` (`MOSCA_CLASSICAL_BLOCKED`); omitting `profile_id` uses the recommendation; emergency mode narrows the candidates; a policy change after prepare → send returns `RISK_POLICY_VIOLATION` with `reprepare=true`; `advise` accepts with a warning and `compliant=0`; batch, record and migration target honour R-POL-9; `GET /documents/{id}/risk` returns the stored assessment |
| IT-27 | A10 exposure and CBOM | the seeded legacy classical documents give `qes_high > 0`; a re-wrap migration lowers `qes_low` to 0 and leaves `qes_high` unchanged; `GET /cbom` is deterministic apart from serial and timestamp, its audit-logged hash matches the body, and the file contains no secret material; the dashboard chip and the `EXPOSURE_HIGH` alert appear when the band changes |
| IT-28 | A11 fuzzer | quick run completes with `failures=0`; the report hash verifies with `pqdx-verify fuzz-report` (exit 0) and a hand-edited report gives exit 1; a second run while one is active → `409 CONFLICT`; the same seed reproduces the same report body (apart from timestamps and durations); real keystore, database and storage unchanged |
| IT-29 | A11 Deployment Index | after a benchmark run covering all profiles the index reports `source=benchmark`; deleting one profile's `e2e` rows switches it to `static` for every profile; cloud and local runs are separate contexts; `balanced` and `archival` presets rank differently on the static table |

### 8.4 Adversarial security catalogue (`backend/tests/security/` and the C12 runner)

Every row is a test with id `SEC-<feature>-NN`. "Expected" is the exact outcome; the test passes only if the attack is rejected in exactly that way. Tests run on freshly created sandbox institutions.

| ID | Feature | Attack | Expected |
|---|---|---|---|
| SEC-C1-01 | C1 | Pending institution user calls `POST /documents` | `403 INSTITUTION_NOT_APPROVED` |
| SEC-C1-02 | C1 | Send to a recipient without send permission | `403 SEND_NOT_PERMITTED` |
| SEC-C2-01 | C2 | Staff of A requests a document of B by id | `404 NOT_FOUND` |
| SEC-C2-02 | C2 | Staff calls `POST /policy/versions` | `403 FORBIDDEN` |
| SEC-C2-03 | C2 | Reuse a rotated refresh token | `401`; all sessions of the user revoked |
| SEC-C2-04 | C2 | 5 wrong passwords then the right one | `423 ACCOUNT_LOCKED` |
| SEC-C3-01 | C3 | Verify a document whose sender key was revoked with `effective_at <= sent_at` | `CHK-05 fail` |
| SEC-C3-02 | C3 | Send with an expired sender key | `409 KEY_NOT_USABLE` |
| SEC-C3-03 | C3 | Alter a directory entry's public key field | `CHK-05 fail` (directory signature) |
| SEC-C3-04 | C3 | Unlock with wrong passphrase | `403 INVALID_PASSPHRASE` |
| SEC-C3-05 | C3 | Change one byte of a key file | `403 INVALID_PASSPHRASE` |
| SEC-C3-06 | C3 | Key file with mode `0644` | `500 KEYFILE_PERMISSIONS` |
| SEC-C4-01 | C4 | Upload above `MAX_UPLOAD_BYTES` | `413 FILE_TOO_LARGE` |
| SEC-C4-02 | C4 | `.pdf` with PNG bytes | `415 FILE_TYPE_NOT_ALLOWED` |
| SEC-C4-03 | C4 | Filename `../../etc/passwd.pdf` | stored filename sanitized; no path outside the draft directory |
| SEC-C5-01 | C5 | Change policy after prepare, then send | `409 POLICY_CHANGED` |
| SEC-C5-02 | C5 | Send a manifest older than the maximum age | `409 MANIFEST_STALE` |
| SEC-C5-03 | C5 | Two parallel sends of one document | one succeeds, the other `409 INVALID_STATE` |
| SEC-C5-04 | C5 | Re-submit identical package bytes | `409 PACKAGE_REPLAY` |
| SEC-C7-01 | C7 | Flip one bit in a stored ciphertext chunk | `CHK-07 fail` |
| SEC-C7-02 | C7 | Replace `sha256_hex` in the stored manifest | `CHK-08 fail` |
| SEC-C7-03 | C7 | Replace signature with another institution's | `CHK-08 fail` |
| SEC-C7-04 | C7 | Decrypt with another institution's KEM key | `CHK-07 fail` |
| SEC-C7-05 | C7 | Truncate the package | `CHK-01 fail` |
| SEC-C7-06 | C7 | Verify a revoked document; request plaintext | `CHK-03 fail`; `409 DOCUMENT_REVOKED` |
| SEC-C7-07 | C7 | Sender signs a manifest whose `sha256_hex` does not match the plaintext | `CHK-10 fail` |
| SEC-C9-01 | C9 | Modify an audit payload | `verify_chain` reports that exact `seq` |
| SEC-C9-02 | C9 | Delete an audit row | chain broken at the following `seq` |
| SEC-C9-03 | C9 | Swap two audit rows | chain broken at the first swapped `seq` |
| SEC-C10-01 | C10 | 11 logins within a minute from one IP | `429 RATE_LIMITED` with `Retry-After` |
| SEC-C10-02 | C10 | Body larger than the limit | `413` before the body is read |
| SEC-E1-01 | E1 | Remove the ECDSA signature from a HYBRID package | `CHK-08 fail` (`component_count`) |
| SEC-E1-02 | E1 | Remove the ML-DSA signature | `CHK-08 fail` |
| SEC-E1-03 | E1 | Replace the ML-KEM ciphertext | `CHK-07 fail` |
| SEC-E1-04 | E1 | Replace the X25519 ephemeral key by a low-order point | `CHK-07 fail` |
| SEC-E1-05 | E1 | Relabel the header profile id from 3 to 1 | `CHK-01 fail` (profile/manifest mismatch) |
| SEC-E3-01 | E3 | Alter the manifest inside a bundle | `OFF-05 FAIL` |
| SEC-E3-02 | E3 | Verify with a different trust anchor | `OFF-01 FAIL` |
| SEC-E3-03 | E3 | Stale status list | `OFF-02 WARN`; verdict unchanged |
| SEC-E3-04 | E3 | Status list showing key revoked before send | `OFF-04 FAIL` |
| SEC-E4-01 | E4 | Swap chunks 1 and 2 | `CHK-07 fail` |
| SEC-E4-02 | E4 | Duplicate chunk 1 | `CHK-07 fail` |
| SEC-E4-03 | E4 | Drop the last chunk | `CHK-07 fail` |
| SEC-E4-04 | E4 | Truncate inside a chunk record | `CHK-01`/`CHK-07 fail` |
| SEC-E4-05 | E4 | Append an extra chunk | `CHK-07 fail` |
| SEC-E4-06 | E4 | Transplant a chunk from another document | `CHK-07 fail` |
| SEC-E5-01 | E5 | Call the Worker without a token | `401 unauthorized` |
| SEC-E5-02 | E5 | `PUT /r2/foo.txt` | `400 bad_key` |
| SEC-E5-03 | E5 | `POST /d1/query` with `DROP TABLE users` | `400 bad_sql` |
| SEC-A1-01 | A1 | Prepare under a profile disabled by the build | `409 PROFILE_NOT_AVAILABLE` |
| SEC-A1-02 | A1 | After emergency, present a package claiming the old policy version and LATTICE | `CHK-04 fail` |
| SEC-A1-03 | A1 | Activate emergency with no institution ready | `409 EMERGENCY_NOT_READY` |
| SEC-A1-04 | A1 | Lower `min_rank` without confirmation text | `409 POLICY_LOWERING_FORBIDDEN` |
| SEC-A1-05 | A1 | Send under profile 4 to a recipient without HQC key | `409 STANDBY_KEYS_MISSING` |
| SEC-A2-01 | A2 | Remove seal 1 from a 3-seal chain | `SL-2-04 fail` → `chain_broken` |
| SEC-A2-02 | A2 | Alter a seal timestamp | `SL-k-01 fail` |
| SEC-A2-03 | A2 | Seal after the original key was revoked | `409 SEAL_CHAIN_INVALID` |
| SEC-A2-04 | A2 | Renew after the previous seal's key expired | `409 SEAL_CHAIN_INVALID` |
| SEC-A2-05 | A2 | Positive: expire original key after sealing, verify offline | `VERIFIED` |
| SEC-A3-01 | A3 | Send with 1 of 2 required signatures | `409 APPROVALS_INCOMPLETE`; verifier `CHK-09 fail` |
| SEC-A3-02 | A3 | Same officer signs twice | `403 APPROVAL_NOT_ALLOWED` |
| SEC-A3-03 | A3 | Cosignature from an officer with a revoked key | `CHK-09 fail` |
| SEC-A3-04 | A3 | Cosignature over a modified manifest | `CHK-09 fail` |
| SEC-A3-05 | A3 | Forged receipt (signature from a non-recipient key) | `signature_valid=false` |
| SEC-A3-06 | A3 | Receipt copied from document X to document Y | `signature_valid=false` |
| SEC-A3-07 | A3 | Cosignature by a role not in the policy | `CHK-09 fail` (`role_not_allowed`) |
| SEC-A4-01 | A4 | Remove one signature of a hybrid package | `CHK-08 fail` and inspector `downgrade_warnings` non-empty |
| SEC-A4-02 | A4 | Swap one KEM ciphertext/public key in the header wraps | `CHK-07 fail` |
| SEC-A4-03 | A4 | Replay a header from document X onto the payload of Y | `CHK-01`/`CHK-07 fail` |
| SEC-A4-04 | A4 | Corrupt the migrated wrap | `CHK-07 fail` |
| SEC-A4-05 | A4 | Delete the witness signature of a migrated wrap | `CHK-07 fail` |
| SEC-A4-06 | A4 | Non-owner runs migration | `MIGRATION_NOT_ALLOWED` |
| SEC-A5-01 | A5 | Flip a bit in a batch document | `CHK-08 fail` |
| SEC-A5-02 | A5 | Swap a sibling hash in the path | `CHK-08 fail` |
| SEC-A5-03 | A5 | Reuse a path with a different leaf index | `CHK-08 fail` |
| SEC-A5-04 | A5 | Change the signed `leaf_count` | header signature fails → `CHK-08 fail` |
| SEC-A5-05 | A5 | Present an unsigned/forged header | `CHK-08 fail` |
| SEC-A5-06 | A5 | Batch with a document type that requires approval | `422 BATCH_FEATURE_CONFLICT` |
| SEC-A6-01 | A6 | Alter a revealed value | `D-04 FAIL` |
| SEC-A6-02 | A6 | Replace a salt | `D-04 FAIL` |
| SEC-A6-03 | A6 | Claim a hidden field as revealed with a guessed salt | `D-04 FAIL` |
| SEC-A6-04 | A6 | Reorder positions | `D-04 FAIL` |
| SEC-A6-05 | A6 | Remove the header or signatures | `D-03 FAIL` |
| SEC-A6-06 | A6 | Brute-force a hidden grade (all plausible values, no salt) | no candidate matches the leaf |
| SEC-A6-07 | A6 | Reveal a dummy position | `422 RECORD_INVALID` |
| SEC-A7-01 | A7 | Modify a stored public key row | monitor `key_mismatch` |
| SEC-A7-02 | A7 | Delete an old log entry (sandbox) | consistency fails |
| SEC-A7-03 | A7 | Reorder two log entries (sandbox) | consistency fails |
| SEC-A7-04 | A7 | Show two different logs to two monitors (sandbox) | `split_view` |
| SEC-A7-05 | A7 | Replay an old STH after growth | `rollback` |
| SEC-A7-06 | A7 | Forge an STH signature | `signature` |
| SEC-A8-01 | A8 | Give recipient B the wrap of recipient A | `CHK-07 fail` |
| SEC-A8-02 | A8 | Tamper with one wrap | only that recipient fails; others verify |
| SEC-A8-03 | A8 | Remove a recipient after sending | recipient loses access (`404`); other recipients unaffected |
| SEC-A8-04 | A8 | Send to a recipient whose key is revoked | `409 KEY_NOT_USABLE`, nothing delivered to anyone |
| SEC-A8-05 | A8 | Forged recipient addendum | `CHK-02 fail` |
| SEC-A9-01 | A9 | SQL-edit the payload of a sealed audit entry | `epochs/verify` → `entry_hash_mismatch` |
| SEC-A9-02 | A9 | Edit a sealed entry **and** recompute every later chain hash | `epochs/verify` → `root_mismatch` or `head_mismatch` |
| SEC-A9-03 | A9 | Delete one epoch row from the middle of the seal chain | `epochs/verify` → `epoch_gap`; a monitor that stored a later seal reports `rollback` |
| SEC-A9-04 | A9 | Replace a seal's signature with one made by another key | `AP-04 fail` |
| SEC-A9-05 | A9 | Present a genuine proof with one changed character in the event payload | `AP-01 fail` (`entry_hash_mismatch`) |
| SEC-A9-06 | A9 | Pair an event with the seal of a different epoch | `AP-02 fail` (`seq_out_of_range`) |
| SEC-A9-07 | A9 | Change `leaf_index`, drop a path element, or swap two path elements | `AP-02 fail` / `AP-03 fail` (`leaf_index_mismatch`, `path_invalid`, `inclusion_failed`) |
| SEC-A9-08 | A9 | Server shows the monitor an older seal, or a different root for an epoch it already stored | `rollback` / `fork`; alert `AUDIT_SEAL_FORK`; transfers not blocked |
| SEC-A9-09 | A9 | Staff of institution B requests the proof of an audit entry of institution A where B is not a participant | `404 NOT_FOUND` |
| SEC-A9-10 | A9 | Seal after a stored row was tampered with | `409 AUDIT_CHAIN_INVALID`, no epoch row written |
| SEC-A9-11 | A9 | Put the audit proof of another document's event into a bundle | `OFF-12 FAIL` |
| SEC-A10-01 | A10 | Prepare a 30-year `medical_report` with `CLASSICAL` in `enforce` mode | `409 RISK_POLICY_VIOLATION`, `details.reason = MOSCA_CLASSICAL_BLOCKED` |
| SEC-A10-02 | A10 | SQL-edit `risk_models.model_json` (set Z to 100) | signature invalid → row skipped, alert `RISK_MODEL_TAMPERED`, previous valid version used |
| SEC-A10-03 | A10 | Scan every exported CBOM for key material, passphrases, titles, file names, e-mail addresses | none found |
| SEC-A10-04 | A10 | Publish a risk model with a float, a missing document type, a negative number or Z = 0 | `422 RISK_MODEL_INVALID` |
| SEC-A10-05 | A10 | `inst_admin` calls `POST /risk/models`; staff of B requests `GET /risk/exposure?scope=platform` | `403 FORBIDDEN` for both |
| SEC-A10-06 | A10 | Change the policy so the chosen profile is no longer acceptable, then send | `409 RISK_POLICY_VIOLATION` with `reprepare=true` |
| SEC-A10-07 | A10 | Prepare a `medical_report` with `shelf_life_years=1` to dodge the tier | `422 VALIDATION_ERROR` (below the model default) |
| SEC-A11-01 | A11 | Staff calls `POST /assurance/fuzz/run` | `403 FORBIDDEN` |
| SEC-A11-02 | A11 | Run the fuzzer, then compare the real keystore listing, database rows and storage listing with the state before | identical |
| SEC-A11-03 | A11 | Flip one cell of a fuzz report from ✗ to ✓ and run `pqdx-verify fuzz-report` | exit 1 (hash or matrix mismatch) |
| SEC-A11-04 | A11 | Verify a package whose header carries a padded base64url string, an upper-case hex hash or a space inside a signature string | `CHK-01 fail` / `PACKAGE_INVALID` (never accepted) |
| SEC-A11-05 | A11 | `GET /assurance/index` with weights that do not sum to 100, or negative weights | `422 VALIDATION_ERROR` |

### 8.5 Definition of Done (end-to-end acceptance criteria)

A feature is **done** only when every box below is verified by the named automated test (Playwright `E2E-*` against the seeded demo, or the backend IT/SEC tests) **and** the feature's UI states (loading, empty, error, success) have been checked.

**C1 Institutions & permissions**
- [ ] `E2E-C1-01` A new institution registers, sees the "awaiting approval" page, cannot upload; after admin approval it can sign in and generate keys.
- [ ] `E2E-C1-02` Send Permissions matrix toggles persist; a denied pair cannot select the recipient (shown as red dot) and the API returns `SEND_NOT_PERMITTED`.
- [ ] `IT-01`, `SEC-C1-01`, `SEC-C1-02` pass.

**C2 Users & auth**
- [ ] `E2E-C2-01` Login with wrong password shows the invalid-credentials banner; 5 failures show the lockout countdown.
- [ ] `E2E-C2-02` Session expiry triggers one silent refresh; a revoked refresh shows the session-expired modal.
- [ ] `E2E-C2-03` Inst admin creates an officer (role required) and cannot deactivate the last admin.
- [ ] `SEC-C2-01…04`, `UT-01`, `UT-02` pass.

**C3 Keys & directory**
- [ ] `E2E-C3-01` Generate Key wizard creates a key; fingerprint and tlog index are displayed; the key appears in the Key Directory with *Verify entry* = three green checks.
- [ ] `E2E-C3-02` Rotate shows the old key as *retired* and the new one *active*; an older document still verifies.
- [ ] `E2E-C3-03` Revoke raises alerts and the key shows *revoked*; verification of a later document fails `CHK-05`.
- [ ] `IT-02`, `IT-06`, `SEC-C3-01…06` pass.

**C4 Upload**
- [ ] `E2E-C4-01` Drag-and-drop a valid file shows its SHA-256; an oversize file and a mismatching file show the specific messages.
- [ ] `SEC-C4-01…03` pass.

**C5 Prepare/send & policy**
- [ ] `E2E-C5-01` The wizard sends a document under each of the three default modes; success screen shows per-step timings, package size and overhead.
- [ ] `E2E-C5-02` Profile cards not allowed by the policy are disabled with the reason.
- [ ] `IT-03`, `IT-04`, `SEC-C5-01…04` pass.

**C6 Inbox/Outbox**
- [ ] `E2E-C6-01` Sent document appears in the sender's Outbox and the recipient's Inbox with a *New* dot; accept and reject (with reason) update both sides' statuses and timeline.
- [ ] `UT-26` passes.

**C7 Verification**
- [ ] `E2E-C7-01` Verify now shows 12 checks animating in order and a green banner with the exact summary sentence; the PDF report downloads and opens; decrypted download equals the original.
- [ ] `E2E-C7-02` After the Demo Center flips a bit (S02) the same flow shows a red banner naming `CHK-07` and plaintext download is disabled.
- [ ] `SEC-C7-01…07`, `UT-25` pass.

**C8 Revocation**
- [ ] `E2E-C8-01` Revoke requires typing `REVOKE`; banner appears; recipient actions disabled; verify shows `CHK-03` fail.
- [ ] `IT-05`, `SEC-C7-06` pass.

**C9 Audit**
- [ ] `E2E-C9-01` Filters work; *Verify chain integrity* shows the green banner; S16 shows the red banner naming the bad sequence.
- [ ] `UT-21`, `SEC-C9-01…03` pass.

**C10 Security controls**
- [ ] `E2E-C10-01` 11 rapid logins show the rate-limit toast and disable the button for `Retry-After` seconds.
- [ ] `SEC-C10-01…02`, `IT-22` pass; System Info shows the security headers.

**C11 Benchmarks**
- [ ] `E2E-C11-01` Start a small run; progress updates; all result tabs render with sample counts; CSV/JSON export downloads; compare drawer shows ratios.
- [ ] `IT-17`, `UT-33` pass; a manual run on the reference laptop produces `docs/BENCHMARK_REPORT.md` with the tables of C11.

**C12 Security tests**
- [ ] `E2E-C12-01` *Run all tests* completes with 0 failed; failures (if injected) show in red with expected/actual.
- [ ] `IT-18` passes.

**C13 Dashboard/alerts**
- [ ] `E2E-C13-01` Each role sees its own cards; acknowledging an alert removes it from the unacknowledged count; the posture strip shows the policy badge and audit/transparency chips.

**E1 Hybrid**
- [ ] `E2E-E1-01` Protection Modes simulator: toggling "classical broken" turns only Classical red; "both" turns Hybrid red.
- [ ] `E2E-E1-02` Sending under HYBRID verifies and the report lists two signatures. `SEC-E1-01…05` pass.

**E2 Parameter comparison**
- [ ] `E2E-E2-01` Parameter Lab renders after a run of profiles 6, 2, 7; the security-level slider highlights the right column; ratios match the stored medians.

**E3 Offline verification**
- [ ] `E2E-E3-01` Export bundle, drop it on `/verify`, result VERIFIED; drop a tampered copy → `OFF-05` FAIL.
- [ ] CLI: `pqdx-verify verify` exits 0 on a good bundle and 1 on a tampered one; exit 2 on garbage. `SEC-E3-01…04`, `IT-21`, `UT-16` pass.

**E4 Chunked encryption**
- [ ] `E2E-E4-01` Chunk Explorer shows the correct chunk count for a 1 MiB file (4); *Verify chunks* turns all blocks green; Tamper lab operations each report the failing chunk.
- [ ] `IT-19`, `SEC-E4-01…06` pass.

**E5 Cloud**
- [ ] `E2E-E5-01` With cloud env vars set (or the fake Worker), Cloud Status shows D1/R2 badges, ping latencies, and the integrity check shows three green rows.
- [ ] `IT-20`, `UT-34`, `UT-35`, `SEC-E5-01…03` pass; a cloud benchmark run is stored and labelled `cloud`.

**A1 Failover**
- [ ] `E2E-A1-01` Emergency dialog lists ready/not-ready institutions and requires the typed phrase; after activation the red banner shows, the profile selector offers only profiles 4/5, and a send succeeds; lifting restores the previous policy.
- [ ] `IT-12`, `SEC-A1-01…05`, `UT-10`, `UT-27` pass.

**A2 Archive**
- [ ] `E2E-A2-01` Seal for archive creates the chain timeline; after *Expire original key (demo)* the status is still *Valid for long term*; Renew adds a node.
- [ ] `E2E-A2-02` Breaking the chain in the sandbox shows *Chain broken* with the failing check.
- [ ] `IT-13`, `SEC-A2-01…05`, `UT-15`, `UT-28` pass.

**A3 Non-repudiation & co-signing**
- [ ] `E2E-A3-01` Degree-certificate send is disabled at 1 of 2, enabled at 2 of 3 distinct roles; the recipient's report shows `CHK-09` pass.
- [ ] `E2E-A3-02` Recipient signs a receipt; sender's Outbox shows the green receipt icon and the proof downloads.
- [ ] `IT-07`, `IT-08`, `SEC-A3-01…07`, `UT-11` pass.

**A4 Envelope & migration**
- [ ] `E2E-A4-01` Envelope Inspector shows both signatures valid for a hybrid document and a downgrade warning for a stripped copy (Demo).
- [ ] `E2E-A4-02` Migration Wizard migrates 3 classical documents; results chart shows re-wrap vs re-encrypt times; each document verifies afterwards.
- [ ] `IT-14`, `SEC-A4-01…06`, `UT-29` pass.

**A5 Batch signing**
- [ ] `E2E-A5-01` Batch of 20 files: one signature; the Merkle diagram highlights the selected document's path; proof sizes shown; comparison chart renders from a benchmark run.
- [ ] `IT-10`, `SEC-A5-01…06`, `UT-12`, `UT-30` pass.

**A6 Selective redaction**
- [ ] `E2E-A6-01` Reveal 3 of 7 fields; live preview shows 4 redacted bars; export bundle; Verify panel reports "Issuer signature valid; 3 fields revealed; 4 fields hidden"; demo tamper turns it red.
- [ ] `IT-11`, `SEC-A6-01…07`, `UT-13`, `UT-31` pass.

**A7 Key transparency**
- [ ] `E2E-A7-01` *Verify this key* shows two green checks; running the key-swap simulation turns the app banner red and blocks a send with `TLOG_VERIFICATION_FAILED`; *Restore* clears it.
- [ ] `E2E-A7-02` Sandbox rewrite-history and split-view simulations show the corresponding failure kinds.
- [ ] `IT-15`, `SEC-A7-01…06`, `UT-14`, `UT-32` pass.

**A8 Broadcast**
- [ ] `E2E-A8-01` Selecting 3 recipients shows "1 encrypted file + 3 key envelopes" and a live savings estimate; after sending, the per-recipient table fills in as each recipient verifies and signs.
- [ ] `E2E-A8-02` Remove and add recipient flows work with their confirmations.
- [ ] `IT-09`, `SEC-A8-01…05` pass.

**A9 Epoch-sealed audit log**
- [ ] `E2E-A9-01` *Audit Seals → Epochs* shows the timeline with signature badges; *Seal now* creates an epoch and the pending counter drops to 0; *Verify all seals* ends with the green banner.
- [ ] `E2E-A9-02` *Prove an event* plays the five-step animation with real hash values and ends green; *Try to cheat* turns step 1 red; *Download proof* and *Verify a proof* (drag and drop) agree.
- [ ] `E2E-A9-03` *Benchmark* tab shows the chain-versus-proof charts with the honest-reading note; the Audit Log rows show *Sealed · epoch k* chips; Document detail offers *Download audit proof*.
- [ ] CLI: `pqdx-verify verify` on a fresh bundle prints `PASS OFF-12`; `pqdx-verify audit-proof` exits 0 on a good and 1 on a tampered proof.
- [ ] `IT-24`, `IT-25`, `SEC-A9-01…11`, `UT-37`, `UT-38`, `UT-43` and the 34 reference tests pass.

**A10 Risk advisor, CBOM and exposure**
- [ ] `E2E-A10-01` In the New Document wizard the retention slider moves the Mosca gauge from green to red at the threshold; blocked profile cards are disabled with their reason chips; the recommendation is pre-selected; *Why this profile?* lists weights and scores with the `metrics_source` chip.
- [ ] `E2E-A10-02` Preparing a 30-year medical report with `CLASSICAL` is impossible in the UI and rejected by the API with `RISK_POLICY_VIOLATION`.
- [ ] `E2E-A10-03` *Crypto Inventory* shows the exposure gauge with the range `low–high`, the top exposed documents and the explanatory sentence; *Migrate* opens the Migration Wizard with the documents preselected; after migration `low` falls and `high` stays; *Download CBOM* works and *Copy SHA-256* matches the audit event.
- [ ] `E2E-A10-04` The platform administrator publishes a new risk model version (diff shown, signature ✓); the Mosca Lab reflects it.
- [ ] `IT-26`, `IT-27`, `SEC-A10-01…07`, `UT-39`, `UT-40` and the reference tests pass.

**A11 Assurance Lab**
- [ ] `E2E-A11-01` *Quick* fuzzing fills the compliance matrix live, ends with `0` failures, shows the donut and the report hash; clicking a cell opens the mutant inspector with the byte diff and the reproduction command.
- [ ] `E2E-A11-02` *Deployment Index* re-ranks the cards when the preset changes, shows the source chip (*measured* or *typical values*), the Pareto badge and the *Compare presets* table; custom sliders keep the total at 100.
- [ ] CLI: `pqdx-verify fuzz-report` exits 0 on a downloaded report and 1 after a manual edit.
- [ ] `IT-28`, `IT-29`, `SEC-A11-01…05`, `UT-41`, `UT-42` and the reference tests pass.

**D1 Demo Center**
- [ ] `E2E-D1-01` *Prepare demo data* is idempotent; *Run all server scenarios* (S02–S06, S13, S15–S18, S20) ends with "N of N attacks detected"; every guided scenario's buttons (including S19 and S21) deep-link correctly.
- [ ] `IT-23` passes.

**N1/N2**
- [ ] `docs/FUTURE_WORK.md` contains both write-ups with the measured numbers; a grep test confirms no `kyber_py`/`dilithium_py` import under `backend/app` or `backend/pqdx_core`.

**Global**
- [ ] `pytest -q` and `npm run test` are green; coverage gates met; `ruff`, `mypy`, `eslint`, `tsc --noEmit` clean.
- [ ] `docs/DEVIATIONS.md` lists every deviation (or states "none").

### 8.6 Load test — `backend/tests/load/locustfile.py`

Run only against the local SQLite backend with `.env.test`-style settings (`MAX_UPLOAD_BYTES=26214400`): `locust -f backend/tests/load/locustfile.py --host http://127.0.0.1:8000 --users 20 --spawn-rate 2 --run-time 5m --headless`. Preconditions: demo seed present; `RISK_ENFORCEMENT=off` (the script prepares with profile 2 regardless of document type). Success criteria: section 7.5 (Locust row).

```python
import io
import random
import string
from locust import HttpUser, between, task

PASSWORD = "Demo-Pass-2026!"
PASSPHRASE = "demo-key-passphrase"
API = "/api/v1"


class _Base(HttpUser):
    abstract = True
    wait_time = between(0.5, 2.0)
    email = ""

    def on_start(self):
        r = self.client.post(f"{API}/auth/login", json={"email": self.email, "password": PASSWORD}, name="login")
        r.raise_for_status()
        self.h = {"Authorization": f"Bearer {r.json()['access_token']}"}
        self.keys = self.client.get(f"{API}/keys/mine", headers=self.h, name="keys_mine").json()
        self.unlock(self.purposes, ("ML-KEM-768", "ML-DSA-65"))

    def unlock(self, purposes, algorithms):
        ids = [k["id"] for k in self.keys if k["purpose"] in purposes and k["algorithm"] in algorithms and k["status"] == "active"]
        self.client.post(f"{API}/keys/unlock", json={"key_ids": ids, "passphrase": PASSPHRASE}, headers=self.h, name="unlock").raise_for_status()


class SenderUser(_Base):
    email = "staff@college-a.test"
    purposes = ("sig",)

    def on_start(self):
        super().on_start()
        directory = self.client.get(f"{API}/institutions/directory", headers=self.h, name="directory").json()
        self.recipient = next(i["id"] for i in directory if i["slug"] == "hospital-b")

    @task(3)
    def send_document(self):
        text = "".join(random.choices(string.ascii_letters + " \n", k=100_000)).encode()
        files = {"file": ("load.txt", io.BytesIO(text), "text/plain")}
        r = self.client.post(f"{API}/documents", headers=self.h, files=files,
                             data={"title": "load test", "document_type": "circular"}, name="upload")
        if r.status_code != 201:
            return
        doc_id = r.json()["id"]
        p = self.client.post(f"{API}/documents/{doc_id}/prepare", headers=self.h,
                             json={"recipient_institution_ids": [self.recipient], "profile_id": 2}, name="prepare")
        if p.status_code == 200:
            self.client.post(f"{API}/documents/{doc_id}/send", headers=self.h, name="send")

    @task(1)
    def list_outbox(self):
        self.client.get(f"{API}/documents?box=outbox&limit=25", headers=self.h, name="outbox")


class ReceiverUser(_Base):
    email = "staff@hospital-b.test"
    purposes = ("kem",)

    @task(3)
    def process_inbox(self):
        r = self.client.get(f"{API}/documents?box=inbox&limit=5&sort=-sent_at", headers=self.h, name="inbox")
        for item in r.json().get("items", []):
            if item["recipient_status"] == "DELIVERED":
                self.client.post(f"{API}/documents/{item['id']}/accept", headers=self.h, name="accept")
            if item["recipient_status"] in ("DELIVERED", "ACCEPTED"):
                self.client.post(f"{API}/documents/{item['id']}/verify", headers=self.h, name="verify")
                break

    @task(1)
    def audit(self):
        self.client.get(f"{API}/audit?limit=25", headers=self.h, name="audit")
```

Locust `SenderUser:ReceiverUser` weights are 1:1 (`--users 20` gives 10 each). `hospital-b` staff has no `audit.view_own`; the `audit` task is expected to return `403` and is excluded from the failure criterion by the name filter `audit` (use `auditor@hospital-b.test` if audit load is wanted).

### 8.7 Frontend tests

- **Vitest unit/component tests** (`frontend/src/**/*.test.tsx`): `AuthContext` token refresh single-flight; `RequireRole`; `UnlockKeysDialog` (opens on `KEY_LOCKED`, retries once); `Stepper`; `ProofChecklist`; `MerkleTree` (path highlight for n = 1, 7, 8, 33); `ChainTimeline` states; `RedactedField`; chart components render the "Show as table" alternative; zod schemas parse the example payloads of 6.4.
- **Playwright E2E** (`frontend/e2e/*.spec.ts`): one spec file per feature id with the `E2E-*` cases of 8.5, running against `make dev` with the demo seed; screenshots saved to `frontend/e2e/artifacts/` for the demo deck.

---

## 9. Phased Implementation Roadmap

Build in this exact order. Each phase has an **exit gate**; do not start the next phase until the gate passes. Tick `- [ ]` → `- [x]` only when the named tests are green. Features follow the PDF's rule "built in order of increasing difficulty"; the shared foundations (core, database, keys, transparency engine) come first because every feature depends on them.

### Phase 0 — Repository, environment and smoke test

- [ ] Create the directory tree of section 2, `.gitignore` (including `.env`, `keystore/`, `data/`, `logs/`, `node_modules/`, `.venv/`), `Makefile`, `backend/pyproject.toml` (packages `pqdx_core`, `app`, `pqdx_verify`; console script `pqdx-verify = pqdx_verify.cli:main`), `requirements.txt`, `requirements-dev.txt`.
- [ ] Follow 3.3 steps 1–4 on the target machine; verify `import oqs` prints `True True` for ML-KEM-768 / ML-DSA-65 and record the liboqs and liboqs-python versions in `docs/DEVIATIONS.md` (header "Environment").
- [ ] Copy `pqdx_benchmark.py` (already tested) to `backend/scripts/` and run `python backend/scripts/pqdx_benchmark.py --backend liboqs --quick`; the output must say `OVERALL SECURITY TESTS: ALL PASSED` and `Backend used: liboqs`.
- [ ] Scaffold the frontend (`npm create vite@5.4 -- --template react-ts`), add Tailwind, React Router, TanStack Query, Recharts, lucide-react, zod, ESLint (+ jsx-a11y), Prettier, Vitest, Playwright with the versions of 1.5.
- [ ] `make lint` and `make test` run (with zero tests) without errors.

**Exit gate:** smoke test passes; `npm run dev` shows the Vite starter; `uvicorn` imports an empty `create_app`.

### Phase 1 — `pqdx_core`: protocol and crypto foundation (no web, no database)

- [ ] Copy verbatim: `canonical.py` (5.0.3), `merkle.py` (5.0.8), `envelope_core.py` (5.0.9), `keyfile.py` (5.0.10) and `tests/ref/test_ref.py` (8.1). Run: 109 tests pass (the strict `b64u_decode` / `hex_decode` of 5.0.3 are part of `canonical.py`).
- [ ] `algorithms.py`: registry, liboqs name resolution, lengths, per-call objects, X25519/ECDSA adapters (5.0.2). Tests `UT-05`.
- [ ] `profiles.py` (5.0.5) with `enabled_by_build` computation and coverage helper. `UT-06`.
- [ ] `signing.py` (5.0.4): `sign_components`, `verify_components`, label/ctx builders for every label in the table. `UT-09`.
- [ ] `manifest.py` (5.0.6): builder, validator, size/chunk calculations. `UT-07`.
- [ ] `package.py` (5.0.7): build (in-memory and streaming writer) and parse (in-memory and incremental reader). `UT-08`.
- [ ] `policy_rules.py` (5.0.11). `UT-10`.
- [ ] `cosign.py` (A3 code block). `UT-11`.
- [ ] `verify.py`: implement `CHK-01…CHK-12` as pure functions over data classes (package bytes, directory snapshot, policies, wraps, unlocked secrets) returning `CheckResult`; fail-closed wrapper. `UT-17`.
- [ ] Coverage of `pqdx_core` ≥ 95 %.

**Exit gate:** `pytest backend/tests/ref backend/tests/unit -k "UT_05 or UT_06 or UT_07 or UT_08 or UT_09 or UT_10 or UT_11 or UT_17"` green; `mypy --strict backend/pqdx_core` clean.

### Phase 2 — Backend foundation: config, database, storage, audit, bootstrap

- [ ] `config.py` with the validation rules of 3.1; `.env.example`, `.env.test`.
- [ ] `core/` modules: clock, ids, errors (5.0.13 table → exception classes + handlers + envelope + `X-Request-Id`), logging with redaction (7.2), ratelimit (5.0.1, `UT-03`), security helpers (7.1), permissions (1.3, `UT-01`).
- [ ] DAL: `db/base.py`, `db/sqlite.py` (WAL mode, foreign keys on, `batch` atomic), `migrator.py`, migration `0001_init.sql` (4.2 verbatim). `UT-18`, `UT-19`.
- [ ] Storage: `storage/base.py`, `storage/local.py` including `put_stream`/`get_stream`. `UT-34` (local part).
- [ ] Repositories for every table (SQL only) + `UT-20` layering/grep tests.
- [ ] `audit_service` with the algorithm of 5.0.14 and concurrency test. `UT-21`, `SEC-C9-01…03` (core-level).
- [ ] `main.py`: `create_app`, middleware (CORS, headers, request size, rate limit, request id), `lifespan` steps 1–8 of 3.2, `GET /public/health`, `GET /public/config`.
- [ ] `scripts/bootstrap_platform.py` (4.3) creating the platform institution, admin user, platform keys, policy v1, first status list and tree head (uses the key service functions from Phase 4 — implement the minimal `generate_platform_key` helper here and let Phase 4 reuse it).

**Exit gate:** `python backend/scripts/bootstrap_platform.py` succeeds twice in a row (idempotent); server starts; `GET /api/v1/public/health` returns ok; `UT-01, 03, 04, 18–21, 34` green.

### Phase 3 — Identity: authentication, users, institutions, permissions (C1, C2)

- [ ] `auth_service`, `user_service`, `institution_service`; routers `auth`, `institutions`, `users` (6.3.1–6.3.2) including lockout, refresh rotation, CSRF header rule, password-change gate.
- [ ] Alert service (minimal: create, list, ack) used by later phases (`alerts` router, 6.3.10).
- [ ] Tests: `UT-02`, `IT-01`, `IT-22` (login limiter), `SEC-C1-01`, `SEC-C1-02` (partial: permission part), `SEC-C2-01…04`.
- [ ] Frontend: `AppShell`, `AuthContext` (in-memory token, single-flight refresh), `RequireRole`, Login, Register Institution (stepper), Institutions admin page, Send Permissions matrix, Users page, session-expired modal, toast/skeleton/empty/error shared components, glossary popover component.
- [ ] Playwright `E2E-C1-01`, `E2E-C1-02`, `E2E-C2-01…03`.

**Exit gate:** DoD boxes of C1 and C2 ticked.

### Phase 4 — Keys, directory, key vault, transparency log engine (C3 + engine of A7)

- [ ] `key_vault` (5.0.10) with TTL sweep and throttle. `UT-22`.
- [ ] `transparency_service`: leaf cache, `append_atomic`, STH signing (with optional witness), startup self-check, proof endpoints. `UT-32`.
- [ ] `key_service`: generate (atomic file+DB+tlog+STH), rotate, revoke, expiry worker, coverage, platform key rotation. `directory_service`: entries, directory signatures, `verify-entry`, key-status list issuance, `GET /public/key-status-list`, `GET /public/trust-anchor`. `UT-23`.
- [ ] Routers `keys`, `transparency` (read endpoints only), `public` (trust anchor and status list).
- [ ] `scheduler.py` with `expiry_worker` and `status_list_worker`.
- [ ] Tests: `IT-02`, `IT-06` (key parts), `SEC-C3-01…06`.
- [ ] Frontend: My Keys, Generate Key wizard, Key Directory (with *Verify entry*), `UnlockKeysDialog` + global `KEY_LOCKED` handler, unlocked-keys indicator in the top bar.
- [ ] Playwright `E2E-C3-01…03`.

**Exit gate:** DoD of C3 ticked; `python backend/scripts/seed_demo.py` (keys part) creates all demo keys for three institutions.

### Phase 5 — Documents: upload, prepare, send, accept, verify, revoke (C4–C8, E4, A8 base)

- [ ] `document_service` (upload validation, drafts, sweeper) — C4. `SEC-C4-01…03`.
- [ ] `policy_service` basics (`current`, `versions`, `profiles`, `readiness`) and the profile selector data (needed by prepare).
- [ ] `send_service` — prepare and send exactly as C5 with chunked streaming (E4), multi-recipient wraps and sender copy (A8 base), evidence record hook (no-op until Phase 11), tlog monitor hook (no-op until Phase 16). `UT-24`, `SEC-C5-01…04`.
- [ ] `transfer_service` (state machines of 5.0.15), `verify_service` (wiring `pqdx_core.verify`, report model, summaries, PDF via `report_service`), plaintext streaming. `UT-25`, `UT-26`, `SEC-C7-01…07`.
- [ ] Document revoke (C8) and status-list reissue on revoke. `IT-03`, `IT-04` (profiles 1, 2, 6, 7), `IT-05`, `IT-19`.
- [ ] Routers `documents` (all of 6.3.5 except recipients add/remove and envelope), `alerts` integration for new documents.
- [ ] Frontend: New Document wizard (steps 1, 2, 4; step 3 placeholder hidden until A3), Outbox/Inbox/DocumentTable, Document detail tabs (Overview, Verification, Audit trail), Verification report page, Revoke dialog, Chunk Explorer (read-only part).
- [ ] Playwright `E2E-C4-01`, `E2E-C5-01/02`, `E2E-C6-01`, `E2E-C7-01`, `E2E-C8-01`, `E2E-E4-01` (verify-chunks part).

**Exit gate:** the first complete send → verify cycle works through the browser; DoD of C4–C8 ticked.

### Phase 6 — Audit, dashboard, benchmarks, security tests (C9, C10, C11, C12, C13)

- [ ] Audit endpoints (`list`, `verify`, `export`) and visibility rules; Audit Log page. `E2E-C9-01`.
- [ ] `dashboard` router and page, alerts panel, posture strip. `E2E-C13-01`.
- [ ] `benchmark_service` (all categories except `merkle_batch`, `migration`, `chunking`, which are added in their phases), results endpoints, export, compare, Benchmarks page with charts. `UT-33`, `IT-17`, `E2E-C11-01`.
- [ ] `security_test_service` with the sandbox and the catalogue loader; at this point register the tests of C1–C10 only; each later phase registers its `SEC-*` tests when its feature lands. `IT-18` is re-run at every later phase. `E2E-C12-01`.
- [ ] System Info page, security-header check, rate-limit toast. `E2E-C10-01`, `SEC-C10-01…02`.

**Exit gate:** DoD of C9–C13 ticked; a benchmark run on the reference laptop completes and its numbers are saved.

### Phase 7 — Extensions E1 and E2 (hybrid mode, parameter comparison)

- [ ] Verify profiles 3, 6, 7 end to end (`IT-04` for all enabled profiles), composite signing, both-signatures rule, low-order X25519 rejection. `SEC-E1-01…05`.
- [ ] Protection Modes page with the what-if simulator. `E2E-E1-01/02`.
- [ ] `GET /benchmarks/parameter-comparison` and the Parameter Lab page. `E2E-E2-01`.

**Exit gate:** DoD of E1, E2 ticked.

### Phase 8 — Extension E3: offline bundle, command-line verifier, public verifier page

- [ ] `pqdx_core/bundle.py` (build + verify for plain documents), `bundle_service`, endpoints `POST /documents/{id}/bundle`, `GET /bundles/{id}/download`, `GET /public/trust-anchor`, `POST /public/verify-bundle`.
- [ ] `pqdx_verify/cli.py` (`verify`, `show`, `fingerprint`; `disclosure` added in Phase 14, `audit-proof` in Phase 17, `fuzz-report` in Phase 19) with exit codes 0/1/2 and `--json`.
- [ ] Frontend: Export bundle modal, `/verify` public page.
- [ ] Tests: `UT-16` (plain-document part), `IT-21`, `SEC-E3-01…04`, `E2E-E3-01`.

**Exit gate:** DoD of E3 ticked; CLI works from a clean virtualenv with only `pqdx_core` installed.

### Phase 9 — A1: cross-family failover (HQC + SLH-DSA)

- [ ] Enable profiles 4 and 5 (if the build supports them), standby key generation flow, readiness endpoint, policy versions, emergency activate/lift with the typed confirmations, standby flag updates, alerts, downgrade rule R-POL-8 in `CHK-04`. `UT-27`, `IT-12`, `SEC-A1-01…05`.
- [ ] Crypto Policy Center page (all seven UI blocks) and the app-wide emergency banner. `E2E-A1-01`.
- [ ] Add profiles 4/5 to benchmarks with the reduced-iteration rule.
- [ ] If the build lacks HQC or SLH-DSA, implement the "unavailable" UI states and mark A1 tests as skipped with the reason; record this in `docs/DEVIATIONS.md`.

**Exit gate:** DoD of A1 ticked (or documented unavailable).

### Phase 10 — A2: long-term validity and archival seals

- [ ] `pqdx_core/evidence.py` (`validate_chain`, objects of A2), evidence creation in the send batch, `archive_service`, endpoints, renewal worker, platform archive key rotation, demo `expire-key` endpoint. `UT-15`, `UT-28`, `IT-13`, `SEC-A2-01…05`.
- [ ] Extend the bundle (`evidence`, `seals`) and CLI (`OFF-11`). `UT-16` (sealed part).
- [ ] Archive tab and Archive page with `ChainTimeline`. `E2E-A2-01/02`.

**Exit gate:** DoD of A2 ticked.

### Phase 11 — A3: mutual non-repudiation and t-of-n co-signing

- [ ] Approval policies (signed by the platform), approval workflow endpoints, `cosign` integration in `send_service` and `verify_service` (`CHK-09`), approval alerts, receipts (create/list/proof), receipt verification on read. `IT-07`, `IT-08`, `SEC-A3-01…07`.
- [ ] Extend bundle (`cosignatures`, `receipts`; `OFF-06`, `OFF-07`).
- [ ] Frontend: Approvals panel in the wizard (step 3 enabled), Approvals page (officer inbox + policy editor), Receipts tab and receipt icons, Sign receipt step in the report. `E2E-A3-01/02`.

**Exit gate:** DoD of A3 ticked.

### Phase 12 — A4: envelope inspector and zero-re-encryption migration

- [ ] `GET /documents/{id}/envelope` model with downgrade warnings; Envelope Inspector page and tab.
- [ ] `migration_service` (rewrap, reencrypt, witness chain, job runner, candidates, preview), witness verification inside `CHK-07`, startup cleanup of interrupted migrations. `UT-29`, `IT-14`, `SEC-A4-01…06`.
- [ ] Migration benchmark category (10/50/100 MiB) and the results chart.
- [ ] Migration Wizard. `E2E-A4-01/02`.

**Exit gate:** DoD of A4 ticked; migration benchmark numbers recorded.

### Phase 13 — A5: Merkle batch signing

- [ ] `pqdx_core/batch.py`, `batch_service` (background job), endpoints, batch proof storage, `CHK-08/11` batch branch, `OFF-05` batch branch, `merkle_batch` benchmark category. `UT-12`, `UT-30`, `IT-10`, `SEC-A5-01…06`.
- [ ] Batch Issue page with `MerkleTree` SVG component and comparison chart. `E2E-A5-01`.

**Exit gate:** DoD of A5 ticked.

### Phase 14 — A6: selective redaction

- [ ] `pqdx_core/redaction.py`, `record_service`, `disclosure_service`, endpoints, `CHK-11` record branch, disclosure verification in `pqdx_core` and in `pqdx-verify disclosure`, `POST /public/verify-disclosure`. `UT-13`, `UT-31`, `IT-11`, `SEC-A6-01…07`.
- [ ] Disclosure Builder page, Verify panel (also on `/verify`), demo tamper button. `E2E-A6-01`.

**Exit gate:** DoD of A6 ticked.

### Phase 15 — A7: monitors, split-view detection and attack simulations

- [ ] `pqdx_core/tlog.py` monitor logic, `monitor_service` with institution-local head storage, pinning, gossip heads endpoints, integration into prepare/send (`TLOG_VERIFICATION_FAILED`) and `CHK-06`, attack simulations (`key_swap` real with auto-restore; `rewrite_history`, `split_view` sandbox). `UT-14`, `IT-15`, `SEC-A7-01…06`.
- [ ] Key Transparency dashboard, `ProofChecklist`, app-wide red banner, shield icons in Key Directory. `E2E-A7-01/02`.

**Exit gate:** DoD of A7 ticked.

### Phase 16 — A8: broadcast management

- [ ] Recipient addenda (`addendum/v2`), add/remove recipient endpoints, `CHK-02` addendum rule, all-or-nothing failure details, storage-saving calculation. `IT-09`, `SEC-A8-01…05`.
- [ ] Broadcast panel in the wizard, per-recipient status table, Add/Remove dialogs. `E2E-A8-01/02`.

**Exit gate:** DoD of A8 ticked.

### Phase 17 — A9: epoch-sealed Merkle audit log

- [ ] Copy verbatim `pqdx_core/audit_epoch.py` (A9), `scoring.py` and `risk.py` (A10), `fuzz_core.py` (A11) and `tests/ref/test_ref_assurance.py` (8.1; the test file imports all four modules). Run both reference files: **143 tests pass**.
- [ ] Repository `audit_epochs.py`; `audit_epoch_service` (seal with integrity gate, proofs, `epochs/verify`, document proofs); label `audit-epoch/v2` in `signing.py`; permission `audit.seal`; `epoch_worker` and the fourth worker in `scheduler.py`; start-up steps 8–9 of 3.2; routers of 6.3.12. `UT-37`, `UT-43`.
- [ ] E3 integration: bundle member `audit_proofs`, check `OFF-12`, `pqdx-verify audit-proof`, `POST /public/verify-audit-proof`, `AP-01…AP-05`. `IT-24`.
- [ ] `audit_seal_monitor` (institution-local `last_audit_seal.json`, alerts `AUDIT_SEAL_OVERDUE`/`AUDIT_SEAL_FORK`). `UT-38`, `IT-25`, `SEC-A9-01…11`.
- [ ] Benchmark category `audit_epoch` (`include_audit`, `AUDIT_BENCH_SIZES`), extension of `UT-33`; register `SEC-A9-*` in the C12 catalogue.
- [ ] Frontend: Audit Seals page (four tabs), `EpochTimeline`, sealed chips in the Audit Log, *Audit proof* card on Document detail, dashboard chip. `E2E-A9-01…03`.

**Exit gate:** DoD of A9 ticked; 143 reference tests green.

### Phase 18 — A10: Mosca risk advisor, CBOM and Quantum Exposure Score

- [ ] Repositories `risk.py`; `risk_service` (assess, model load with signature verification, exposure) and `cbom_service`; risk model v1 in `bootstrap_platform.py`; label `risk-model/v2`; permissions `risk.view`, `risk.manage`, `cbom.export`; routers of 6.3.13; daily exposure check in `epoch_worker` (`EXPOSURE_HIGH`, `RISK_MODEL_TAMPERED`). `UT-39`, `UT-40`.
- [ ] Rules R-POL-9/10/11 and the shelf-life floor wired into prepare, send, batch creation, record issue and the migration target (`RISK_ENFORCEMENT`), `PrepareOut.risk`, `GET /documents/{id}/risk`. `IT-26`, `IT-27`, `SEC-A10-01…07`.
- [ ] Seed additions (4.3): officer ML-DSA-87 keys, three legacy classical documents; register `SEC-A10-*` in the C12 catalogue.
- [ ] Frontend: Risk Advisor panel with `MoscaGauge` in the wizard, Mosca Lab and risk-model editor, Crypto Inventory & Exposure page with `ExposureGauge`, dashboard chip, Key Directory warning marks. `E2E-A10-01…04`.

**Exit gate:** DoD of A10 ticked; the existing flows of C5, A3, A5, A6 still pass with `RISK_ENFORCEMENT=off` and the documented recommended profiles with `enforce`.

### Phase 19 — A11: adversarial package fuzzer and Deployment Index

- [ ] `fuzz_service` (sandbox, cryptographic mode, 22 structure-aware mutators, time box, live cells), repository `fuzz.py`, `index_service`, routers of 6.3.14, alert `FUZZ_FAILURE`, `pqdx-verify fuzz-report`. `UT-41`, `UT-42`, `IT-28`, `IT-29`, `SEC-A11-01…05`; register the fuzz summary on the Security Tests page.
- [ ] Frontend: Assurance Lab page (Fuzzer with `ComplianceMatrix` and mutant inspector with `ByteDiff`, Deployment Index with presets, Run history), dashboard chip. `E2E-A11-01/02`.
- [ ] Check the hardening claim of AD-28 end to end: run the quick fuzz and confirm operator FZ-19 is rejected for every profile.

**Exit gate:** DoD of A11 ticked; a quick fuzz run shows `failures = 0` on the reference laptop.

### Phase 20 — E5: cloud layer (Worker, D1, R2)

- [ ] `cloud/worker` (`index.ts`, `wrangler.toml`, `setup.sh`, schema copy), `tests/fakes/fake_worker.py`, `db/d1.py`, `storage/r2.py`, factories, settings validation for cloud variables, retries and error mapping, orphan-object sweeper, `POST /admin/cloud/ping`, `POST /admin/cloud/integrity-check`. `UT-34`, `UT-35`, `IT-20`, `SEC-E5-01…03`, `UT-19` (schema identity).
- [ ] Cloud benchmark mode with `storage_mode='cloud'` labelling; compare drawer. 
- [ ] Cloud Status page. `E2E-E5-01`.
- [ ] Run the real deployment once (`setup.sh`), execute IT-03 against it manually, and store one labelled cloud benchmark run.

**Exit gate:** DoD of E5 ticked.

### Phase 21 — D1: Demo Center and documentation

- [ ] `demo_service` implementing scenarios S02–S06, S13 (real key row with automatic restore), S15–S18, S20 (the other scenarios are guided); `ensure-seed`; scenario catalogue endpoint; Demo Center page with scripts, talking points, result timelines and *Run all server scenarios*. `IT-23`, `E2E-D1-01`.
- [ ] Generate `docs/DEMO_SCRIPT.md` from the scenario catalogue (order in Appendix B).
- [ ] Write `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/USER_ADMIN_GUIDE.md`, `docs/FUTURE_WORK.md` (N1, N2), *About → Limitations* page (static text of the limitations in 1.1, A2, A5, A4, A7, N1, N2).

**Exit gate:** a full dry run of the Appendix B demo order succeeds without manual fixes.

### Phase 22 — Hardening, load test, evidence and release

- [ ] Run the Locust scenario of 8.6; fix any ≥ 500 responses; record results in `docs/BENCHMARK_REPORT.md`.
- [ ] Run the full benchmark on the reference laptop with the performance governor; export CSV/JSON; fill `docs/BENCHMARK_REPORT.md` (tables of sizes, primitives, end-to-end, steps, merkle, migration, chunking, audit proofs, parameter sets, Deployment Index under every preset, local vs cloud) and record one full fuzz run (scope `full`, report hash) in the same file.
- [ ] Run `IT-18` (all `SEC-*` pass, including `SEC-A9-*`, `SEC-A10-*`, `SEC-A11-*`), full `pytest` (143 reference tests included), `npm run test`, `npm run e2e`; coverage gates; `ruff`, `mypy`, `eslint`, `tsc`.
- [ ] Security review against 7.7 guardrails (grep checks), verify no secrets in the repository, verify file modes of key files, run `UT-20` again.
- [ ] Screenshot set for the report from Playwright artifacts; one-command demo start (`make demo`).
- [ ] Final check of every Definition-of-Done box in 8.5; update `docs/DEVIATIONS.md`.

**Exit gate:** all boxes of section 8.5 ticked; tag `v1.0.0`.

---

## Appendix A — Traceability: source abstract → specification

| Abstract item | Specification |
|---|---|
| Institutions register and are approved; users, roles, permissions between institutions | C1, C2, 1.3 |
| Trusted key directory; registration, expiry, rotation, revocation, key history; private keys never plaintext in DB | C3, 4.2 `keys`, 5.0.10 |
| Upload with type/size validation, identifiers, encrypted storage of packages only | C4, 5.0.7, 4.4 |
| Transfer with inbox/outbox, accept/reject, status tracking | C5, C6, 5.0.15 |
| Document-level revocation (no recall of downloaded copies) | C8 |
| Verification report (decryption, signature, key trust, hash) | C7, 5.0.12 |
| Tamper-evident hash-chained audit log with integrity check | C9, 5.0.14 |
| Crypto-agility through versioned policies stored with each package | C5, 5.0.5, 5.0.11, A1 |
| TLS, authorization on every operation, rate limiting, input validation, replay protection, tag failure rejection | C10, 7.1–7.4 |
| Benchmark module, load tests, security test suite | C11, C12, 8.4, 8.6 |
| Extension 1 hybrid mode | E1 |
| Extension 2 ML-DSA/ML-KEM parameter comparison | E2 |
| Extension 3 offline verification tool | E3 |
| Extension 4 chunked encryption | E4 |
| Extension 5 cloud deployment with D1 and R2 | E5 |
| Feature 1 cross-family failover | A1 |
| Feature 2 long-term validity (TNFL) | A2 |
| Feature 3 mutual non-repudiation and t-of-n co-signing | A3 |
| Feature 4 hybrid envelope and zero-re-encryption migration | A4 |
| Feature 5 Merkle batch signing | A5 |
| Feature 6 selective redaction | A6 |
| Feature 7 key transparency log | A7 |
| Feature 8 multi-recipient broadcast envelope | A8 |
| Added in 1.1.0 — epoch-based Merkle audit log with offline inclusion proofs (Gemini contribution 1) | A9, `OFF-12`, 4.2 `audit_epochs` |
| Added in 1.1.0 — Mosca-driven adaptive crypto-agility, live CBOM and exposure score (Gemini contribution 2) | A10, R-POL-9…11, 4.2 `risk_models`, `risk_assessments` |
| Gemini contribution 3 — composite binding and zero-re-encryption migration | already delivered by A4 and A1 (AD-24) |
| Added in 1.1.0 — adversarial package fuzzer and multi-criteria Deployment Index (Gemini contribution 4) | A11, 4.2 `fuzz_runs` |
| Not implemented: custom lattice mKEM; pure-Python FIPS 203 | N1, N2 |
| UI element for each feature; Advanced Security navigation group | 5.1, each feature's UI/UX block, D1 |

## Appendix B — Presentation order for the teacher demo (about 25 minutes)

| Min | Step | Where | Message |
|---|---|---|---|
| 0–2 | Problem and the three promises (confidential, authentic, unaltered) | slides | Harvest-now-decrypt-later and trust-now-forge-later |
| 2–5 | Send a circular as College A → Hospital B (profile LATTICE; tier 0 under the default risk model); verify; show the 12-check report | New Document, Verification | C4–C7 |
| 5–6 | Protection Modes what-if simulator | `/advanced/modes` | E1 |
| 6–8 | Tamper attacks S02, S03, S05 | Demo Center | Everything is detected |
| 8–10 | 2-of-3 approval + signed receipt | Approvals, Receipts | A3 |
| 10–11 | Key swap attack on the transparency log | Key Transparency | A7 |
| 11–12 | Seal a document, expire the key, offline verify with the CLI | Archive + terminal | A2, E3 |
| 12–13 | Lattice-Emergency Mode on and off | Crypto Policy Center | A1 |
| 13–14 | Batch of 100 documents and Merkle path | Batch Issue | A5 |
| 14–15 | Reveal 3 of 7 fields, verify with the CLI | Disclosure Builder | A6 |
| 15–16 | Migration wizard: re-wrap vs re-encrypt | Migration Wizard | A4 |
| 16–17 | Broadcast to 3 institutions | New Document | A8 |
| 17–18 | Prove one audit event with a 500-byte proof; press *Try to cheat*; verify the same proof offline with the CLI | Audit Seals + terminal | A9 |
| 18–20 | Move the retention slider until the Mosca gauge turns red; show classical being blocked for a 30-year medical report; open the exposure gauge and the CBOM | New Document, Crypto Inventory | A10 |
| 20–22 | Quick fuzz run and the compliance matrix; switch the Deployment Index presets | Assurance Lab | A11 |
| 22–23 | Benchmarks: sizes, times, parameter lab, local vs cloud | Benchmarks, Parameter Lab, Cloud Status | C11, E2, E5 |
| 23–25 | Honest limitations and what was deliberately not built (N1, N2) | slides / About | Research prototype, no new cryptography |

---

*End of MASTER_SPEC.md*
