# QuillGate (PQDX v1.1.0) — Architecture

## Overview
QuillGate is a crypto-agile, post-quantum secure document exchange and verification platform for multiple institutions, built as an academic research prototype following `MASTER_SPEC_v1.1.0.md`.

```text
React + TypeScript Workbench (Vite / Tailwind / TanStack Query / Recharts)
        │  HTTPS JSON + HttpOnly refresh cookie + in-memory JWT
        ▼
FastAPI Backend (backend/app/)
  ├── Routers: auth, institutions, users, keys, documents, audit,
  │            dashboard, verify, policy, tlog, benchmarks,
  │            security_tests, advanced
  ├── Services: auth_service, key_service, document_service,
  │             audit_service, audit_epoch_service, key_vault
  ├── Pure Crypto Core (backend/pqdx_core/)
  │     └── algorithms (liboqs 0.16 + cryptography), canonical (AD-28),
  │         merkle (RFC 6962 SHA3-256), envelope_core (AES-256-GCM),
  │         signing, manifest, policy_rules, batch, redaction, tlog,
  │         audit_epoch, scoring, risk, fuzz_core, bundle
  ├── Async SQL DAL (no ORM, `?` placeholders) → SQLite (D1-compatible schema)
  └── Object Storage → Local filesystem (or optional Cloudflare Worker proxy)
```

## Key Design Decisions
- **Crypto-agility**: Profiles 1–7 decouple application logic from algorithm primitives (`ECDSA-P256`/`X25519`, `ML-KEM`, `ML-DSA`, `SLH-DSA`). Missing mechanisms fail closed.
- **Strict canonical decoding (`AD-28`)**: Unpadded base64url, lowercase fixed-length hex, and canonical JSON with no floats inside signed or hashed payloads.
- **Domain separation**: Every signature includes a versioned label (`manifest/v2`, `key-entry/v2`, `status-list/v2`, `policy/v2`, `audit-epoch/v2`, `sth/v2`) and length-prefixed context tuple.
- **Offline verification (`E3`)**: `pqdx-verify` CLI and `/verify` UI validate `pqdx-bundle/1` against a pinned trust anchor without trusting the server.
- **Tamper-evident logs**: Both the audit log (`A9` Merkle epochs) and key transparency log (`A7` RFC 6962 STH) provide verifiable inclusion proofs.

## Limitations
- Academic research prototype — not independently audited or FIPS-certified.
- `HQC-192` is not exposed under that literal name in `liboqs 0.16.0`; see `docs/DEVIATIONS.md`.
