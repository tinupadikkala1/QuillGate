# QuillGate (PQDX v1.1.0) — Internal Security Hygiene Review

> **Disclaimer:** This is an automated internal review of the QuillGate academic research prototype. It does **not** constitute an independent third-party cryptographic audit, formal verification, constant-time/side-channel audit, or production security certification.

**Date:** 2026-12-28  
**Automated script:** `backend/scripts/security_audit.py`

---

## 1. Static Hygiene Audit Results (`backend/scripts/security_audit.py`)

- **Files scanned:** `62` Python modules across `backend/app/` and `backend/pqdx_core/`
- **Blocking findings:** `0` (`passed: true`)
- **Forbidden crypto / ORM imports** (`kyber_py`, `dilithium_py`, `sphincs`, `sqlalchemy`, `sqlmodel`, `peewee`, `tortoise`, `django`): **0 found**
- **Unsafe execution patterns** (`eval(`, `exec(`, `pickle.load`, `yaml.load(`, `shell=True`): **0 found**
- **File permission guards:**
  - `key_service_0600` (`0o600` atomic keyfile writes): **PASS**
  - `key_vault_mode_check` (`0o077` fail-closed mode verification): **PASS**
  - `document_service_0600` (`0o600` draft writes): **PASS**

### SQL f-string Review Notes (`6` non-blocking notes)
All six `db.execute` / `fetch_one` / `fetch_all` f-strings compose static clause templates with bound `?` placeholders only (no user string interpolation):
- `app/routers/audit.py:74` — hardcoded `clauses` (`actor_institution_id = ?`, `event_type = ?`, `entity_id = ?`)
- `app/routers/dashboard.py:96` — hardcoded `clauses` (`institution_id = ?`, `acknowledged_at IS (NOT) NULL`)
- `app/routers/institutions.py:86, 107` — hardcoded `clauses` (`status = ?`, `LOWER(name) LIKE ?`)
- `app/routers/keys.py:111` — hardcoded filter clauses with `?` bindings
- `app/routers/users.py:79` — hardcoded filter clauses with `?` bindings

## 2. Cryptographic & Adversarial Verification
- **Live `liboqs 0.16.0` primitives:** All 7 profiles enabled (`CLASSICAL`, `LATTICE`, `HYBRID`, `NONLATTICE` via `HQC-3`, `CROSS_DUAL`, `LATTICE_L1`, `LATTICE_L5`); `keys.liboqs_name` explicitly logs `"HQC-3"` per `docs/DEVIATIONS.md`.
- **22-Operator Adversarial Fuzzer (`A11`, `seed=42`):** `154/154` cells passing (`compliance_permille: 1000`), `294` mutants / `0` accepted after closing the `generation == 1` `pkg.header["key_wraps"]` verification gap and missing `ctx_witness` import in `verify.py` (`57d6292`).
- **Known style debt:** `ruff check` reports `845` pre-existing style/line-length items across the repository (mostly `E501` line length in older files); not treated as security defects and left untouched to keep diffs focused.

## 3. Not Feasible / Not Required for Academic Prototype
These items are intentionally out of scope for this academic prototype and would only apply to regulated production deployments:
- **Physical HSM / PKCS#11 / KMS key custody** — *Not feasible / not required* (cost and incomplete commercial KMS PQC coverage; interface prepared in `backend/app/services/key_custody.py`).
- **Independent external third-party witness hosts for `tlog_sth`** — *Not feasible / not required* (requires separate independent organizations; a separate local `witness_sig` key currently co-signs STHs).
- **Literal `HQC-192` naming** — *Not feasible locally* (upstream NIST / `liboqs 0.16.0` naming dependency; mapped to `HQC-3` and documented in `docs/DEVIATIONS.md`).
- **Independent third-party cryptographic review, constant-time verification, and side-channel testing** — *Not feasible / not required* (costly external engagement; replaced for prototype purposes by automated internal checks and `A11` fuzzing).
- **Live Cloudflare Worker / R2 / D1 database deployment (`E5`)** — *Deferred* (requires external account/database setup; scaffold lives in `cloud/worker/`).
