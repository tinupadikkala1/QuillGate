# QuillGate (`PQDX v1.1.0`)

Crypto-agile, post-quantum secure document exchange and verification platform for multiple institutions, built strictly according to [`MASTER_SPEC_v1.1.0.md`](MASTER_SPEC_v1.1.0.md).

> **Research prototype**: Academic software prototype using `liboqs 0.16.0`, `cryptography`, and `argon2-cffi`. Not independently audited, certified, or claimed to be "quantum-proof".

---

## Key Features & UI Routes

| Area | Route | Spec IDs |
|---|---|---|
| Security Posture & Live Dashboard + Alerts | `/` | `C13` |
| Demo Center (6 guided scenarios) | `/demo` | `D1` |
| Document Exchange (Upload, Send, Verify, Revoke, Receipts, Seals, Addenda) | `/documents/new`, `/inbox`, `/outbox`, `/documents/:id` | `C4`–`C8`, `A2`, `A3`, `A8` |
| Keys & Signed Directory | `/keys` | `C3` |
| Institutions & Trust Pairs | `/admin/institutions` | `C1` |
| Crypto Policy Center & Lattice Emergency Mode | `/admin/policy` | `A1` |
| Audit Log (hash-chained + JSONL export) | `/audit` | `C9` |
| Audit Epoch Seals & Inclusion Proofs (`AP-01`…`AP-05`) | `/advanced/audit-seals` | `A9` |
| Key Transparency Log, Proofs & Split-View Gossip Monitor | `/advanced/transparency` | `A7` |
| System Info, Security Headers & Maintenance Worker | `/admin/system` | `C10` |
| Crypto Benchmarks (Recharts) | `/advanced/benchmarks` | `C11` |
| Security Self-Tests (12 tamper/decoding checks) | `/advanced/security-tests` | `C12` |
| Advanced Studio (Batch Issuance, Selective Disclosure, Envelope/Chunk Inspector, Cloud Status) | `/advanced/studio` | `A4`–`A6`, `E4`, `E5` |
| Protection Modes ("What if…?" simulator) | `/advanced/modes` | `E1` |
| Parameter Lab (overhead & security rank comparison) | `/advanced/parameters` | `E2` |
| Risk & Mosca Lab ($X + Y > Z$) | `/advanced/risk` | `A10` |
| Assurance Lab (Deployment Index + 22-operator catalogue) | `/advanced/assurance` | `A11` |
| Offline Evidence Bundle Verifier (`OFF-01`…`OFF-12`) | `/verify` | `E3` |
| People (add, edit and deactivate accounts) | `/admin/users` | `C2` |
| Cloud Status (D1 / R2 connection, integrity check) | `/admin/cloud` | `E5` |
| Cryptography Glossary | `/glossary` | — |

---

## Quick Start

**Quickest way to see it running:** run `make setup` once, then `make dev`, and open <http://localhost:5173>. Press Ctrl+C to stop. It creates demo accounts and keeps its data in `data/demo`. On Linux, `make desktop` adds a QuillGate icon to the applications menu that opens it in its own window, without a terminal (needs Chrome or Chromium). The steps below are for a manual setup.

```bash
# 1. Backend virtualenv & dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements-dev.txt
pip install -e backend

# 2. Configure environment
cp .env.example .env   # set SECRET_KEY and PLATFORM_* values
mkdir -p data/packages data/drafts data/bundles keystore logs

# 3. Bootstrap database & platform keys
python backend/scripts/bootstrap_platform.py
python backend/scripts/seed_demo.py   # optional demo institutions & users

# 4. Run backend (terminal 1)
uvicorn app.main:create_app --app-dir backend --factory --host 127.0.0.1 --port 8000 --reload

# 5. Run frontend (terminal 2)
npm --prefix frontend install
npm --prefix frontend run dev
```

### Standalone Offline Verifier CLI (`E3`)
```bash
.venv/bin/pqdx-verify verify bundle.json --trust-anchor trust-anchor.json --file original.pdf
```

### Share it with a temporary link
Run `make share` to let other people open the cloud version from their own computers. It prints a public
`trycloudflare.com` address that works until you press Ctrl+C, and is different each time. It needs the cloud
database below, and uses its private passwords (`data/cloud/passwords.txt`), never the public demo ones.

### Cloud database on Cloudflare D1 and R2 (`E5`)
Run `make cloud-setup` once, then `make cloud`. [`cloud/worker/README.md`](cloud/worker/README.md) explains each step.

---

## Verification

- **Backend tests** (`219 passed`):
  ```bash
  .venv/bin/pytest backend/tests -q
  ```
- **Frontend type-check & production build**:
  ```bash
  npm --prefix frontend run build
  ```

---

## Documentation

- [`docs/PROGRESS.md`](docs/PROGRESS.md) — Phase-by-phase build log & commit hashes
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System layers & cryptographic design decisions
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Threats, mitigations & residual risks
- [`docs/USER_ADMIN_GUIDE.md`](docs/USER_ADMIN_GUIDE.md) — Roles, setup & operational workflows
- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — 5-minute guided demo script
- [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) — `C11` benchmark methodology & reproduction
- [`docs/COMPARATIVE_ANALYSIS.md`](docs/COMPARATIVE_ANALYSIS.md) — Traditional vs. post-quantum comparative analysis
- [`docs/DEVIATIONS.md`](docs/DEVIATIONS.md) — Spec deviations (`liboqs 0.16.0` `HQC-192` naming, Node version)
- [`docs/FUTURE_WORK.md`](docs/FUTURE_WORK.md) — Post-prototype roadmap
- [`docs/MTECH_RESEARCH_EXTENSIONS_SPEC.md`](docs/MTECH_RESEARCH_EXTENSIONS_SPEC.md) — Full blueprint, wiring, budgets, status tracker & IEEE/ACM/IACR bibliography for planned `R1`–`R7` research extensions
