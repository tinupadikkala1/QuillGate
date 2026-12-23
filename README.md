# QuillGate / PQDX

Crypto-agile, post-quantum secure document exchange and verification platform for multiple institutions. Built strictly according to [`MASTER_SPEC_v1.1.0.md`](MASTER_SPEC_v1.1.0.md).

> **Research prototype**: not independently certified, not claimed to be "quantum-proof".

## Quick Start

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
python backend/scripts/seed_demo.py   # optional demo data

# 4. Run backend (terminal 1)
cd backend && uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --reload

# 5. Run frontend (terminal 2)
cd frontend && npm install && npm run dev
```

## Verification

```bash
.venv/bin/pytest backend/tests -q
cd frontend && npm run test
```
