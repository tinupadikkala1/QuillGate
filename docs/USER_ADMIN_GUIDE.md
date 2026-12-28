# QuillGate (PQDX v1.1.0) — User & Admin Guide

## Roles
- **Platform Admin**: Approves institutions, manages trust pairs, publishes crypto policies (`A1`), seals audit epochs (`A9`), runs benchmarks (`C11`) & security self-tests (`C12`), views system info (`C10`).
- **Institution Admin / Staff**: Manages institution keys (`C3`), uploads, prepares, sends, accepts, verifies, downloads, and revokes documents (`C4`–`C8`), builds batches (`A5`) and selective disclosures (`A6`).
- **Auditor**: Views audit logs (`C9`), verifies hash chains and epoch seals (`A9`), inspects transparency log (`A7`), runs benchmarks and security self-tests.

## Quick Local Run
1. **Backend**:
   ```bash
   .venv/bin/uvicorn app.main:app --app-dir backend --reload
   ```
2. **Frontend**:
   ```bash
   npm --prefix frontend run dev
   ```
3. **Standalone Offline CLI**:
   ```bash
   .venv/bin/pqdx-verify verify bundle.json --trust-anchor trust-anchor.json --file original.pdf
   ```

## Common Workflows
- **Send a document**: Go to **New Document**, upload plaintext, pick recipient & protection profile (checked against Mosca risk), unlock signing keys, and click **Send**.
- **Verify & download**: Open the item in **Inbox**, click **Accept**, then **Verify Now** (runs 12 checks), then **Download Plaintext**.
- **Export offline proof**: Click **Export Bundle (E3)** on any sent document and upload it on **Offline Verifier** (`/verify`) or pass to `pqdx-verify`.
- **Seal audit logs**: On **Audit Log** (`/audit`) or **Audit Seals** (`/advanced/audit-seals`), click **Seal now**, then enter any sealed `seq` to verify `AP-01`…`AP-05`.
- **Update policy**: On **Policy Center** (`/admin/policy`), select allowed enabled profiles, default profile, minimum rank, and publish a new signed version.
