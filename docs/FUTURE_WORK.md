# QuillGate (PQDX v1.1.0) — Future Work

Enhancements already prepared locally vs. items that require external infrastructure, hardware, or independent third parties:

- **HSM / Hardware Key Custody**: `KeyCustodyProvider` protocol and `LocalKeyfileCustody` default adapter are in `backend/app/services/key_custody.py`. Plugging in PKCS#11 / cloud KMS hardware requires physical hardware or KMS credentials.
- **Literal `HQC-192` Mechanism Standardization**: `HQC-192` currently maps to `liboqs 0.16.0`'s NIST Category 3 revision `HQC-3` (`hqc@161cd4f`, documented in `docs/DEVIATIONS.md`); revisit once NIST finalizes HQC parameter naming and sizes.
- **Live Cloudflare Worker + R2 / D1 Deployment**: Scaffold exists in `cloud/worker/`. End-to-end automated sync tests require a live Cloudflare account and database credentials (`E5`).
- **External Transparency Log Witnesses**: Local `witness_sig` co-signing of `tlog_sth` is implemented and verified (`backend/app/routers/tlog.py`, `backend/app/services/key_service.py`), using a separate local prototype key. Independent third-party witness hosts and multi-org federation remain external work.
- **Background Renewal Worker (Complete Locally)**: Automated `SLH-DSA-SHA2-128s` archival seal renewal (`A2`), expiring-key alerts, and `A9` audit epoch sealing are implemented in `backend/app/services/maintenance_worker.py` with an optional periodic loop controlled by `MAINTENANCE_INTERVAL_SECONDS`.
- **Independent Cryptographic Audit**: Automated internal static hygiene checks live in `backend/scripts/security_audit.py` and are recorded in `docs/INTERNAL_SECURITY_REVIEW.md` (`62` files scanned, `0` blocking findings). Third-party protocol review, constant-time auditing, and side-channel testing are still required prior to any production use.
