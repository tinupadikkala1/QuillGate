# QuillGate (PQDX v1.1.0) — Future Work

Potential enhancements beyond this academic prototype:

- **HSM / Hardware Key Custody**: Replace local Argon2id + AES-256-GCM keyfiles with PKCS#11 / KMS-backed signing and KEM operations.
- **Full `HQC-192` Mechanism Mapping**: Add explicit mechanism negotiation once `liboqs` standardizes `HQC-192` naming (currently `HQC-1/3/5`).
- **Live Cloudflare Worker + D1 Deployment**: Wire end-to-end automated sync tests against a deployed Worker/R2/D1 environment for `E5`.
- **External Transparency Log Witnesses**: Add independent third-party witness co-signing for `tlog_sth` and cross-institution head gossip.
- **Background Renewal Worker**: Automate periodic `SLH-DSA` archival seal renewal (`A2`) and scheduled `A9` audit epoch sealing.
- **Independent Cryptographic Audit**: Conduct third-party protocol review, constant-time auditing, and side-channel testing prior to any production use.
