# QuillGate (PQDX v1.1.0) — Threat Model

## Scope & Assets
- **Plaintext documents** exchanged between approved institutions.
- **Private signing & KEM keys** stored encrypted at rest (Argon2id + AES-256-GCM keyfiles) and unlocked in memory with TTL.
- **Trust anchors & policy history** governing which algorithms are permitted.
- **Audit logs & key transparency log** providing non-repudiation and tamper evidence.

## Threats & Mitigations

| Threat | Mitigation |
|--------|------------|
| **Harvest Now, Decrypt Later (HNDL)** | Mosca inequality (`X + Y > Z`) risk gate (`A10`) blocks classical-only profiles for long-lived sensitive documents and recommends PQ/hybrid profiles. |
| **Algorithm downgrade / confusion** | Signed versioned policy (`A1`), explicit `LOWER MINIMUM PROFILE` confirmation, and domain-separated signatures binding profile ID and policy version. |
| **Ciphertext tampering / reorder / truncation** | Chunked AES-256-GCM (`envelope_core.py`) with index + `is_last` flag + manifest hash bound into AAD (`CHK-07`). |
| **Malformed encoding / parser ambiguity** | Strict unpadded base64url, lowercase hex, and no-float canonical JSON (`AD-28`). |
| **Key substitution / split view** | Signed Key Directory (`C3`) + RFC 6962 Key Transparency Log (`A7`) with STH, inclusion, and consistency proofs. |
| **Audit log deletion or rewrite** | Hash-chained audit log (`C9`) sealed into signed Merkle epochs (`A9`) with integrity gates refusing to seal broken chains. |
| **Replay of encrypted packages** | Unique `package_sha256_hex` constraint and per-document random `nonce_prefix`. |

## Out of Scope / Residual Risks
- Compromised client endpoint or host OS memory while keys are unlocked.
- Side-channel attacks on underlying Python or system libraries.
- Production PKI governance, HSM backing, and formal certification.
