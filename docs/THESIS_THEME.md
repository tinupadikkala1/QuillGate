# QuillGate — Unifying Thesis Theme & 3-Pillar Architecture

> **Reusable framing for thesis writing, synopsis, slides, conference papers, and M.Tech viva defense.**

## Unifying Title / Theme

**"QuillGate: A Crypto-Agile, Formally Verified, and Privacy-Preserving Post-Quantum Document Exchange Framework for Institutional Governance"**

### One-Line Elevator Pitch

Instead of wrapping post-quantum primitives around a basic file-upload app, QuillGate innovates **above the NIST-standardized primitive layer** (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `HQC-3`) to deliver an end-to-end institutional document exchange system that is **crypto-agile and formally verified**, **governed for decades-long legal verifiability**, and **fast and privacy-preserving at scale**.

---

## The 3 Pillars (All Integrated in One System)

All 3 pillars operate together inside the same QuillGate platform rather than as isolated demos:

### Pillar 1 — Crypto-Agile & Formally Verified Core (`A1`, `A4`, `R1`, `R4`)
*Decides **how** documents are protected and proves the protocol logic is sound.*

- **Cross-Family Crypto-Agility (`A1`):** Policy-driven switching across Classical (`X25519` / `ECDSA-P256`), Lattice (`ML-KEM` / `ML-DSA`), Hybrid, Non-Lattice Emergency (`HQC-3` / `SLH-DSA-SHA2-128s`), and Cross-Dual profiles.
- **Custom Hybrid Envelope & Zero-Re-Encryption Migration (`A4`):** Transcript-bound `HKDF-SHA256` KEK derivation, domain-separated composite signing, and DEK-only re-wrap migration (`mode='rewrap'`) alongside full re-encryption (`mode='reencrypt'`).
- **Hybrid KEM Combiner Lab (`R1`):** Pluggable combiners (`KitchenSink`, `QSF`/`X-Wing`, `Dual-PRF`, and lab-only `NaiveXOR`) with automated attack simulation (`ATK-01`–`ATK-05`).
- **Machine-Checked Formal Verification (`R4`):** 8 modular `ProVerif 2.05` models (4 base protocols + 4 deliberate mutants) verifying envelope secrecy, co-signing, transparency-log equivocation resistance, and migration downgrade resistance.

### Pillar 2 — Long-Term Institutional Governance (`A2`, `A3`, `A7`, `R6`, `R7`)
*Controls **who** can issue, verify, renew, and recover keys over decades.*

- **TNFL Defense via `SLH-DSA` Archival Renewal (`A2`):** Chained Long-Term Validation evidence records and hash-based `SLH-DSA-SHA2-128s` archival seals (manual + automated renewal) so signatures stay verifiable after original keys expire.
- **Mutual Non-Repudiation & $t$-of-$n$ Co-Signing (`A3`):** Distinct-role officer approval threshold enforcement before dispatch, plus recipient-signed Proof-of-Receipt tokens.
- **Post-Quantum Key Transparency (`A7` + `R7`):** Append-only RFC 6962/9162 Merkle log with Signed Tree Heads (STH), inclusion/consistency proofs, split-view gossip/tamper simulations, C2SP `tlog-witness` interop, optional GitHub witness (`witness-log`), and OpenTimestamps anchoring.
- **Quantum-Safe Key Recovery (`R6`):** `PQ-VSS-Lite` using $\text{GF}(2^8)$ Shamir $(t, n)$ secret sharing with salted SHA-256 Merkle share commitments.

### Pillar 3 — Privacy-Preserving & Amortized Delivery (`A5`, `A6`, `R3`, `R5`, `A8`)
*Makes bulk issuance, partial disclosure, and cloud transfer **fast and private**.*

- **Merkle Tree Batch Signing (`A5`):** Amortizes one `ML-DSA-65` signature across $N$ documents using domain-separated `SHA3-256` Merkle trees (`0x00`/`0x01` prefixes) and $O(\log N)$ inclusion proofs.
- **Selective Redaction (`A6`) & Predicate Disclosure (`R5`):** Salted Merkle commitments (`pqdx-disclosure/1`) for revealing chosen fields without breaking the issuer's signature, extended with pre-declared threshold predicates (`pqdx-disclosure/2`).
- **Padmé Length-Hiding Envelopes (`R3`):** Authenticated `PDM1` inner framing with Padmé padding (≤ 12% overhead) and mutual-information / Bayes leakage evaluation.
- **Multi-Recipient Broadcast Envelope (`A8`):** Encrypts the payload once with `AES-256-GCM`, wraps the DEK per recipient, and supports signed post-send recipient addenda.

*(Supporting decision layer: `R2` Stochastic Mosca Risk Engine, DP Knapsack Migration Optimizer, and CycloneDX 1.6 CBOM generation/validation.)*

---

## Single End-to-End Story (How All 3 Pillars Connect)

Use **one institutional flow** — *University A issuing a degree transcript to Student / Employer B*:

1. **Pillar 1** selects the active cryptographic profile via policy (`LATTICE`, `HYBRID`, or emergency `NONLATTICE`), protects the document with a verified hybrid combiner and envelope, and relies on protocols checked in `ProVerif 2.05`.
2. **Pillar 2** enforces $t$-of-$n$ officer approvals before sending, checks public keys against the append-only Key Transparency log (with witness support), safeguards key custody via `PQ-VSS-Lite`, captures a signed recipient receipt, and chains `SLH-DSA` archival seals for long-term legal verifiability.
3. **Pillar 3** amortizes signing across bulk cohorts via Merkle batching, hides exact payload sizes with Padmé padding, shares a single ciphertext across multiple recipients, and lets the student later disclose only selected fields or threshold predicates (e.g., `GPA >= 7.5`) with offline CLI verification.

---

## Suggested Viva & Presentation Strategy

- **Time split:** Spend ~**80%** of speaking time on **2–3 deep live demos** and ~**20%** showing how the remaining pillars complete the architecture.
- **High-impact live demos:**
  1. **Selective disclosure (`A6`/`R5`)** → uncheck sensitive fields, export redacted bundle, verify **VALID** offline via `pqdx_verify`.
  2. **ProVerif mutant failure (`R4`)** → show a base model passing and its deliberate mutant failing with a concrete attack trace.
  3. **Key Transparency tamper (`A7`)** → alter/fork the log and show immediate consistency / split-view detection.
  4. **$t$-of-$n$ co-signing block (`A3`)** → `1-of-2` blocked, `2-of-2` unlocked.

---

## Honest Proof-of-Concept Scope & Limitations (Preempting Examiner Questions)

- **Proof of Concept, not production-certified:** Demonstrates architecture, protocols, and empirical behavior locally; does not claim third-party side-channel auditing or FIPS 140-3 HSM custody.
- **Symbolic verification (`R4`):** `ProVerif` proves properties under the Dolev–Yao symbolic model (perfect cryptography assumption), not computational reductions or constant-time C/Python behavior.
- **Upstream `liboqs 0.16.0` naming (`A1`):** Logical `HQC-192` maps to NIST Category 3 `HQC-3` (see [`docs/DEVIATIONS.md`](DEVIATIONS.md)).
- **Predicate disclosure (`R5`):** Supports pre-declared threshold predicates via salted Merkle commitments, not arbitrary general-purpose ZK-SNARK circuits.
- **Cloud storage/DB (`E5`):** Local SQLite + filesystem backend is used for the PoC; live Cloudflare Worker/D1/R2 sync is deferred (scaffold in `cloud/worker/`).

---

## Related Project Documents

- [`docs/PROGRESS.md`](PROGRESS.md) — implementation status and commit hashes (`A1`–`A8`, `R1`–`R7`)
- [`docs/MTECH_RESEARCH_EXTENSIONS_SPEC.md`](MTECH_RESEARCH_EXTENSIONS_SPEC.md) — full `R1`–`R7` spec and 20 peer-reviewed/standards references
- [`docs/COMPARATIVE_ANALYSIS.md`](COMPARATIVE_ANALYSIS.md) — academic positioning
- [`docs/DEVIATIONS.md`](DEVIATIONS.md) — environment & `HQC-3` notes
- [`docs/FUTURE_WORK.md`](FUTURE_WORK.md) — deferred / out-of-scope production items
