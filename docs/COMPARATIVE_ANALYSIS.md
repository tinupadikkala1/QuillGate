# Traditional and Post-Quantum Cryptographic Methods: A Comparative Analysis in the Quantum Era

**Platform Reference:** QuillGate (`PQDX v1.1.0`) — Academic Research Prototype  
**Date:** December 2026  

> **Note:** QuillGate is an academic research prototype. Neither this document nor the platform claims absolute "quantum-proof" security or independent cryptographic certification.

---

## Abstract

Public-key cryptographic algorithms deployed across modern institutional infrastructure—including `RSA`, `DH`, `ECDH`, `X25519`, and `ECDSA`—rely on mathematical problems solvable in polynomial time by a cryptographically relevant quantum computer (CRQC) running Shor's algorithm. This analysis compares traditional (classical) cryptography with NIST-standardized post-quantum cryptographic (PQC) families (`ML-KEM`, `ML-DSA`, and `SLH-DSA`) and hybrid constructions across security assumptions, wire overhead, latency, and operational migration trade-offs, grounded directly in QuillGate's crypto-agile architecture.

---

## 1. The Quantum Threat Landscape

### 1.1 Shor's vs. Grover's Algorithms

| Cryptographic Class | Representative Primitives | Quantum Algorithm | Security Impact |
|---|---|---|---|
| **Asymmetric Key Exchange & Signatures** | `RSA-2048/4096`, `DH`, `ECDH`, `X25519`, `ECDSA-P256` | **Shor's Algorithm** | Exponential speedup; complete break of integer factorization and discrete logarithm assumptions. |
| **Symmetric Encryption** | `AES-256-GCM` | **Grover's Algorithm** | Quadratic speedup; effective security halved (~128-bit quantum security). |
| **Cryptographic Hashes** | `SHA-256`, `SHA3-256` | **Grover's / Brassard–Høyer–Tapp** | Reduced brute-force cost; larger digests retain strong margins. |

### 1.2 Harvest Now, Decrypt Later (HNDL) & Mosca's Inequality

Adversaries can capture encrypted institutional traffic today and decrypt it once CRQCs become available. Migration urgency is quantified by **Mosca's inequality**:

$$X + Y > Z$$

- **$X$**: Required confidentiality shelf-life of the document (years).
- **$Y$**: Time required to migrate institutional infrastructure and key material to PQC.
- **$Z$**: Estimated time until a CRQC is realized.

In QuillGate (`A10` Risk & Mosca Lab), this inequality is operationalized as a policy gate: documents whose shelf-life crosses the risk threshold (e.g., 30-year medical reports) block classical-only profiles and require post-quantum or hybrid protection.

---

## 2. Post-Quantum Cryptographic Families

1. **Module-Lattice Schemes (NIST FIPS 203 & FIPS 204)**
   - **`ML-KEM`** (`512`, `768`, `1024`): Key encapsulation mechanism based on Module Learning With Errors (MLWE).
   - **`ML-DSA`** (`44`, `65`, `87`): Digital signature scheme based on Module-LWE and Module-SIS.
   - **Trade-offs**: Balanced key/ciphertext/signature sizes and fast runtime performance make lattice schemes the primary migration target for everyday document exchange.

2. **Stateless Hash-Based Signatures (NIST FIPS 205)**
   - **`SLH-DSA`** (`SHA2-128s`): Relies strictly on hash function security assumptions (collision/preimage resistance), avoiding structured lattice assumptions.
   - **Trade-offs**: Larger signatures and slower signing times; best suited for **long-term archival seals (`A2`)** and **emergency lattice fallback (`A1`)**.

3. **Code-Based KEMs (Alternate Family)**
   - **`HQC`**: Provides mathematical diversity independent of lattices. Library naming varies across releases (in `liboqs 0.16.0`, `HQC-1/3/5` are exposed instead of literal `HQC-192`; QuillGate fails closed for those profiles as documented in `docs/DEVIATIONS.md`).

---

## 3. Comparative Matrix Across QuillGate Profiles

| Criterion | Classical (`X25519` + `ECDSA-P256`) | Lattice PQC (`ML-KEM-768` + `ML-DSA-65`) | Hybrid (`CLASSICAL` + `LATTICE`) | Hash-Based (`SLH-DSA-SHA2-128s`) |
|---|---|---|---|---|
| **Hardness Assumption** | Elliptic Curve Discrete Log | Module-LWE / Module-SIS | Both Classical & Lattice | Hash function security |
| **Quantum Resistance** | Vulnerable (Shor) | Resistant (FIPS 203 / 204) | Resistant if *either* holds | Resistant (FIPS 205) |
| **Fixed Crypto Overhead** | Lowest (~96 B) | Moderate (~4.4 KB) | Moderate (~4.5 KB) | Largest (~7.8 KB+ sig) |
| **Compute Latency** | Lowest | Fast | Slightly higher (dual execution) | Slow sign, fast verify |
| **Primary Role** | Legacy baseline | Standard PQC exchange | Transition defense-in-depth | Archival seals & emergency mode |

---

## 4. Architectural Lessons from QuillGate

1. **Fixed Overhead Amortizes Quickly**: Because KEM ciphertexts and signatures are fixed per document rather than per byte, PQC overhead drops below `0.5%` on `1 MB+` documents (demonstrated interactively in **Parameter Lab `/advanced/parameters`**).
2. **Crypto-Agility Must Be First-Class**: Hardcoded algorithms impede migration. QuillGate isolates primitives behind numbered profiles, signed versioned policies (`A1`), and domain-separated signatures (`manifest/v2`, `key-entry/v2`, `status-list/v2`, `policy/v2`, `audit-epoch/v2`, `sth/v2`).
3. **Hybrid Defense-in-Depth**: Combining classical and post-quantum KEM shared secrets via a transcript-bound `HKDF-SHA256` combiner ensures confidentiality persists unless *both* schemes fail.
4. **Independent Long-Term Verifiability**: Combining a hash-chained, epoch-sealed audit log (`A9`), an RFC 6962 Key Transparency Log (`A7`), and standalone `pqdx-bundle/1` offline evidence bundles (`E3`) decouples document trust from ongoing server availability.

---

## 5. Reproducing Comparative Measurements

1. Start the backend and sign in as an administrator or auditor.
2. Open **Benchmarks (`/advanced/benchmarks`)** (`C11`) to collect live `kem_encaps`, `kem_decaps`, `sign`, `verify`, and `crypto_overhead_bytes` statistics across all enabled profiles.
3. Open **Parameter Lab (`/advanced/parameters`)** (`E2`) to compare payload expansion ratios across document sizes (`10 KB`, `100 KB`, `1 MB`, `5 MB`).
4. Open **Security Self-Tests (`/advanced/security-tests`)** (`C12`) to verify all 12 deterministic tamper and canonical-decoding (`AD-28`) checks.
