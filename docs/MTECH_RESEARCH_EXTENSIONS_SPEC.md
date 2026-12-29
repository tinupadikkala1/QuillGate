# QuillGate (PQDX v1.1.0) — M.Tech Research Extensions Specification (`R1`–`R7`)

> **Self-contained engineering & research blueprint.** Written so any developer, M.Tech examiner, or AI agent can read this single document and immediately understand the baseline system, every proposed research extension (`R1`–`R7`), exact technologies, cryptographic/mathematical designs, codebase wiring, UI/UX controls, hardware/cost budgets, verification plans, peer-reviewed references, and live implementation status.

- **Document version:** 1.0.0
- **Created:** 2026-12-28
- **Baseline HEAD:** `6659cef` (`origin/main`)
- **Master progress record:** [`docs/PROGRESS.md`](PROGRESS.md)
- **Deviation log:** [`docs/DEVIATIONS.md`](DEVIATIONS.md)
- **Hardware budget:** Target laptop (8 threads, 6.9 GiB RAM, 22 GB free NVMe) with **1 MB max transmitted file cap**
- **Financial budget ceiling:** **≤ \$20 (₹2,000 INR) total** across all features (**\$0 required** for all software & research features)

---

## 1. Master Status Tracker (`R1`–`R7`)

Keep this table synchronized with [`docs/PROGRESS.md`](PROGRESS.md) after every phase is implemented, verified, committed, and pushed.

| ID | Feature | Current Status | Priority / Phase | Est. Cost | Key Modules (Planned) | UI Route(s) | Verification Target | Commit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`R1`** | **Hybrid KEM Combiner Lab & Attack Simulator** (`KitchenSink`, `QSF`/`X-Wing`, `Dual-PRF`, lab-only `NaiveXOR`) | `DONE` | Phase 1 | \$0 | `pqdx_core/combiners.py`, `0002_r1_combiners.sql`, `app/routers/combiners.py`, `KemCombinerLab.tsx` | `/documents/new`, `/advanced/parameters` | `test_r1_combiners.py` (passed live `liboqs`) | `9cd9510` |
| **`R2`** | **Stochastic Mosca Risk Engine, Knapsack Migration Optimizer & CycloneDX 1.6 CBOM** | `DONE` | Phase 2 | \$0 | `pqdx_core/stochastic_risk.py`, `backend/app/schemas/*.schema.json`, `backend/scripts/cbom_scan.py`, `app/routers/risk_ext.py`, `StochasticRiskPanel.tsx` | `/advanced/risk` | `test_r2_stochastic_risk.py` (4/4, official schema validated) | `cbe0588` |
| **`R3`** | **Padmé Length-Hiding Envelopes & Leakage Evaluator** (`E4+`) | `DONE` | Phase 3 | \$0 | `pqdx_core/padme.py`, `0003_r3_padme.sql`, `app/routers/privacy_lab.py`, `PadmeLeakageLab.tsx` | `/documents/new`, `/advanced/parameters` | `test_r3_padme.py` (3/3 passed live `liboqs`) | `f76f078` |
| **`R4`** | **Machine-Checked Formal Protocol Verification (`ProVerif`) + Mutant Attack Traces** | `DONE` *(binary optional)* | Phase 4 | \$0 | `formal/proverif/*.pv`, `app/services/proverif_service.py`, `app/routers/formal.py`, `FormalVerificationPanel.tsx` | `/advanced/assurance` | `test_r4_proverif.py` (2/2; `503` fail-closed until `apt install proverif`) | `c8559db` |
| **`R5`** | **Hash-Based Privacy-Preserving Predicate Disclosure (`A6+`)** | `DONE` | Phase 5 | \$0 | `pqdx_core/predicate_disclosure.py`, `app/routers/privacy_lab.py`, `PredicateDisclosurePanel.tsx` | `/advanced/studio` | `test_r5_predicates.py` (passed live `ML-DSA-65`) | `41e7e80` |
| **`R6`** | **Quantum-Safe Verifiable Secret-Shared Key Recovery (`PQ-VSS-Lite`)** | `DONE` | Phase 6 | \$0 | `pqdx_core/pq_vss.py`, `0004_r6_recovery.sql`, `app/routers/recovery.py`, `KeyRecoveryPanel.tsx` | `/keys` | `test_r6_pq_vss.py` (3/3 passed live `ML-DSA-65`) | `70079a5` |
| **`R7`** | **C2SP `tlog-witness` Interop, \$0 External GitHub/Worker Witness & OpenTimestamps Anchoring (`A7+` / `E5`)** | `DONE` | Phase 7 | \$0 | `pqdx_core/c2sp_witness.py`, `ots_service.py`, `0005_r7_anchors.sql`, `.github/workflows/witness.yml`, `ExternalWitnessPanel.tsx` | `/advanced/transparency` | `test_r7_witness_ots.py` (3/3; fork `409`, offline `503`) | `b3c56cf` |

Status vocabulary: `PLANNED` → `IN_PROGRESS` → `VERIFIED_LOCAL` → `DONE` (committed & pushed, test count updated).

---

## 2. Design Principles & Non-Negotiable Repository Invariants

1. **Standardized primitives only; innovate above the primitive layer.**
   Do **not** invent custom ciphers, hash functions, or KEMs. Use NIST-standardized `ML-KEM` (FIPS 203), `ML-DSA` (FIPS 204), `SLH-DSA` (FIPS 205), `HQC-3` (mapped for logical `HQC-192` per `docs/DEVIATIONS.md`), `AES-256-GCM`, `HKDF-SHA256`, `HMAC-SHA256`, and `SHA-256` as trusted building blocks. The original M.Tech contributions live at the **protocol-combiner, formal-verification, stochastic-optimization, metadata-privacy, selective-disclosure, verifiable-custody, and external-witnessing** layers.
2. **Every feature gets a real UI component.**
   No backend-only hidden scripts. Every `R1`–`R7` feature must expose user-selectable controls, clear status indicators, charts/tables where relevant, and fail-closed error handling in the React UI (plus an optional check card in `DemoCenterPage.tsx`).
3. **Preserve existing QuillGate architectural invariants:**
   - **No ORM** in `backend/app/` or `backend/pqdx_core/` — parameterized raw SQL via `Database` async helper only.
   - **No `kyber_py` / `dilithium_py`** imports — use `liboqs 0.16.0` (`/home/user/_oqs/lib/liboqs.so`) and `cryptography`.
   - **Canonical JSON forbids floats** (`pqdx_core.canonical.canonical_json`) — use fixed-point integers (`permille` 0–1000, `basis_points` 0–10000, `microseconds`, `bytes`) for all signed/hashed/audited structures.
   - **`sha256()` returns `bytes`** — always call `.hex()`, never `.hexdigest()`.
   - **Do NOT modify `backend/pqdx_core/scoring.py`** (verbatim spec table covered by `test_ref_assurance.py`).
   - **Fail closed** — missing `liboqs`, missing `proverif`, invalid proof, bad share, or tampered witness must return explicit error codes (`503`/`409`/`400`), never silently downgrade or skip checks.
   - **Backward compatibility** — existing v2 `.pqdx` packages without Padmé padding or non-default combiners must continue to pass `CHK-01..CHK-12` unchanged.
   - **Honesty in academic claims** — never label the prototype "certified", "production-ready", or "quantum-proof". State exact assumptions (e.g., symbolic Dolev–Yao model in ProVerif, local vs. independent witness, pre-declared predicates vs. arbitrary range ZK).
4. **Git & progress hygiene (`AGENTS.md`):**
   - Commit and push to `origin/main` after completing and verifying **each** feature phase.
   - Update both **this file** (Section 1 table + feature status block) and [`docs/PROGRESS.md`](PROGRESS.md) in the same commit.
   - Run `backend/scripts/security_audit.py` and keep `blocking_findings: []`.
   - Keep `git status -s` clean at completion of each phase.

---

## 3. Baseline System Snapshot (As of `6659cef`)

All baseline spec features (`C1`–`C13`, `A1`–`A11`, `E1`–`E4`, `D1`, plus `E5` worker scaffold) are **already implemented and verified live on `liboqs 0.16.0`**:

- **Test status:** **175/175 backend tests passing** (0 skipped) · Live 7-profile `A11` fuzzer **154/154 (`compliance_permille: 1000`, 0 mutants accepted)** · Static audit **62 files / 0 blocking findings** · Frontend `tsc --noEmit && vite build` clean (`dist/assets/index-VtyGfM-H.js`).
- **Enabled profiles (`liboqs 0.16.0`):** `[1..7]` — `CLASSICAL` (`X25519`/`ECDSA-P256`), `LATTICE` (`ML-KEM-768`/`ML-DSA-65`), `HYBRID`, `NONLATTICE` (`HQC-3`/`SLH-DSA-SHA2-128s`), `CROSS_DUAL`, `LATTICE_L1`, `LATTICE_L5`.
- **Backend routers (`backend/app/main.py` lines 127–140):**
  `auth`, `institutions`, `users`, `keys`, `documents`, `audit`, `dashboard`, `verify`, `policy`, `tlog`, `benchmarks`, `security_tests`, `advanced`, `fuzz`.
- **Pure crypto core (`backend/pqdx_core/`):**
  `algorithms.py`, `audit_epoch.py`, `batch.py`, `bundle.py`, `canonical.py`, `cosign.py`, `envelope_core.py`, `evidence.py`, `fuzz_core.py`, `keyfile.py`, `manifest.py`, `merkle.py`, `package.py`, `policy_rules.py`, `profiles.py`, `redaction.py`, `risk.py`, `scoring.py`, `signing.py`, `tlog.py`, `verify.py`.
- **Frontend routes (`frontend/src/App.tsx` lines 56–78):**
  `/`, `/login`, `/documents/new`, `/inbox`, `/outbox`, `/documents/:id`, `/keys`, `/audit`, `/advanced/audit-seals`, `/advanced/transparency`, `/admin/policy`, `/admin/institutions`, `/admin/system`, `/advanced/benchmarks`, `/advanced/security-tests`, `/advanced/studio`, `/demo`, `/advanced/modes`, `/advanced/parameters`, `/advanced/risk`, `/advanced/assurance`, `/verify`, `/glossary`.
- **Known out-of-scope / not-feasible items** (see [`docs/FUTURE_WORK.md`](FUTURE_WORK.md)):
  Physical HSM/KMS (`\$5k–\$50k+`), literal `HQC-192` naming (upstream `liboqs`), independent commercial side-channel audit (`\$15k–\$100k+`).

---

## 4. Target Hardware Profile & Resource Budget

Measured directly on the development laptop on 2026-12-28:

- **CPU:** 8 logical threads
- **RAM:** 6.9 GiB total (~2.9 GiB available during session; 15 GiB swap)
- **Disk:** 100 GB NVMe partition, **22 GB free** on `/media/user/DATA/QuillGate`
- **File size cap:** **≤ 1 MB** per transmitted document
- **Missing tools (to install only when needed):** `proverif` (not installed), `opam`/`ocaml` (not installed — prefer `apt` package to save ~1.4 GB disk), `ots` / `opentimestamps-client` (not installed)

### Per-Feature Compute, Memory & Disk Cost (≤ 1 MB File Cap)

| Feature | CPU / Latency | Peak RAM | Disk Footprint (Code + Artifacts / Install) | Notes |
| --- | --- | --- | --- | --- |
| **`R1` Combiner Lab** | < 5 ms/doc; ~1–3 s full attack+bench matrix | < 50 MB | < 1 MB | Reuses existing `liboqs 0.16.0` |
| **`R2` Stochastic Mosca + Optimizer + CycloneDX** | < 50 ms CDF+knapsack (≤ 1,000 docs); < 1 s AST scan | < 50 MB | < 1 MB (`jsonschema` pkg ~2 MB) | Pure integer arithmetic |
| **`R3` Padmé + Leakage Evaluator** | < 5 ms/file; ~100–300 ms leakage run | < 20 MB | ≤ +12% per padded `.pqdx` (≤ +120 KB on 1 MB) | Bit-level integer arithmetic |
| **`R4` ProVerif Formal Model** | ~1–60 s per `.pv` lemma | ~100–500 MB | ~50 MB (`apt install proverif`) or ~1–1.5 GB (`opam`) | Modular `.pv` files avoid state explosion |
| **`R5` Predicate Disclosure (`A6+`)** | Level 1: < 2 ms; Level 2 (MPCitH/ZKBoo): ~0.3–2 s/proof | < 50 MB | A few KB per record/proof | Level 1 mandatory; Level 2 stretch |
| **`R6` `PQ-VSS-Lite` Key Recovery** | < 5 ms split / verify / reconstruct | < 10 MB | < 10 KB per share JSON | Pure GF($2^8$)/prime-field + SHA-256 |
| **`R7` C2SP Witness + OpenTimestamps** | Local witness HTTP < 20 ms; `ots` stamp ~1–2 s | < 30 MB | < 5 MB (`opentimestamps-client` or lightweight HTTP client) | Bitcoin block confirmation is external/async |
| **Aggregate (Backend + UI + All `R1`–`R7`)** | Fast interactive (< 3 s heavy labs) | **~1–1.5 GiB total** | **~60–150 MB** (using `apt` ProVerif) | Comfortable on 8 threads / ~2.9 GiB free RAM |

---

## 5. Financial Budget Breakdown (Ceiling: ≤ \$20 / ₹2,000 INR)

| Item | Required? | Purpose | Est. Cost |
| --- | --- | --- | --- |
| All `R1`–`R7` code, Python packages, `ProVerif`, `OpenTimestamps` calendars | Yes | Complete M.Tech implementation & evaluation | **\$0 (₹0)** |
| GitHub Actions scheduled witness repo + Cloudflare Workers/D1/R2 free tier | Optional (`R7`) | Real independent off-laptop witness + live `E5` cloud sync | **\$0 (₹0)** |
| Oracle Cloud Always Free ARM VM | Optional (`R7`) | Separate-IP 2nd witness node | **\$0 (₹0)** |
| 32 GB USB flash drive | Optional (viva polish) | Hand air-gapped `pqdx-bundle/1` + officer `PQ-VSS-Lite` share JSONs to examiners | ~\$5–\$7 (₹400–₹600) |
| Custom `.xyz` / `.tech` domain (1 yr) | Optional (viva polish) | Clean HTTPS demo URL instead of `*.workers.dev` | ~\$2–\$10 (₹170–₹850) |
| **Total** | | | **\$0 mandatory · \$7–\$17 max optional (₹0 – ₹1,450)** |

> **Skip FIDO2 hardware keys** (e.g., YubiKey \$25–\$55 exceeds budget); built-in browser WebAuthn platform authenticators are \$0 if ever added later.

---

## 6. Feature Specifications (`R1`–`R7`)

### `R1` — Hybrid KEM Combiner Lab & Attack Simulator

- **Status:** `PLANNED` | **Phase:** 1 | **Cost:** \$0
- **Gap in baseline codebase:** [`backend/pqdx_core/envelope_core.py`](../backend/pqdx_core/envelope_core.py#L15-L23) hardcodes a single `HKDF-SHA256` `KitchenSink`-style combiner (`derive_kek`) that hashes all shared secrets, all `kem_ciphertexts`, and all `recipient_kem_public_keys` together. It cannot experimentally compare standardized vs. alternative combiners (`QSF`/`X-Wing`, `Dual-PRF`, or naive XOR failure modes).
- **Original contribution:**
  1. Pluggable combiner abstraction with strict domain separation and profile-compatibility matrix (e.g., enforcing that `QSF` ciphertext omission is only permitted when the PQ KEM satisfies C2PRI, such as `ML-KEM-768` / `ML-KEM-1024`, and failing closed for non-proven KEMs unless flagged `lab_only`).
  2. Built-in **Binding & Single-Component Compromise Attack Simulator** generating reproducible quantitative evidence across `HYBRID` (`X25519` + `ML-KEM-768`) and `CROSS_DUAL` (`HQC-3` + `ML-KEM-768`).
- **Mathematical / protocol design:**
  - `PQDX2-KitchenSink` *(default, backward-compatible)*: exact existing `derive_kek` formula (`HKDF-SHA256(salt=SHA256("PQDX2/hkdf-salt/"||profile), ikm=ss_0||...||ss_{k-1}, info=lp("PQDX2/kek")||...||lp(cts)||lp(pks))`).
  - `PQDX2-QSF` *(X-Wing / Starfighters inspired)*: `SHA3-256(ss_pq || ss_trad || ct_trad || pk_trad || label)` for 2-component PQ/T profiles where the PQ component has C2PRI (e.g., `ML-KEM-768`, `ML-KEM-1024`), binding `doc_id`, `sender_id`, `recipient_id`, `recipient_key_id` in the domain label. Compare input transcript bytes saved (`1,088 B` omitted for `ML-KEM-768`, `1,568 B` for `ML-KEM-1024`, `8,978 B` if tested experimentally on `HQC-3`!).
  - `PQDX2-DualPRF`: Nested `HMAC-SHA256` cascade (`k_1 = HMAC-SHA256(salt, ss_0)`, `k_2 = HMAC-SHA256(k_1, ss_1 || transcript_hash)` plus reverse-order XOR/HKDF extraction `HMAC-SHA256(ss_0, ss_1 || ctx) XOR HMAC-SHA256(ss_1, ss_0 || ctx)`), remaining pseudorandom if *either* secret is uniform even when the other is adversarially chosen.
  - `LAB-NaiveXOR` *(lab-only, blocked from real document send!)*: `ss_0 XOR ss_1` — intentionally lacks ciphertext/pk binding and fails when an attacker forces one secret to `0` or swaps/re-encapsulates a ciphertext component.
  - **Attack tests executed live:**
    1. `ATK-01` Single-component compromise (`ss_trad` forced known → check unpredictability & uniqueness).
    2. `ATK-02` Single-component compromise (`ss_pq` forced known).
    3. `ATK-03` Ciphertext substitution (`ct_trad` mutated while holding `ss` fixed — distinguishes transcript-bound vs. unbound).
    4. `ATK-04` Recipient public-key misbinding (swap `pk_recipient` context).
    5. `ATK-05` Cross-component reflection / order swap (`ss_0 ↔ ss_1` test for commutative `XOR` failure!).
- **Technologies:** Python 3.12, `cryptography` (`HKDF`, `HMAC`, `SHA256`, `SHA3_256`), existing `liboqs 0.16.0`, Recharts (frontend).
- **Backend wiring:**
  - New: `backend/pqdx_core/combiners.py` (`COMBINERS`, `derive_kek_with_combiner`, `run_combiner_attacks`, `benchmark_combiners`).
  - Edit: `backend/pqdx_core/envelope_core.py` (keep `derive_kek` unchanged as default alias calling `PQDX2-KitchenSink`), `backend/pqdx_core/verify.py` (read optional `wrap["combiner"]`, defaulting to `"PQDX2-KitchenSink"` for legacy v2 packages; reject `"LAB-NaiveXOR"` outside lab), `backend/app/services/document_service.py` (accept optional `combiner` in `prepare`), `backend/app/db/migrations/0002_research_extensions.sql` (nullable `combiner TEXT DEFAULT 'PQDX2-KitchenSink'` on `documents` / `key_wraps`).
  - New router: `backend/app/routers/combiners.py` (`prefix="/api/v1/combiners"`):
    - `GET /api/v1/combiners` — list combiners, security properties, C2PRI eligibility, wire/KDF input sizes.
    - `POST /api/v1/combiners/simulate` — run `ATK-01..ATK-05` + live microbenchmarks across selected profiles (`HYBRID`, `CROSS_DUAL`, `LATTICE_L5`).
  - Register router in `backend/app/main.py`.
- **Frontend UI wiring:**
  - **New Document** (`/documents/new`): Combiner dropdown (only production-safe combiners selectable: `PQDX2-KitchenSink`, `PQDX2-QSF` when profile qualifies, `PQDX2-DualPRF`), showing a tooltip explaining the transcript trade-off.
  - **Parameter Lab** (`/advanced/parameters`): New **KEM Combiners** tab with comparison matrix table, attack-simulation pass/fail grid (`ATK-01..ATK-05`), and Recharts bar chart (KDF input bytes & avg derivation µs).
  - **Document Inspector** (`/advanced/studio` & `DocumentDetailPage`): Display `combiner` chip per wrap generation.
- **Verification plan:** `backend/tests/integration/test_r1_combiners.py` — verify all 3 safe combiners round-trip live `HYBRID` & `CROSS_DUAL` send/accept/verify/decrypt; confirm `LAB-NaiveXOR` is rejected with `409`/`400` in real `prepare`/`send`; verify `ATK-03..ATK-05` catch `LAB-NaiveXOR` while safe combiners hold; confirm legacy packages with missing `combiner` field still verify.
- **References:** Giacon, Heuer & Poettering (*PKC 2018*), Barbosa et al. (*X-Wing*, `ePrint 2024/039` / *IACR CiC*), Connolly et al. (*Starfighters*, `ePrint 2025/1397`), IETF `draft-irtf-cfrg-hybrid-kems`.

---

### `R2` — Stochastic Mosca Risk Engine, Knapsack Migration Optimizer & CycloneDX 1.6 CBOM

- **Status:** `PLANNED` | **Phase:** 2 | **Cost:** \$0
- **Gap in baseline codebase:** [`backend/pqdx_core/risk.py`](../backend/pqdx_core/risk.py#L19-L51) uses a brittle deterministic integer `threat_horizon_years = 10` (`X + Y > Z` binary step function), provides no budget-aware migration scheduler for choosing *which* legacy documents to upgrade first, and explicitly states at [line 212](../backend/pqdx_core/risk.py#L212) that `pqdx-cbom` is **not** a schema-valid CycloneDX 1.6 document.
- **Original contribution:**
  1. **Zero-float Fixed-Point Stochastic Mosca Engine:** replaces scalar `Z` with discrete yearly CRQC arrival CDFs $F(t) = P(T_{\text{CRQC}} \le t)$ stored in integer `permille` (0–1000):
     - Define each document's remaining secrecy horizon plus migration buffer as $H_i = \max(0, X_i - \text{elapsed}_i) + Y$.
     - A classically encrypted document is exposed to HNDL whenever a CRQC arrives before $H_i$ elapses ($T_{\text{CRQC}} \le H_i$), giving breach probability **$p_i = F(H_i)$** in integer `permille`. (When $F$ is a degenerate step at $Z = 10$, $F(H_i) = \mathbf{1}[H_i \ge 10]$, strictly recovering classic deterministic Mosca.)
     - Portfolio **Expected Weighted Exposure (EWE):** $\text{EWE} = \frac{\sum_i w_i \cdot p_i}{\sum_i w_i}$ (integer `permille`), plus **CVaR-95 tail risk** (mean weighted exposure across the worst 5% of arrival-year scenarios) and a **Sensitivity Band** across three presets (`Optimistic`, `Baseline`, `Pessimistic` — clearly labeled as *configurable institutional assumptions*, not forecasts).
  2. **0/1 Knapsack / Greedy-Marginal Migration Scheduler:** Given a maintenance budget $B$ (measured in `max_bytes`, `max_cpu_ms`, or `max_documents`) and candidate target profiles (`HYBRID`, `CROSS_DUAL`, `LATTICE_L5`), select for each legacy document whether to `skip`, `rewrap`, or `reencrypt` to maximize $\sum_i \Delta(\text{weighted risk}_i)$ subject to $\sum_i \text{cost}_i \le B$. For small `max_documents` / discretized byte buckets, run exact dynamic programming; for large budgets, run greedy-by-$\Delta R / \text{cost}$ and report the optimality gap! Also trace a **Pareto Frontier** of `(budget, EWE_after)`.
  3. **Schema-Valid CycloneDX 1.6 CBOM Exporter + External Repo AST Scanner:** Upgrade `build_cbom` to emit a real CycloneDX v1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, validated with `jsonschema` against the bundled official CycloneDX 1.6 CBOM schema snapshot). Add an AST-based static scanner (`backend/scripts/cbom_scan.py`) that scans Python/JS/TS directories for quantum-vulnerable primitives (`RSA`, `ECDSA`, `ECDH`, `X25519`, `DSA`, `MD5`, `SHA-1`, `AES-128`), annotating each finding with file, line, NIST replacement, and HNDL priority (inspired by SATAM, `arXiv:2603.22442`).
- **Technologies:** Python 3.12 (pure integer math, `ast`, `re`), `jsonschema` (~2 MB, optional validation dependency), CycloneDX 1.6 JSON schema (vendored locally in `backend/app/schemas/`), Recharts (area CDF chart + Pareto scatter/line chart).
- **Backend wiring:**
  - New: `backend/pqdx_core/stochastic_risk.py` (`ARRIVAL_PRESETS`, `validate_cdf`, `stochastic_exposure`, `optimize_migration_plan`, `pareto_frontier`, `build_cyclonedx_16_cbom`).
  - New: `backend/scripts/cbom_scan.py` (CLI + callable `scan_path()` returning CycloneDX 1.6 findings with file/line refs; restricted safely to workspace/uploaded zip or explicit local repo path — **never arbitrary path traversal from unauthenticated HTTP**).
  - New router: `backend/app/routers/risk_ext.py` (`prefix="/api/v1/risk"`):
    - `GET /api/v1/risk/presets` — list CRQC arrival CDF presets & custom-curve schema.
    - `POST /api/v1/risk/stochastic` — compute portfolio EWE, CVaR-95, per-document breach probability $p_i$ using live DB documents.
    - `POST /api/v1/risk/optimize-migration` — run knapsack/greedy optimizer for budget `(mode, budget_value, target_profile_id)` + return Pareto points.
    - `GET /api/v1/risk/cbom/cyclonedx` — download schema-valid CycloneDX 1.6 CBOM JSON (signed with platform/inst key optional header).
    - `POST /api/v1/risk/scan-snippet` — scan an uploaded code file/archive (≤ 1 MB, in-memory AST/regex scan) and return CBOM + remediation diff tips.
  - Register router in `backend/app/main.py`.
- **Frontend UI wiring:**
  - **Risk Lab** (`/advanced/risk`):
    - Preset selector (`Optimistic` / `Baseline` / `Pessimistic` / `Custom CDF`) + interactive CDF chart (Recharts `AreaChart`).
    - Portfolio cards: **EWE (`permille`)**, **CVaR-95**, **High-Probability Docs ($p_i \ge 50\%$)**.
    - **Migration Optimizer** panel: budget sliders (`docs`, `KB`, `ms`), target profile selector, **Compute Optimal Plan** button, **Pareto Frontier** chart, **Execute Plan via A4** button (calls existing `POST /api/v1/migrations/rewrap` / `reencrypt`!).
    - **Export CycloneDX 1.6 CBOM** button + **Quick Code PQC Scanner** file-upload dropzone (≤ 1 MB).
- **Verification plan:** `backend/tests/integration/test_r2_stochastic_risk.py` — assert degenerate point-mass CDF equals classic `risk.mosca()` exactly; verify monotonicity ($F(t_1) \le F(t_2)$); verify DP knapsack matches/beats greedy on synthetic portfolio and strictly respects budget $B$; validate exported CBOM against bundled CycloneDX 1.6 schema; confirm AST scanner flags synthetic `RSA`/`SHA-1` snippet and passes clean `ML-KEM`/`AES-256-GCM` snippet.
- **References:** Mosca (*IEEE S&P 2018*), Hirsch & Raab (*SATAM*, `arXiv:2603.22442`), Cho et al. (*Software-Defined Cryptography*, `arXiv:2404.01808`), OWASP CycloneDX v1.6 CBOM Specification.

---

### `R3` — Padmé Length-Hiding Envelopes & Leakage Evaluator (`E4+`)

- **Status:** `PLANNED` | **Phase:** 3 | **Cost:** \$0
- **Gap in baseline codebase:** [`backend/pqdx_core/envelope_core.py`](../backend/pqdx_core/envelope_core.py#L75) emits exact `struct.pack(">I", len(ct)) + ct`, exposing exact plaintext lengths (minus fixed 16-byte GCM tag) and letting passive observers fingerprint document types (e.g., 1-page circular vs. transcript vs. medical scan).
- **Original contribution:**
  1. Exact bit-level **Padmé length-hiding padding** with self-describing authenticated framing inside the encrypted plaintext (zero unencrypted length metadata leakage!), guaranteeing **maximum padding overhead ≤ 12%** (actually ~11.1% worst case, shrinking for larger payloads) and **$\mathcal{O}(\log \log M)$ bits** of length leakage.
  2. **Empirical Mutual-Information & Classifier Leakage Evaluator:** Generates a synthetic corpus across QuillGate's 6 `DOCUMENT_TYPES` (realistic size distributions), compares `.pqdx` payload byte sizes across **Unpadded**, **Fixed-Block (64 KB)**, **Power-of-Two**, and **Padmé**, and computes exact **Shannon Mutual Information $I(T; L)$ (in bits)**, **unique-size ratio**, **mean/max byte overhead %**, and **k-NN / Bayes accuracy of guessing `document_type` from ciphertext length alone**.
- **Mathematical / protocol design:**
  - Exact Padmé formula (Nikitin et al., PoPETs 2019) for plaintext length $L \ge 1$ (integer math only!):
    - $E = \lfloor \log_2 L \rfloor$ (`L.bit_length() - 1`)
    - $S = \lfloor \log_2 E \rfloor + 1$ (`E.bit_length()` for $E \ge 1$, else `1`)
    - `last_bits = E - S` (if $\le 0$, return $L$)
    - `bit_mask = (1 << last_bits) - 1`
    - `padded_len = (L + bit_mask) & ~bit_mask`
  - **Authenticated inner frame (inside AES-256-GCM plaintext so observer never sees true $L$):**
    - Magic `b"PDM1"` (4 B) + `u32_be(len(raw))` (4 B) + `raw` + `0x00 * (padded_len - (8 + len(raw)))`, where `padded_len = padme_target_len(8 + len(raw))`.
    - On decrypt, verify `b"PDM1"`, verify `raw_len <= len(frame) - 8`, verify all trailing padding bytes are `0x00` (preventing covert-channel tampering), and strip padding before `CHK-10` hash verification! Note: `manifest["content_sha256_hex"]` continues to hash the **original unpadded plaintext** while `payload_sha256_hex` hashes the **encrypted padded ciphertext**, so tampering with padding fails `AES-GCM` immediately and tampering with the original plaintext fails `CHK-10`.
- **Technologies:** Python 3.12 (pure integer math + `collections.Counter` + `math.log2`), React + Recharts (`BarChart` / `ScatterChart` comparing leakage bits vs. overhead %).
- **Backend wiring:**
  - New: `backend/pqdx_core/padme.py` (`padme_target_len`, `padme_frame`, `padme_unframe`, `evaluate_padding_leakage`).
  - Edit: `backend/pqdx_core/manifest.py` / `document_service.py` / `verify.py` (opt-in `padding_mode: "none" | "padme"`, recorded in manifest as `"padding": "padme"` — strictly authenticated inside `manifest_json`; default `"none"` for full backward compatibility).
  - New endpoints (inside `backend/app/routers/combiners.py` or `backend/app/routers/privacy_lab.py`):
    - `POST /api/v1/privacy/padme/preview` — compute exact raw vs. Padmé length, overhead bytes & %.
    - `POST /api/v1/privacy/padme/evaluate` — run the empirical leakage evaluator (Unpadded vs. 64 KB Block vs. Power-of-2 vs. Padmé) and return $I(T;L)$ bits, attacker accuracy, unique sizes, and overhead %.
- **Frontend UI wiring:**
  - **New Document** (`/documents/new`): Checkbox **Enable Padmé Length-Hiding (`R3`)** with live preview badge (`e.g., 42,318 B → 45,056 B (+6.5%)`).
  - **Parameter Lab** (`/advanced/parameters`): New **Metadata Leakage (Padmé)** tab with **Run Leakage Experiment** button, Recharts Pareto plot (*Bits Leaked* vs. *Overhead %*), and per-scheme metrics table.
- **Verification plan:** `backend/tests/integration/test_r3_padme.py` — fuzz-test `padme_target_len(L)` across `[1 .. 1_048_576]` verifying `padded >= L` and `(padded - L) / L <= 0.12` (for `L >= 1`); verify end-to-end live `HYBRID` send/verify/decrypt with `padding="padme"` returns byte-identical unpadded plaintext and passes `CHK-01..CHK-12`; verify non-zero pad byte tampering is rejected; verify leakage evaluator reports `I(T; L)` strictly lower for Padmé than Unpadded.
- **References:** Nikitin, Barman, Lueks, Underwood, Hubaux & Ford (*PURBs / Padmé*, **PoPETs 2019**, Vol. 2019, Issue 4, pp. 6–33, DOI `10.2478/popets-2019-0056`, `arXiv:1806.03160`).

---

### `R4` — Machine-Checked Formal Protocol Verification (`ProVerif`) + Mutant Attack Traces

- **Status:** `PLANNED` | **Phase:** 4 | **Cost:** \$0
- **Gap in baseline codebase:** QuillGate's `A11` fuzzer tests *concrete implementation bytes* against 22 mutation operators, but empirical fuzzing cannot prove **absence of logical protocol flaws across unbounded sessions** (Dolev–Yao attacker model).
- **Original contribution:**
  1. Author a modular suite of **ProVerif `.pv` formal models** directly mirroring QuillGate's PQDX v2 specification (not a toy textbook Needham–Schroeder model!):
     - `01_envelope_kek.pv` — Secrecy of DEK & payload + injective recipient binding under hybrid KEM (`ss_trad` compromised *or* `ss_pq` compromised, mirroring `PQDX2-KitchenSink` vs. `QSF` vs. `NaiveXOR` mutant!).
     - `02_cosign_chk09.pv` — Authentication & threshold integrity of `A3` `cosign/v2` (ensuring attacker cannot replay Officer A's sig across docs or spoof `officer_sig` using institution `sig` key!).
     - `03_tlog_equivocation.pv` — Non-equivocation / split-view detection of `tlog_sth` + witness co-signature (following Cheval, Moreira & Ryan, *IEEE EuroS&P 2023* using ProVerif axioms for Merkle inclusion/consistency).
     - `04_migration_downgrade.pv` — Generation-monotonicity & witness-chain integrity for `A4` `rewrap`/`reencrypt` + `A8` post-send recipient addenda.
  2. **Automated Mutant Validation Suite (`*__mutant.pv`):** Deliberately omit one critical binding per model (e.g., drop `kem_ciphertexts` from `derive_kek`, drop `doc_id` from `ctx_cosign`, drop witness check, drop `recipient_id` from `_wrap_aad`) and assert ProVerif **automatically outputs `RESULT ... is false` with a concrete attack derivation trace**, proving our formal specs aren't vacuously true!
- **Technologies:** `ProVerif` (`apt install proverif` — lightweight ~50 MB; if unavailable in distro, note `opam` fallback ~1–1.5 GB disk), Python `subprocess.run(..., shell=False, timeout=60)` parser converting ProVerif stdout into structured JSON `{lemma, expected, actual, result_bool, elapsed_ms, trace_excerpt}`.
- **Backend wiring:**
  - New directory: `formal/proverif/` containing the 4 base models, 4+ mutant models, and `formal/proverif/README.md` with manual CLI reproduction commands.
  - New: `backend/app/services/proverif_service.py` (checks `shutil.which("proverif")`; **fails closed with `503 PROVERIF_NOT_INSTALLED`** if absent; runs only allowlisted filenames — never arbitrary user `.pv` input!).
  - New router: `backend/app/routers/formal.py` (`prefix="/api/v1/assurance/formal"`):
    - `GET /api/v1/assurance/formal/models` — list models, security lemmas, mutant flag, linked `A11` fuzz operator IDs.
    - `POST /api/v1/assurance/formal/run` — run one selected model or full suite (sequentially to stay well under ~500 MB RAM), persist run summary to `formal_runs` table (optional migration `0002`).
    - `GET /api/v1/assurance/formal/source/{model_id}` — read-only display of the `.pv` specification text so examiners can inspect the exact axioms!
  - Register router in `backend/app/main.py`.
- **Frontend UI wiring:**
  - **Assurance Lab** (`/advanced/assurance`): New **Formal Verification (ProVerif)** tab alongside the existing `A11` Fuzzer:
    - Side-by-side banner explaining **Empirical (`A11` Fuzzing)** vs. **Symbolic (`R4` ProVerif)**.
    - Model selector + **Run Model** / **Run All + Mutants** buttons.
    - Color-coded results matrix (`SECURE` green when true & expected true; `ATTACK FOUND (EXPECTED)` amber/green for deliberate mutants; `UNEXPECTED` red).
    - Expandable **Attack Trace & `.pv` Source Viewer**.
- **Verification plan:** `backend/tests/integration/test_r4_proverif.py` — skips cleanly *only* if `proverif` binary isn't installed (and tests parser + `503` fail-closed + allowlist rejection unconditionally!). When `proverif` is installed, asserts all 4 base models hold and all mutants produce counterexample traces within 60 s each.
- **References:** Blanchet (*IEEE CSFW-14, 2001*, pp. 82–96), Cheval, Moreira & Ryan (*IEEE EuroS&P 2023*).

---

### `R5` — Hash-Based Privacy-Preserving Predicate Disclosure (`A6+`)

- **Status:** `PLANNED` | **Phase:** 5 | **Cost:** \$0
- **Gap in baseline codebase:** [`backend/pqdx_core/redaction.py`](../backend/pqdx_core/redaction.py) commits salted `(name, value, salt)` leaves in a Merkle tree, allowing holders to hide fields — **but** revealing a field always exposes its *exact* value (e.g., exact `"gpa": 385` or `"age": 24`). Classical BBS/BBS+ pairing signatures solve this classically, **but are broken by Shor's algorithm**.
- **Original contribution (2-tier, strictly mathematically sound):**
  - **Level 1 — Salted Threshold-Predicate Merkle Leaves *(mandatory, < 2 ms, 0 extra bits leaked)*:**
    - At issuance time, the issuer attaches boolean predicate definitions (e.g., `gpa >= 350`, `gpa >= 300`, `age >= 18`, `status == "enrolled"`). Each predicate evaluates to `True`/`False` and is committed as a **32-byte-salted Merkle leaf** (`name = "_pred:<expr_id>"`, `value = bool`, `salt = 32B`), optionally padded with dummy `_pad_*` leaves so the total leaf count leaks nothing about which predicates exist or how many fields are hidden.
    - At disclosure time, the holder exports a `pqdx-disclosure/2` bundle revealing *only* the chosen predicate leaf + Merkle path + issuer signature — **zero pairings, zero elliptic curves, unconditionally hiding under SHA-256 preimage resistance**, proving e.g. `"gpa >= 350 == true"` without revealing `"385"`!
    - *Honest limitation:* Pre-declared thresholds must be chosen at issuance time. *(Document explicitly why naive "plain hash-chain" or "direct 0-1 prefix reveal" schemes leak $M-v$ or prefix bits — examiners love that rigor!)*
  - **Level 2 — Pure-Python Hash-Based MPC-in-the-Head (ZKBoo-style) Arbitrary Range Proof *(stretch goal, ~0.3–2 s/proof)*:**
    - Implement a compact, self-contained **3-party MPC-in-the-Head (`IKOS` / `ZKBoo`) Fiat–Shamir proof** over a small **16-bit integer comparison circuit (`v >= t`)** linked to a SHA-256 commitment `C = SHA256(v || salt)` inside the `A6` Merkle leaf!
    - Lets a holder prove an **arbitrary runtime threshold `t` never seen by the issuer** (e.g., employer asks `"age >= 21"` even though issuer didn't pre-commit `age >= 21`) with zero trusted setup and 100% symmetric-hash post-quantum assumptions!
    - *Security note:* Set repetition rounds $r$ configurable (e.g., $r = 128$ rounds gives $(2/3)^{128} \approx 2^{-75}$ soundness error for interactive demo, or $r = 219$ for $2^{-128}$ soundness — clearly label prototype round count & proof size in UI!).
- **Technologies:** Python 3.12 (`hashlib.sha256`, `os.urandom`, `pqdx_core.merkle`), React UI.
- **Backend wiring:**
  - New: `backend/pqdx_core/predicate_disclosure.py` (Level 1 builder & verifier, `pqdx-disclosure/2` format).
  - Optional stretch: `backend/pqdx_core/zkboo_range.py` (Level 2 MPCitH 16-bit `v >= t` prover & verifier + round/soundness estimator).
  - Edit: `backend/app/routers/advanced.py` (add `predicates` option to `RecordCreateIn` & `reveal_predicates` to `DisclosureIn`; support `pqdx-disclosure/2` in public `POST /api/v1/disclosures/verify` while keeping `pqdx-disclosure/1` intact!).
- **Frontend UI wiring:**
  - **Advanced Studio → Selective Disclosure tab** (`/advanced/studio`):
    - **Issue Record with Predicates:** Dynamic list to add `field`, `op` (`>=`, `<=`, `==`, `!=`), `threshold`.
    - **Export Disclosure:** Separate toggles for *Reveal exact field* vs. *Reveal predicate only*.
    - **Level 2 Stretch (if built):** Arbitrary runtime threshold input + *Soundness rounds* selector + live proof-size & ms timer.
  - **Offline Verifier** (`/verify`): Paste/upload `pqdx-disclosure/2` JSON to verify predicate proofs cleanly against the issuer's public key.
- **Verification plan:** `backend/tests/integration/test_r5_predicates.py` — issue record with hidden `gpa=385` + predicate `gpa >= 350`, verify `pqdx-disclosure/2` passes and does **not** contain `"385"` anywhere in JSON; mutate boolean value or path or salt and confirm rejection; (if Level 2 built) verify valid `v >= t` passes, `v < t` fails to prove/verify, and modified proof fails.
- **References:** Derler, Pöhls, Samelin & Slamanig (*ICISC 2015* / `ePrint 2015/1059`), Ishai, Kushilevitz, Ostrovsky & Sahai (*ACM STOC 2007*), Giacomelli, Madsen & Orlandi (*ZKBoo*, **USENIX Security 2016**), NIST FIPS 204/205.

---

### `R6` — Quantum-Safe Verifiable Secret-Shared Key Recovery (`PQ-VSS-Lite`)

- **Status:** `PLANNED` | **Phase:** 6 | **Cost:** \$0
- **Gap in baseline codebase:** `LocalKeyfileCustody` protects private keys with a passphrase-encrypted keyfile, which creates a single point of loss if an institution admin forgets the passphrase. Classical **Feldman VSS** (`FOCS 1987`) relies on discrete-log commitments $g^{a_i}$, which **Shor's algorithm breaks**.
- **Original contribution:**
  - Implement **`PQ-VSS-Lite`**: **Shamir $(t, n)$ Secret Sharing over $\text{GF}(2^8)$** (byte-wise with AES polynomial `0x11B`, zero big-int side-channel hassle, exact reconstruction for arbitrary 32-byte recovery keys!) paired with **salted SHA-256 Merkle Share Commitments**:
    - Dealer generates $n$ shares `s_1..s_n`, assigns each a 32-byte random salt `r_i`, computes `leaf_i = leaf_hash(u32(index_i) || lp(s_i) || r_i)`, builds RFC 6962-style Merkle root `R`, and signs `R` with the institution's `ML-DSA-65` key (or records in `key_recovery_sets`).
    - Each officer receives a downloadable JSON **Recovery Share Card** `{set_id, threshold_t, total_n, index, share_b64u, salt_b64u, merkle_path_hex, merkle_root_hex, issuer_sig_b64u}`.
    - **Pre-reconstruction verification:** Before interpolating, verify each share's Merkle path against the signed root `R` (catches any corrupted or forged share immediately!).
    - **Post-reconstruction consistency check (catching a malicious dealer!):** After Lagrange interpolation recovers polynomial $P(x)$ from $t$ shares, verify that $P$ re-evaluates to the exact recovered secret hash `SHA256(secret)` committed inside the signed manifest metadata — *and* offer an optional check against all $n$ shares if supplied.
    - *Honest distinction:* Unlike Feldman VSS (publicly verifiable consistency of *all* shares *before* reconstruction using homomorphic DL commitments), Merkle share commitments guarantee **binding/non-equivocation of each issued share** + **integrity at reconstruction**, while avoiding Shor-vulnerable discrete logs! Explicitly document this trade-off.
- **Technologies:** Python 3.12 (pure `GF(2^8)` arithmetic + `pqdx_core.merkle` + `pqdx_core.signing`), React UI.
- **Backend wiring:**
  - New: `backend/pqdx_core/pq_vss.py` (`gf_mul`, `gf_inv`, `split_secret`, `verify_share`, `reconstruct_secret`).
  - DB table (migration `0002_research_extensions.sql`): `recovery_sets` (stores **only public metadata**: `id`, `key_id`, `institution_id`, `threshold_t`, `total_n`, `merkle_root_hex`, `secret_sha256_hex`, `signature_b64u`, `signing_key_id`, `created_at` — **never** stores shares or plaintext secret!).
  - New router: `backend/app/routers/recovery.py` (`prefix="/api/v1/keys/recovery"`):
    - `POST /api/v1/keys/recovery/split` — requires unlocked key or fresh 32-byte recovery secret; returns `n` downloadable share JSONs (one-time response, never persisted!).
    - `POST /api/v1/keys/recovery/verify-share` — verify one share JSON's Merkle proof & issuer signature.
    - `POST /api/v1/keys/recovery/reconstruct` — accept ≥ `t` share JSONs, verify each, reconstruct, verify `secret_sha256_hex`, and report pass/fail (without logging secret bytes!).
    - `GET /api/v1/keys/recovery/sets` — list institution's recovery sets (metadata only).
  - Register router in `backend/app/main.py`.
- **Frontend UI wiring:**
  - **Keys Page** (`/keys`): New **Key Recovery (`PQ-VSS-Lite`)** panel with:
    - **Split Wizard:** pick `(t, n)` (e.g., `2-of-3`), generate a fresh recovery secret (or unlock target key), download individual officer share JSON cards (`Registrar`, `Dean`, `Controller`).
    - **Verify Single Share:** upload/paste a share JSON → green/red Merkle & signature check.
    - **Reconstruct Ceremony:** upload `t` share JSONs → live progress (`1/2`, `2/2`) → verified reconstruction status.
- **Verification plan:** `backend/tests/integration/test_r6_pq_vss.py` — test `(2,3)` and `(3,5)` splits across all $\binom{n}{t}$ subsets; verify `t-1` shares fail to reconstruct; verify flipping 1 byte in a share or salt fails Merkle verification; verify wrong `set_id` share is rejected; confirm DB table stores zero share material.
- **References:** Shamir (*CACM 1979*, Vol. 22, No. 11, pp. 612–613), Feldman (*IEEE FOCS 1987*, pp. 427–437 — contrast/quantum-break motivation).

---

### `R7` — C2SP `tlog-witness` Interop, \$0 External GitHub Witness & OpenTimestamps Anchoring (`A7+` / `E5`)

- **Status:** `PLANNED` | **Phase:** 7 | **Cost:** \$0 (optional \$0 Cloudflare Worker / GitHub Actions; optional domain/USB only for viva)
- **Gap in baseline codebase:** Local `witness_sig` co-signing of `tlog_sth` exists (`4f6a851`), proving the cryptographic plumbing, **but** both the log and the witness run inside the same local DB/process, and STHs have no independent external timestamp anchor (e.g., Bitcoin block header).
- **Original contribution:**
  1. **C2SP `tlog-witness` Wire-Format Adapter (`pqdx-mldsa65` note extension):** Serialize QuillGate's `tlog_sth` into a canonical C2SP-style checkpoint note (`origin\ntree_size\nroot_b64\n`) + `POST /add-checkpoint` HTTP protocol enforcing strict consistency proof validation before co-signing (`409 Conflict` + equivocation alert if tree forks!).
  2. **Truly Independent \$0 External Witness via GitHub Actions:** Provide `.github/workflows/witness.yml` (ready to push to a *separate* witness Git repo) that fetches a published checkpoint, validates RFC 9162 consistency proof against the previous checkpoint committed in Git, signs with a separate `ML-DSA-65` witness key stored in GitHub Secrets, and appends the signed checkpoint as an immutable Git commit! (Also optionally wire the existing `cloud/worker/` Cloudflare free-tier `E5` endpoint.)
  3. **OpenTimestamps (`ots`) External Time-Anchoring:** Submit SHA-256 roots of `tlog_sth` and `A9` audit epochs to public free OpenTimestamps calendars (`alice.btc.calendar.opentimestamps.org`, etc.), persist the binary `.ots` proof receipt in `external_anchors` table, expose downloadable `.ots` files, and verify calendar/Bitcoin-block inclusion status when network is available! *(Because Bitcoin proof-of-work anchoring relies on SHA-256 preimage/PoW resistance rather than ECC/RSA, existence-before-time proofs remain resilient to Shor's algorithm!)*
- **Technologies:** Python 3.12, `httpx` (already installed), C2SP `tlog-witness` note format, OpenTimestamps HTTP calendar protocol (direct lightweight REST POST of 32-byte digest — **no heavy deps needed!**), GitHub Actions YAML, existing `cloud/worker/` scaffold.
- **Backend wiring:**
  - New: `backend/pqdx_core/c2sp_witness.py` (`format_checkpoint_note`, `parse_checkpoint_note`, `verify_witness_transition`).
  - New: `backend/app/services/ots_service.py` (submits 32-byte digest to configurable OTS calendar URLs, stores `.ots` receipt bytes, parses header/status cleanly; **explicit network-off / offline error handling** returning `503 ANCHOR_UNREACHABLE` instead of fake success!).
  - DB table (migration `0002_research_extensions.sql`): `external_anchors` (`id`, `target_type` `'sth'|'epoch'`, `target_id`, `digest_hex`, `provider` `'ots'|'c2sp_http'|'github_witness'`, `receipt_b64u`, `status` `'pending'|'confirmed'|'failed'`, `created_at`, `verified_at`, `meta_json`).
  - New workflow & docs: `.github/workflows/witness.yml` + `docs/EXTERNAL_WITNESS_SETUP.md` (5-minute setup guide using \$0 free GitHub repo).
  - Edit: `backend/app/routers/tlog.py` (add `POST /api/v1/tlog/witness/add-checkpoint`, `POST /api/v1/tlog/sth/anchor-ots`, `GET /api/v1/tlog/anchors`, `GET /api/v1/tlog/anchors/{id}/ots`).
- **Frontend UI wiring:**
  - **Transparency Log** (`/advanced/transparency`):
    - **C2SP Checkpoint Inspector** showing raw signed checkpoint note + copy button.
    - **External Witness & OpenTimestamps Panel**: buttons **Export C2SP Request**, **Anchor STH (OpenTimestamps)**, **Download `.ots`**, **Check Anchor Status**, plus live badges (`LOCAL WITNESS`, `PENDING BTC`, `CONFIRMED`).
  - **Audit Seals** (`/advanced/audit-seals`): Add **Anchor Epoch (OTS)** button per sealed `A9` epoch.
- **Verification plan:** `backend/tests/integration/test_r7_witness_ots.py` — test C2SP checkpoint round-trip + consistency validation + **fork rejection (`409`)** when a conflicting root is submitted at the same/higher tree size; mock OTS calendar HTTP response via `httpx.MockTransport` (zero flaky CI network dependency!) testing pending `.ots` receipt storage/download and `503` offline fail-closed behavior; verify optional live OTS stamp via manual CLI command documented in `docs/EXTERNAL_WITNESS_SETUP.md`.
- **References:** Haber & Stornetta (*Journal of Cryptology*, 1991), IETF **RFC 9162** (*Certificate Transparency v2.0*, Dec 2021), C2SP `tlog-witness` & `tlog-proof` specifications, Cheval, Moreira & Ryan (*IEEE EuroS&P 2023*).

---

## 7. Recommended Implementation Order & Dependencies

```mermaid
flowchart LR
    R1["R1: KEM Combiner Lab\n(Phase 1, $0)"] --> R4["R4: ProVerif Formal Model\n(Phase 4, $0)"]
    R2["R2: Stochastic Mosca +\nKnapsack + CycloneDX 1.6\n(Phase 2, $0)"]
    R3["R3: Padmé Padding +\nLeakage Evaluator\n(Phase 3, $0)"]
    R5["R5: Predicate Disclosure\nA6+ (Phase 5, $0)"]
    R6["R6: PQ-VSS-Lite\nKey Recovery (Phase 6, $0)"]
    R7["R7: C2SP Witness +\nOpenTimestamps (Phase 7, $0)"]
    R4 -. "complements A11 fuzzer" .-> R1
    R7 -. "anchors STH & A9" .-> R4
```

- Start with **`R1` → `R2` → `R3`**: zero new system binaries required, immediate high-impact thesis graphs & benchmark tables, lowest integration risk.
- Next **`R4`**: install lightweight `proverif` via `apt` (~50 MB) and formally model `R1` + `A3` + `A7` + `A4`/`A8`.
- Then **`R5` → `R6` → `R7`**: privacy, key-custody resilience, and external verifiable timestamping.
- Keep `backend/app/db/migrations/0002_research_extensions.sql` strictly additive (nullable columns & new tables) so existing databases upgrade cleanly without breaking `0001_init.sql`!

---

## 8. Handoff Instructions for Developers & AI Agents

When implementing any feature `Rx` from this document:
1. Read this feature's section (`R1`–`R7`) and inspect the cited existing files before editing.
2. Follow all invariants in Section 2 (no ORM, no floats in `canonical_json`, `sha256().hex()`, do not touch `scoring.py`, fail closed).
3. Add **both** backend logic + React UI component + integration test (`backend/tests/integration/test_r{N}_*.py`).
4. Verify live on `liboqs 0.16.0` (note: in sandboxed agent environments, `/home/user/_oqs`, `.git/`, and network require unsandboxed execution), run `backend/scripts/security_audit.py` (`blocking_findings: []`), and run `npm run build` in `frontend/`.
5. Update **both** Section 1 of this file (`docs/MTECH_RESEARCH_EXTENSIONS_SPEC.md`) and [`docs/PROGRESS.md`](PROGRESS.md) with the commit hash, status, and updated live test count.
6. Commit and push to `origin/main` with a clear, humanized message before moving to the next feature. Verify `git status -s` is clean.

---

## 9. Verified Peer-Reviewed & Standards Bibliography

All references below come strictly from IEEE, ACM, USENIX, PoPETs, IACR, Springer LNCS, *Journal of Cryptology*, NIST, IETF/IRTF, C2SP, OWASP CycloneDX, or directly linked arXiv cs.CR preprints:

### Peer-Reviewed Conferences & Journals
1. **Blanchet, B. (2001).** *An Efficient Cryptographic Protocol Verifier Based on Prolog Rules.* **14th IEEE Computer Security Foundations Workshop (CSFW-14)**, pp. 82–96, IEEE Computer Society. *(Foundation of ProVerif — used in `R4`.)*
2. **Cheval, V., Moreira, J., & Ryan, M. (2023).** *Automatic Verification of Transparency Protocols.* **8th IEEE European Symposium on Security and Privacy (EuroS&P 2023)**. *(Merkle/transparency axioms in ProVerif — used in `R4`, `R7`.)*
3. **Giacon, F., Heuer, F., & Poettering, B. (2018).** *KEM Combiners.* **Public-Key Cryptography – PKC 2018**, LNCS vol. 10769, pp. 190–218, Springer. DOI: `10.1007/978-3-319-76578-5_7`. *(Hybrid KEM combiner theory — used in `R1`.)*
4. **Barbosa, M., Connolly, D., Duarte, J. D., Kaiser, A., Schwabe, P., Varner, K., & Westerbaan, B. (2024).** *X-Wing: The Hybrid KEM You've Been Looking For.* **IACR Communications in Cryptology** / IACR ePrint `2024/039`. *(QSF combiner & C2PRI — used in `R1`.)*
5. **Connolly, D., Hövelmanns, K., Hülsing, A., Kousidis, S., & Meijers, M. (2025).** *Starfighters — on the general applicability of X-Wing.* **IACR Cryptology ePrint Archive**, Report `2025/1397`. *(Generalizing QSF beyond X25519+ML-KEM-768 — used in `R1`.)*
6. **Mosca, M. (2018).** *Cybersecurity in an Era with Quantum Computers: Will We Be Ready?* **IEEE Security & Privacy**, Vol. 16, Issue 5, pp. 38–41. *(Mosca inequality — baseline `A10` & extended in `R2`.)*
7. **Nikitin, K., Barman, L., Lueks, W., Underwood, M., Hubaux, J.-P., & Ford, B. (2019).** *Reducing Metadata Leakage from Encrypted Files and Communication with PURBs.* **Proceedings on Privacy Enhancing Technologies (PoPETs)**, Vol. 2019, Issue 4, pp. 6–33. DOI: `10.2478/popets-2019-0056` (`arXiv:1806.03160`). *(Padmé padding algorithm — used in `R3`.)*
8. **Derler, D., Pöhls, H. C., Samelin, K., & Slamanig, D. (2015).** *A General Framework for Redactable Signatures and New Constructions.* **18th International Conference on Information Security and Cryptology (ICISC 2015)** / IACR ePrint `2015/1059`. *(Redactable signatures framework — used in `R5`.)*
9. **Ishai, Y., Kushilevitz, E., Ostrovsky, R., & Sahai, A. (2007).** *Zero-Knowledge from Secure Multiparty Computation.* **ACM Symposium on Theory of Computing (STOC 2007)**. *(MPC-in-the-Head foundation — used in `R5` Level 2.)*
10. **Giacomelli, I., Madsen, J., & Orlandi, C. (2016).** *ZKBoo: Faster Zero-Knowledge for Boolean Circuits.* **USENIX Security 2016** (Best Student Paper). *(Boolean-circuit MPCitH — used in `R5` Level 2.)*
11. **Shamir, A. (1979).** *How to Share a Secret.* **Communications of the ACM (CACM)**, Vol. 22, No. 11, pp. 612–613. *(Threshold secret sharing — used in `R6`.)*
12. **Feldman, P. (1987).** *A Practical Scheme for Non-interactive Verifiable Secret Sharing.* **28th IEEE Annual Symposium on Foundations of Computer Science (FOCS 1987)**, pp. 427–437. *(VSS motivation & classical discrete-log contrast — used in `R6`.)*
13. **Haber, S., & Stornetta, W. S. (1991).** *How to Time-Stamp a Digital Document.* **Journal of Cryptology**, 1991. *(Hash-linked cryptographic timestamping — used in `R7`.)*

### Standards, Open Specifications & Recent Preprints
14. **NIST (August 2024).** **FIPS 203** (*ML-KEM*), **FIPS 204** (*ML-DSA*), **FIPS 205** (*SLH-DSA*).
15. **IETF RFC 9162 (December 2021).** *Certificate Transparency Version 2.0* (obsoletes RFC 6962).
16. **IETF/IRTF Draft.** `draft-irtf-cfrg-hybrid-kems` (*Hybrid Key Encapsulation Mechanisms*).
17. **C2SP Specifications.** `tlog-witness` & `tlog-proof` (transparent log checkpoint & witness protocol).
18. **OWASP CycloneDX v1.6.** Cryptographic Bill of Materials (CBOM) JSON schema specification.
19. **Cho, J., Lee, C., Kim, E., Lee, J., & Cho, B. (2024).** *Software-Defined Cryptography: A Design Feature of Cryptographic Agility.* `arXiv:2404.01808`. *(Policy-driven crypto agility — informs `R2`.)*
20. **Hirsch, E., & Raab, K. (2026).** *Architecture-Derived CBOMs for Cryptographic Migration: A Security-Aware Architecture Tradeoff Method.* `arXiv:2603.22442 [cs.CR]`. *(SATAM context-aware CBOM prioritization — used in `R2`.)*
