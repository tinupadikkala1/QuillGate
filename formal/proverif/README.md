# QuillGate (PQDX v2) — ProVerif Formal Verification Models (`R4`)

Modular Dolev–Yao symbolic security models complementing the runtime `A11` adversarial fuzzer.

## Models

| ID | File | Expected Result | Linked QuillGate Feature |
| --- | --- | --- | --- |
| `01_envelope_kek` | `01_envelope_kek.pv` | `true` | `R1` hybrid KEM combiner secrecy under classical break |
| `01_envelope_kek__mutant` | `01_envelope_kek__mutant.pv` | `false` (attack trace) | Negative control: omits PQ secret (`ss_pq`) |
| `02_cosign_chk09` | `02_cosign_chk09.pv` | `true` | `A3` `cosign/v2` domain separation & replay resistance |
| `02_cosign_chk09__mutant` | `02_cosign_chk09__mutant.pv` | `false` (attack trace) | Negative control: omits `doc_id` from signed context |
| `03_tlog_equivocation` | `03_tlog_equivocation.pv` | `true` | `A7` / `R7` witnessed STH non-equivocation |
| `03_tlog_equivocation__mutant` | `03_tlog_equivocation__mutant.pv` | `false` (attack trace) | Negative control: witness skips `seen_heads` check |
| `04_migration_downgrade` | `04_migration_downgrade.pv` | `true` | `A4` witness-chain integrity & downgrade resistance |
| `04_migration_downgrade__mutant` | `04_migration_downgrade__mutant.pv` | `false` (attack trace) | Negative control: verifier skips witness check |

## Local CLI Execution

Install ProVerif (lightweight prebuilt binary recommended over full `opam` toolchain):
```bash
sudo apt install proverif
```

Run any model directly:
```bash
proverif formal/proverif/01_envelope_kek.pv
proverif formal/proverif/01_envelope_kek__mutant.pv
```

Or run them interactively from QuillGate's UI under **Assurance Lab → Formal Verification (R4)** (`/advanced/assurance`). When `proverif` is not installed, the API fails closed with `503 PROVERIF_NOT_INSTALLED`.
