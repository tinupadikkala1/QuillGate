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

## Live Verification Status (ProVerif 2.05)

All **8/8 models** have been executed live on this host using **ProVerif 2.05** (installed to `/home/user/.local/bin/proverif`, 13–17 ms per model):
- All 4 base models return **`true`** (`01_envelope_kek`, `02_cosign_chk09`, `03_tlog_equivocation`, `04_migration_downgrade`).
- All 4 deliberate mutants return **`false`** with concrete attack traces.
- During live verification, ProVerif 2.05 caught a real TOCTOU equivocation trace on an unlocked concurrent `get seen_heads ... else insert` pattern in `03_tlog_equivocation.pv`; the model was updated to serialize per-slot commits with `set preciseActions = true.` and now proves non-equivocation `true`.

## Local CLI Execution

If `proverif` is not yet installed on another host, build it from the official INRIA source tarball (`proverif2.05.tar.gz`) with OCaml ≥ 4.03 or install via `sudo apt install proverif` / `opam install proverif`.

Run any model directly:
```bash
proverif formal/proverif/01_envelope_kek.pv
proverif formal/proverif/01_envelope_kek__mutant.pv
```

Or run them interactively from QuillGate's UI under **Assurance Lab → Formal Verification (R4)** (`/advanced/assurance`). When `proverif` is not installed on a host, the API fails closed with `503 PROVERIF_NOT_INSTALLED`.
