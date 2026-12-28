# QuillGate (PQDX v1.1.0) — Demo Script

A 5-minute walkthrough matching the **Demo Center (`/demo`)** in the UI:

1. **Mosca Risk & Protection Modes (`E1` / `A10`)**
   - Open `/advanced/modes` and toggle quantum-break scenarios.
   - Open `/advanced/risk`, select `medical_report` with a 30-year shelf life, and show that classical-only profiles are flagged as at-risk.
2. **Parameter Lab (`E2`) & Assurance Lab (`A11`)**
   - Open `/advanced/parameters` to compare crypto overhead bytes and security rank across profiles at `10 KB` vs `1 MB`.
   - Open `/advanced/assurance` to inspect the Pareto front and 22-operator adversarial catalogue.
3. **End-to-End Encrypted Exchange (`C4`–`C8`)**
   - Sign in as sender, upload & send a document under an allowed profile.
   - Sign in as recipient, accept, run **Verify Now** (12 checks), and download the decrypted plaintext.
4. **Tamper-Evident Audit Epoch Seals (`A9`)**
   - Open `/audit`, verify the hash chain, and click **Seal now**.
   - Open `/advanced/audit-seals`, prove `seq #1`, then click **Try to cheat** to confirm `AP-01` catches the tampered event.
5. **Offline Evidence Bundle (`E3`)**
   - Export a `pqdx-bundle/1` JSON from a sent document, verify it on `/verify` (and optionally with `pqdx-verify`), then trigger **Try to cheat** to confirm `NOT_VERIFIED`.
6. **Transparency Log (`A7`), Benchmarks (`C11`) & Security Tests (`C12`)**
   - Verify the STH and inclusion/consistency proofs on `/advanced/transparency`.
   - Run a live benchmark on `/advanced/benchmarks` and the 12 self-tests on `/advanced/security-tests`.
