# External Witness & OpenTimestamps Setup (`R7`, \$0 Cost)

QuillGate supports **zero-cost** external anti-equivocation witnessing and timestamp anchoring beyond the local `witness_sig` key:

## 1. Independent GitHub Actions Witness (\$0)
An isolated orphan branch **`witness-log`** (`5c9d264`) is already pushed to this repository with `.github/workflows/witness.yml`, `scripts/witness_checkpoint.py`, and `witness_log/`.

1. Add repository secret `QUILLGATE_CHECKPOINT_URL` pointing to your public `GET /api/v1/tlog/witness/checkpoint` endpoint.
2. Trigger the workflow manually (**Actions → QuillGate External TLog Witness (R7) → Run workflow** on branch `witness-log`). Any rollback or same-size conflicting Merkle root aborts the job before committing.

   **What it checks.** `scripts/witness_checkpoint.py` (the same file on `main` and `witness-log`) fetches `GET /api/v1/tlog/consistency` and accepts a larger log only with a valid RFC 6962 proof that it extends the last head it recorded. No checkpoint has been recorded so far, because that needs a public QuillGate URL.
3. For automatic 6-hour `schedule` cron runs (which GitHub executes only on a repository's default branch), push `witness-log` as the default branch of a separate public repository (e.g. `quillgate-witness-log`).

## 2. OpenTimestamps Bitcoin Anchoring (\$0)
- From QuillGate's **Transparency Log** UI (`/advanced/transparency`), click **Anchor STH (OpenTimestamps)**.
- The backend submits only the **32-byte SHA-256 STH root** (zero document data or keys leave your machine!) to `https://a.pool.opentimestamps.org/digest`.
- Download the `.ots` proof receipt and verify independently with the official CLI (`ots verify <file>.ots`).
- When offline, QuillGate fails closed with `503 ANCHOR_UNREACHABLE`.
