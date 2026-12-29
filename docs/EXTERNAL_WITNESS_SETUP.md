# External Witness & OpenTimestamps Setup (`R7`, \$0 Cost)

QuillGate supports **zero-cost** external anti-equivocation witnessing and timestamp anchoring beyond the local `witness_sig` key:

## 1. Independent GitHub Actions Witness (\$0)
1. Create a **separate public GitHub repository** (e.g. `quillgate-witness-log`).
2. Copy [`.github/workflows/witness.yml`](../.github/workflows/witness.yml) into that repository.
3. Add secret `QUILLGATE_CHECKPOINT_URL` pointing to your public `GET /api/v1/tlog/witness/checkpoint` endpoint.
4. Trigger the workflow manually (`workflow_dispatch`) or let it run every 6 hours. Any rollback or same-size conflicting Merkle root aborts the job before committing.

## 2. OpenTimestamps Bitcoin Anchoring (\$0)
- From QuillGate's **Transparency Log** UI (`/advanced/transparency`), click **Anchor STH (OpenTimestamps)**.
- The backend submits only the **32-byte SHA-256 STH root** (zero document data or keys leave your machine!) to `https://a.pool.opentimestamps.org/digest`.
- Download the `.ots` proof receipt and verify independently with the official CLI (`ots verify <file>.ots`).
- When offline, QuillGate fails closed with `503 ANCHOR_UNREACHABLE`.
