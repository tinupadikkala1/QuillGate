# QuillGate External Witness Log (`witness-log` branch, `R7`)

This orphan branch isolates QuillGate's external **anti-equivocation witness** GitHub Actions workflow from the `main` source tree.

## Files
- `.github/workflows/witness.yml` — Fetches a C2SP checkpoint JSON (`GET /api/v1/tlog/witness/checkpoint`), verifies strict monotonicity and non-equivocation, and commits updates to `witness_log/`.
- `scripts/verify_checkpoint.py` — Standalone checker that aborts with exit code `1` on any tree-size rollback or same-size conflicting Merkle root.
- `witness_log/` — Append-only `history.jsonl`, current `state.json`, and last fetched `latest.note`.

## Usage
1. In GitHub repository settings (**Settings → Secrets and variables → Actions**), add secret `QUILLGATE_CHECKPOINT_URL` pointing to your public QuillGate `GET /api/v1/tlog/witness/checkpoint` URL.
2. Run **Actions → QuillGate External TLog Witness (R7) → Run workflow** targeting branch `witness-log` (or pass `checkpoint_url` manually).
3. *Note on GitHub schedules:* GitHub Actions `schedule` cron triggers run only on a repository's **default branch**. For automatic 6-hour scheduled witnessing, push this branch as the default branch of a separate public repository (e.g. `quillgate-witness-log`).
