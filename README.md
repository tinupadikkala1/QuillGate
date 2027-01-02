# QuillGate External Witness Log (`witness-log` branch, `R7`)

This orphan branch isolates QuillGate's external **anti-equivocation witness** GitHub Actions workflow from the `main` source tree.

## Files
- `.github/workflows/witness.yml` — Fetches a C2SP checkpoint JSON (`GET /api/v1/tlog/witness/checkpoint`), verifies that the log only grew since the last recorded head, and commits updates to `witness_log/`.
- `scripts/witness_checkpoint.py` — Standalone checker (Python standard library only, same file as on `main`). For a larger log it fetches `GET /api/v1/tlog/consistency` and requires a valid RFC 6962 proof. It exits with code `1` on a rollback, a same-size fork, or rewritten history. It does not check the head's ML-DSA signature.
- `witness_log/` — Append-only `history.jsonl` (each head with its proof) and current `state.json`. Empty until the first checkpoint is recorded.

## Usage
1. In GitHub repository settings (**Settings → Secrets and variables → Actions**), add secret `QUILLGATE_CHECKPOINT_URL` pointing to your public QuillGate `GET /api/v1/tlog/witness/checkpoint` URL.
2. Run **Actions → QuillGate External TLog Witness (R7) → Run workflow** targeting branch `witness-log` (or pass `checkpoint_url` manually).
3. *Note on GitHub schedules:* GitHub Actions `schedule` cron triggers run only on a repository's **default branch**. For automatic 6-hour scheduled witnessing, push this branch as the default branch of a separate public repository (e.g. `quillgate-witness-log`).
