# QuillGate on Cloudflare (E5)

QuillGate can keep its records in **Cloudflare D1** and its encrypted packages in **Cloudflare R2**.
This small Worker is the only door to both. The app itself, the private keys, unsent drafts and
readable documents stay on your computer.

| Kept in the cloud | Kept on your computer |
|---|---|
| Accounts (password hashes), public keys, document records, audit log, transparency log | Private key files and their passphrase, drafts, exported bundles |
| Encrypted `.pqdx` packages | The Worker's access token (`data/cloud/cloud.env`) |

## Set it up (once)

1. Create a free account at <https://dash.cloudflare.com>. Open **R2** there once to switch it on.
   If you skip R2, packages simply stay on your computer.
2. In the QuillGate folder, sign in (this opens your browser):
   ```bash
   cd cloud/worker && npm install && npx wrangler login && cd ../..
   ```
3. Create the database, the bucket and the Worker:
   ```bash
   make cloud-setup
   ```
   If it asks for a `workers.dev` name, choose any name you like.
4. Start QuillGate on the cloud database:
   ```bash
   make cloud
   ```

`make dev` still uses the database on your computer. The two are separate, and nothing is copied
between them.

**Keep the folder `data/cloud`.** It holds the private keys that belong to the cloud database.
Without it the cloud records can still be read, but nobody can sign or open documents.

The demo passwords in this repository are public, so the first `make cloud` replaces them with random
ones. You find them in `data/cloud/passwords.txt`, a file only you can read. `make dev` keeps the
simple demo passwords, because only this computer can reach it.

## How it stays safe

- Every request needs a 256-bit token, compared in constant time. Without one only `/health` answers.
- Only files named like encrypted packages can be stored. SQL that drops or rewrites tables is refused.
- A group of changes is saved completely or not at all. If an answer is lost, the retry carries the
  same `op_id`, so nothing is written twice.
- **Cloud Status → Check integrity** re-checks every directory signature, the transparency log and
  the audit log, so edits made directly in the database are found.

## Free limits

D1: 5 million rows read and 100,000 rows written a day. Workers: 100,000 requests a day. R2: 10 GB.
When a daily limit is used up, QuillGate shows `CLOUD_UNAVAILABLE` until 00:00 UTC. Run benchmarks
and load tests on the local database.

## Test the Worker without an account

```bash
cd cloud/worker && npx wrangler dev --local --port 8787 --var WORKER_TOKEN:simulator-token-0123456789-0123456789
# in a second terminal, in the QuillGate folder:
QUILLGATE_TEST_WORKER_URL=http://127.0.0.1:8787 \
QUILLGATE_TEST_WORKER_TOKEN=simulator-token-0123456789-0123456789 \
  .venv/bin/pytest backend/tests/integration/test_phase25_cloud_backend.py -q
```

The full exchange test needs an empty simulator: delete `cloud/worker/.wrangler/state` before repeating it.
