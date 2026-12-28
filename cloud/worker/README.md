# QuillGate Cloud Worker (E5 Scaffold)

Optional Cloudflare Worker providing D1 (SQLite-compatible schema `schema/0001_init.sql`) and R2 encrypted object storage backing for QuillGate.

## Setup
1. Update `database_id` and `bucket_name` in `wrangler.toml`.
2. Apply schema:
   ```bash
   wrangler d1 execute quillgate-db --file=schema/0001_init.sql
   ```
3. Set `WORKER_TOKEN` secret and deploy:
   ```bash
   wrangler secret put WORKER_TOKEN
   wrangler deploy
   ```
4. Point the FastAPI backend at the deployed URL using `CLOUD_WORKER_URL` and `CLOUD_WORKER_TOKEN` in `.env`.
