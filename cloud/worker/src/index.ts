/**
 * QuillGate cloud proxy (E5): the only door to D1 (records) and R2 (encrypted packages).
 * Every route except /health needs the bearer token. No private keys or readable documents reach it.
 */
export interface Env {
  DB: D1Database;
  /** Missing when the account has no R2; packages then stay on the computer. */
  BUCKET?: R2Bucket;
  WORKER_TOKEN?: string;
}

const KEY_RE = /^packages\/[0-9a-f-]{36}\/[0-9a-f-]{36}((-g|\.gen)[0-9]+)?\.pqdx$/;
const SQL_START = /^\s*(?:--[^\n]*\n\s*)*(select|insert|update|delete|create|with)\b/i;
const SQL_FORBIDDEN = /\b(drop|attach|pragma|alter|vacuum)\b/i;
// Migrations add columns, so this exact form of ALTER is the one exception.
const SQL_ADD_COLUMN = /^\s*ALTER\s+TABLE\s+\w+\s+ADD\s+COLUMN\s+[^;]+$/i;
const OP_RE = /^[0-9a-f-]{36}$/;
const MAX_OBJECT = 30 * 1024 * 1024;
const MAX_STATEMENTS = 1000;
const RECORD_OP = "INSERT INTO cloud_ops (op_id, at) VALUES (?, datetime('now'))";

class Refused extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(code);
  }
}

interface SqlStatement {
  sql: unknown;
  params?: unknown;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function tokenOk(header: string | null, expected: string | undefined): boolean {
  const enc = new TextEncoder();
  const given = enc.encode((header ?? "").replace(/^Bearer /, ""));
  const want = enc.encode(expected ?? "");
  if (want.length < 32 || given.length !== want.length) return false;
  return crypto.subtle.timingSafeEqual(given, want);
}

function prepare(env: Env, st: SqlStatement): D1PreparedStatement {
  const { sql, params = [] } = st ?? {};
  const allowed =
    typeof sql === "string" &&
    sql.length <= 20000 &&
    (SQL_ADD_COLUMN.test(sql) || (SQL_START.test(sql) && !SQL_FORBIDDEN.test(sql)));
  if (!allowed || !Array.isArray(params)) throw new Refused("bad_sql", 400);
  const stmt = env.DB.prepare(sql as string);
  return params.length ? stmt.bind(...params) : stmt;
}

async function readBody(req: Request): Promise<any> {
  try {
    return (await req.json()) ?? {};
  } catch {
    throw new Refused("bad_json", 400);
  }
}

/**
 * Run statements as one transaction. With an op_id the write happens at most once: a retry of a
 * write whose answer was lost finds the op_id already recorded and changes nothing.
 */
async function runBatch(env: Env, statements: SqlStatement[], opId: unknown): Promise<Response> {
  if (opId !== undefined && (typeof opId !== "string" || !OP_RE.test(opId))) throw new Refused("bad_op_id", 400);
  const prepared = statements.map((s) => prepare(env, s));
  if (opId !== undefined) prepared.unshift(env.DB.prepare(RECORD_OP).bind(opId));
  try {
    const results = await env.DB.batch(prepared);
    const own = opId !== undefined ? results.slice(1) : results;
    return json({ ok: true, results: own.map((r) => ({ changes: r.meta.changes ?? 0 })) });
  } catch (e) {
    if (opId !== undefined && /UNIQUE constraint failed: cloud_ops\.op_id/.test(String(e))) {
      return json({ ok: true, replayed: true, results: statements.map(() => ({ changes: 0 })) });
    }
    throw e;
  }
}

async function handleD1(req: Request, env: Env, path: string): Promise<Response> {
  const body = await readBody(req);
  if (path === "/d1/batch") {
    const { statements, op_id } = body;
    if (!Array.isArray(statements) || statements.length < 1 || statements.length > MAX_STATEMENTS) {
      throw new Refused("bad_batch", 400);
    }
    return runBatch(env, statements, op_id);
  }
  const { mode = "all" } = body;
  const stmt = prepare(env, body);
  if (mode === "first") return json({ row: (await stmt.first()) ?? null });
  if (mode === "run") return json({ changes: (await stmt.run()).meta.changes ?? 0 });
  if (mode === "all") return json({ results: (await stmt.all()).results });
  throw new Refused("bad_mode", 400);
}

async function handleR2(req: Request, bucket: R2Bucket, path: string): Promise<Response> {
  let key = "";
  try {
    key = decodeURIComponent(path.slice("/r2/".length));
  } catch {
    // A malformed escape leaves the key empty, which is refused below.
  }
  if (!KEY_RE.test(key)) throw new Refused("bad_key", 400);

  if (req.method === "PUT") {
    const len = Number(req.headers.get("Content-Length") ?? "-1");
    if (!(len > 0) || len > MAX_OBJECT) throw new Refused("bad_length", 400);
    const obj = await bucket.put(key, req.body, { httpMetadata: { contentType: "application/octet-stream" } });
    return json({ ok: true, size: obj.size });
  }
  if (req.method === "GET") {
    const range = req.headers.get("Range");
    const m = range ? /^bytes=(\d+)-(\d+)$/.exec(range) : null;
    if (range && (!m || Number(m[2]) < Number(m[1]))) throw new Refused("bad_range", 416);
    const obj = m
      ? await bucket.get(key, { range: { offset: Number(m[1]), length: Number(m[2]) - Number(m[1]) + 1 } })
      : await bucket.get(key);
    if (!obj) throw new Refused("not_found", 404);
    return new Response(obj.body, { status: m ? 206 : 200, headers: { "content-type": "application/octet-stream" } });
  }
  if (req.method === "HEAD") {
    const head = await bucket.head(key);
    // The size also travels in its own header because proxies may drop Content-Length on HEAD.
    return head
      ? new Response(null, { headers: { "content-length": String(head.size), "x-object-size": String(head.size) } })
      : new Response(null, { status: 404 });
  }
  if (req.method === "DELETE") {
    await bucket.delete(key);
    return json({ ok: true });
  }
  throw new Refused("not_found", 404);
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const path = new URL(req.url).pathname;
    if (req.method === "GET" && path === "/health") return json({ ok: true });
    if (!tokenOk(req.headers.get("Authorization"), env.WORKER_TOKEN)) return json({ error: "unauthorized" }, 401);
    try {
      if (req.method === "POST" && (path === "/d1/query" || path === "/d1/batch")) return await handleD1(req, env, path);
      if (path.startsWith("/r2/")) {
        if (!env.BUCKET) throw new Refused("r2_not_configured", 501);
        return await handleR2(req, env.BUCKET, path);
      }
      return json({ error: "not_found" }, 404);
    } catch (e) {
      if (e instanceof Refused) return json({ error: e.code }, e.status);
      const message = e instanceof Error ? e.message : String(e);
      console.error(message);
      if (/daily|quota/i.test(message)) return json({ error: "quota_exceeded" }, 429);
      // The backend needs the constraint name to recognise duplicates; it never reaches the browser.
      if (/constraint failed/i.test(message)) return json({ error: "constraint", message }, 409);
      if (/network connection lost|overloaded|timed? ?out|reset|try again/i.test(message)) {
        return json({ error: "temporarily_unavailable" }, 503);
      }
      return json({ error: "internal" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
