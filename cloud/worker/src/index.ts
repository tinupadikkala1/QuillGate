export interface Env {
  DB: D1Database;
  OBJECTS: R2Bucket;
  WORKER_TOKEN?: string;
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/health') {
      return json({ status: 'ok', runtime: 'cloudflare-worker', schema: '0001_init.sql' });
    }

    if (env.WORKER_TOKEN) {
      const auth = request.headers.get('Authorization');
      if (auth !== `Bearer ${env.WORKER_TOKEN}`) {
        return json({ error: { code: 'UNAUTHORIZED', message: 'Invalid worker token.' } }, 401);
      }
    }

    if (url.pathname === '/v1/objects/count' && request.method === 'GET') {
      const listed = await env.OBJECTS.list({ limit: 100 });
      return json({ count: listed.objects.length, truncated: listed.truncated });
    }

    if (url.pathname === '/v1/db/ping' && request.method === 'GET') {
      const row = await env.DB.prepare('SELECT 1 AS ok').first();
      return json({ ok: row?.ok === 1 });
    }

    return json({ error: { code: 'NOT_FOUND', message: 'Route not found.' } }, 404);
  },
};
