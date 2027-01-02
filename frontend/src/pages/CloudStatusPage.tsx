import { useState, type ReactNode } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Activity, Database, HardDrive, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from '../components/ui/Chip';

interface SystemInfo {
  db_backend: 'sqlite' | 'd1';
  storage_backend: 'local' | 'r2';
}

interface Usage {
  worker_url: string | null;
  object_count: number;
  package_bytes: number;
}

interface Check {
  id: string;
  status: 'pass' | 'fail';
  detail: string;
}

interface Integrity {
  directory_signatures: Check;
  transparency_root: Check;
  audit_chain: Check;
}

const CHECK_ROWS: Array<{ key: keyof Integrity; label: string }> = [
  { key: 'directory_signatures', label: 'Every key entry is signed by the administrator' },
  { key: 'transparency_root', label: 'The transparency log matches its signed head' },
  { key: 'audit_chain', label: 'The audit log is complete and in order' },
];

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  return n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <h2 className="text-base font-bold text-slate-900">{title}</h2>
      {children}
    </section>
  );
}

function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800">
      {error instanceof Error ? error.message : 'The request failed.'}
    </p>
  );
}

const BUTTON =
  'inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60';

function Latency({ values }: { values: number[] }) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length / 2;
  const median = sorted.length % 2 ? sorted[Math.floor(mid)] : (sorted[mid - 1] + sorted[mid]) / 2;
  const max = sorted[sorted.length - 1];
  const rows = [
    { label: 'Fastest', ms: sorted[0] },
    { label: 'Median', ms: median },
    { label: 'Slowest', ms: max },
  ];
  return (
    <dl className="space-y-2 text-xs">
      {rows.map((r) => (
        <div key={r.label} className="grid grid-cols-[4rem_1fr_5rem] items-center gap-3">
          <dt className="text-slate-600">{r.label}</dt>
          <dd aria-hidden="true">
            <div className="h-3 rounded-r bg-indigo-500" style={{ width: `${Math.max((r.ms / max) * 100, 1)}%` }} />
          </dd>
          <dd className="text-right font-semibold tabular-nums text-slate-900">{r.ms.toFixed(1)} ms</dd>
        </div>
      ))}
    </dl>
  );
}

export function CloudStatusPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const canAdmin = !!user && hasPermission('key.admin');
  const [integrity, setIntegrity] = useState<Integrity | null>(null);

  const infoQ = useQuery({
    queryKey: ['admin-system-info'],
    queryFn: () => authFetch<SystemInfo>('/admin/system/info'),
    enabled: canAdmin,
  });
  const usageQ = useQuery({
    queryKey: ['admin-cloud-usage'],
    queryFn: () => authFetch<Usage>('/admin/cloud/usage'),
    enabled: canAdmin,
  });
  const ping = useMutation({
    mutationFn: () => authFetch<{ latencies_ms: number[] }>('/admin/cloud/ping', { method: 'POST' }),
  });
  const check = useMutation({
    mutationFn: () => authFetch<Integrity>('/admin/cloud/integrity-check', { method: 'POST' }),
    onMutate: () => setIntegrity(null),
    onSuccess: setIntegrity,
  });

  if (!canAdmin) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-6 text-sm text-slate-700">
        {user ? (
          'Only platform administrators can see the cloud status.'
        ) : (
          <>
            <Link to="/login" className="font-semibold text-indigo-700 hover:underline">
              Sign in
            </Link>{' '}
            as a platform administrator to see the cloud status.
          </>
        )}
      </div>
    );
  }

  const info = infoQ.data;
  const d1 = info?.db_backend === 'd1';
  const r2 = info?.storage_backend === 'r2';
  const cloudOn = d1 || r2;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Cloud Status (E5)</h1>
        <p className="mt-1 max-w-3xl text-sm text-slate-600">
          Where QuillGate keeps its records and encrypted packages. Private keys never leave the computer that runs
          QuillGate.
        </p>
      </div>

      <ErrorNote error={infoQ.error ?? usageQ.error} />

      {info && (
        <div className="flex flex-wrap items-center gap-3">
          <StatusChip tone={d1 ? 'green' : 'grey'} label={`Database: ${d1 ? 'Cloudflare D1' : 'SQLite'}`} />
          <StatusChip tone={r2 ? 'green' : 'grey'} label={`Storage: ${r2 ? 'Cloudflare R2' : 'Local'}`} />
          {cloudOn && usageQ.data?.worker_url && (
            <span className="break-all font-mono text-xs text-slate-500">{usageQ.data.worker_url}</span>
          )}
        </div>
      )}

      {info && !cloudOn && (
        <Card title="Cloud mode is off">
          <p className="text-sm text-slate-600">
            Everything is stored on this computer. To use your free Cloudflare account instead, run these commands in
            the QuillGate folder:
          </p>
          <pre className="overflow-x-auto rounded-lg bg-slate-900 p-4 text-xs leading-relaxed text-slate-100">
            {`cd cloud/worker && npm install && npx wrangler login && cd ../..\nmake cloud-setup\nmake cloud`}
          </pre>
          <p className="text-xs text-slate-500">
            The cloud database starts empty with new demo accounts. Your local data is not changed or copied.
          </p>
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        <Card title="Connection">
          <p className="text-xs text-slate-600">Calls Cloudflare ten times and measures each answer.</p>
          <button type="button" onClick={() => ping.mutate()} disabled={!cloudOn || ping.isPending} className={BUTTON}>
            <Activity className="h-3.5 w-3.5" />
            {ping.isPending ? 'Testing…' : 'Test connection'}
          </button>
          <ErrorNote error={ping.error} />
          {ping.data && <Latency values={ping.data.latencies_ms} />}
        </Card>

        <Card title="Stored packages">
          <dl className="grid grid-cols-2 gap-4">
            <div>
              <dt className="flex items-center gap-1.5 text-xs text-slate-500">
                <Database className="h-3.5 w-3.5" /> Encrypted packages
              </dt>
              <dd className="mt-1 text-xl font-bold text-slate-900">{usageQ.data?.object_count ?? '–'}</dd>
            </div>
            <div>
              <dt className="flex items-center gap-1.5 text-xs text-slate-500">
                <HardDrive className="h-3.5 w-3.5" /> Total size
              </dt>
              <dd className="mt-1 text-xl font-bold text-slate-900">
                {usageQ.data ? formatBytes(usageQ.data.package_bytes) : '–'}
              </dd>
            </div>
          </dl>
          <p className="text-xs text-slate-500">
            Counted from the database. The size leaves out private copies made when a document is re-encrypted.
          </p>
        </Card>
      </div>

      <Card title="Directory integrity">
        <p className="text-xs text-slate-600">
          Checks the signatures and hashes of the stored records, so a change made directly in the database is found.
        </p>
        <button type="button" onClick={() => check.mutate()} disabled={check.isPending} className={BUTTON}>
          <ShieldCheck className="h-3.5 w-3.5" />
          {check.isPending ? 'Checking…' : 'Check integrity'}
        </button>
        <ErrorNote error={check.error} />
        {integrity && (
          <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200">
            {CHECK_ROWS.map(({ key, label }) => (
              <li key={key} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                <div>
                  <div className="text-sm font-semibold text-slate-900">{label}</div>
                  <div className="text-xs text-slate-600">{integrity[key].detail}</div>
                </div>
                <StatusChip
                  tone={integrity[key].status === 'pass' ? 'green' : 'red'}
                  label={integrity[key].status === 'pass' ? 'Passed' : 'Failed'}
                />
              </li>
            ))}
          </ul>
        )}
      </Card>

      {cloudOn && (
        <Card title="Switching back">
          <p className="text-sm text-slate-600">
            Stop QuillGate and start it with <code className="font-mono">make dev</code> to use this computer's own
            database. The choice is made at start by <code className="font-mono">DB_BACKEND</code>,{' '}
            <code className="font-mono">STORAGE_BACKEND</code> and <code className="font-mono">CLOUD_WORKER_URL</code>.
            The two databases are separate.
          </p>
        </Card>
      )}
    </div>
  );
}
