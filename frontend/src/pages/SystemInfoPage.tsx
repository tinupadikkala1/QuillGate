import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Cpu, Database, HardDrive, RefreshCw, Server, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE } from '../api/client';
import { StatusChip } from '../components/ui/Chip';

interface SystemInfo {
  app_version: string;
  demo_mode: boolean;
  db_backend: string;
  storage_backend: string;
  liboqs_version: string;
  enabled_kem: string[];
  enabled_sig: string[];
  policy_version: number;
  max_upload_bytes: number;
}

const CHECKED_HEADERS = [
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'content-security-policy',
  'permissions-policy',
];

export function SystemInfoPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const [headerResults, setHeaderResults] = useState<Array<{ name: string; value: string | null }> | null>(null);
  const [headerLoading, setHeaderLoading] = useState(false);
  const [maintLoading, setMaintLoading] = useState(false);
  const [maintResult, setMaintResult] = useState<{
    checked_at: string;
    expiring_keys_flagged: number;
    epochs_sealed: number;
    seals_renewed?: number;
    pending_audit_after: number;
  } | null>(null);

  const canAdmin = !!user && hasPermission('key.admin');

  const infoQ = useQuery({
    queryKey: ['admin-system-info'],
    queryFn: () => authFetch<SystemInfo>('/admin/system/info'),
    enabled: canAdmin,
  });

  const runHeaderCheck = async () => {
    setHeaderLoading(true);
    try {
      const res = await fetch(`${API_BASE}/public/health`);
      const rows = CHECKED_HEADERS.map((name) => ({ name, value: res.headers.get(name) }));
      setHeaderResults(rows);
    } finally {
      setHeaderLoading(false);
    }
  };

  const runMaintenance = async () => {
    setMaintLoading(true);
    try {
      const res = await authFetch<{
        checked_at: string;
        expiring_keys_flagged: number;
        epochs_sealed: number;
        seals_renewed?: number;
        pending_audit_after: number;
      }>('/admin/maintenance/run', { method: 'POST' });
      setMaintResult(res);
    } finally {
      setMaintLoading(false);
    }
  };

  if (!user) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        <Server className="mx-auto h-8 w-8 text-slate-400" />
        <h1 className="mt-2 text-lg font-bold text-slate-900">Sign in required</h1>
        <p className="mt-1 text-sm text-slate-600">Platform administrators can inspect runtime info here.</p>
        <Link
          to="/login"
          className="mt-4 inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
        >
          Go to sign in
        </Link>
      </div>
    );
  }

  if (!canAdmin) {
    return (
      <div className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-800">
        System Info (C10) requires platform administrator (<span className="font-mono">key.admin</span>) permission.
      </div>
    );
  }

  const info = infoQ.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">System Info &amp; Hardening (C10)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Live runtime backends, post-quantum library status, active algorithms, and HTTP security headers.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void infoQ.refetch()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {infoQ.isLoading && <div className="text-sm text-slate-500">Loading runtime configuration…</div>}
      {infoQ.error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800">
          {infoQ.error instanceof Error ? infoQ.error.message : 'Failed to load system info.'}
        </div>
      )}

      {info && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
                <Server className="h-4 w-4 text-indigo-500" />
                Platform Version
              </div>
              <div className="mt-2 font-mono text-xl font-bold text-slate-900">v{info.app_version}</div>
              <div className="mt-1">
                <StatusChip
                  tone={info.demo_mode ? 'amber' : 'green'}
                  label={info.demo_mode ? 'Demo Mode' : 'Standard Mode'}
                />
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
                <Cpu className="h-4 w-4 text-indigo-500" />
                PQC Library
              </div>
              <div className="mt-2 font-mono text-lg font-bold text-slate-900">{info.liboqs_version}</div>
              <div className="mt-1">
                <StatusChip
                  tone={info.liboqs_version === 'classical-only' ? 'amber' : 'green'}
                  label={info.liboqs_version === 'classical-only' ? 'Classical Fallback' : 'liboqs Active'}
                />
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
                <Database className="h-4 w-4 text-indigo-500" />
                Database Backend
              </div>
              <div className="mt-2 font-mono text-xl font-bold uppercase text-slate-900">{info.db_backend}</div>
              <div className="mt-1 text-xs text-slate-500">Active policy v{info.policy_version}</div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
                <HardDrive className="h-4 w-4 text-indigo-500" />
                Blob Storage
              </div>
              <div className="mt-2 font-mono text-xl font-bold uppercase text-slate-900">{info.storage_backend}</div>
              <div className="mt-1 text-xs text-slate-500">
                Upload cap: {(info.max_upload_bytes / (1024 * 1024)).toFixed(0)} MiB
              </div>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h2 className="text-sm font-bold text-slate-900">Enabled KEM Algorithms</h2>
              <div className="mt-3 flex flex-wrap gap-2">
                {info.enabled_kem.map((alg) => (
                  <span
                    key={alg}
                    className="rounded-md border border-indigo-200 bg-indigo-50 px-2.5 py-1 font-mono text-xs font-semibold text-indigo-700"
                  >
                    {alg}
                  </span>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h2 className="text-sm font-bold text-slate-900">Enabled Signature Algorithms</h2>
              <div className="mt-3 flex flex-wrap gap-2">
                {info.enabled_sig.map((alg) => (
                  <span
                    key={alg}
                    className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 font-mono text-xs font-semibold text-emerald-700"
                  >
                    {alg}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </>
      )}

      {/* HTTP Security Headers Check */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-900">Security Headers Check</h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Probes <span className="font-mono">/api/v1/public/health</span> and verifies hardening headers returned by
              the backend.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void runHeaderCheck()}
            disabled={headerLoading}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {headerLoading ? 'Checking…' : 'Check headers'}
          </button>
        </div>

        {headerResults && (
          <div className="mt-4 divide-y divide-slate-100 rounded-lg border border-slate-200">
            {headerResults.map((h) => (
              <div key={h.name} className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs">
                <div className="font-mono font-semibold text-slate-800">{h.name}</div>
                <div className="flex items-center gap-2">
                  {h.value ? (
                    <>
                      <span className="max-w-md truncate font-mono text-slate-600" title={h.value}>
                        {h.value}
                      </span>
                      <StatusChip tone="green" label="Present" />
                    </>
                  ) : (
                    <StatusChip tone="amber" label="Missing" />
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Maintenance & Auto-Sealing Worker */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-900">Maintenance &amp; Auto-Sealing Worker</h2>
            <p className="mt-0.5 text-xs text-slate-600">
              Scans active keys for expiry within 30 days, seals pending A9 audit epochs, and renews due A2 SLH-DSA
              archival seals.
            </p>
          </div>
          <button
            type="button"
            disabled={maintLoading}
            onClick={() => void runMaintenance()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${maintLoading ? 'animate-spin' : ''}`} />
            {maintLoading ? 'Running sweep…' : 'Run maintenance sweep'}
          </button>
        </div>
        {maintResult && (
          <div className="mt-3 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900">
            Checked at <span className="font-mono">{maintResult.checked_at}</span> · Flagged{' '}
            <strong>{maintResult.expiring_keys_flagged}</strong> expiring key(s) · Sealed{' '}
            <strong>{maintResult.epochs_sealed}</strong> epoch(s) · Renewed{' '}
            <strong>{maintResult.seals_renewed ?? 0}</strong> seal(s) · Pending audit entries:{' '}
            <strong>{maintResult.pending_audit_after}</strong>.
          </div>
        )}
      </div>
    </div>
  );
}
