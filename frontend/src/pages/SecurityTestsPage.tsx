import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { apiFetch } from '../api/client';
import { StatusChip } from '../components/ui/Chip';

interface SecCase {
  test_id: string;
  feature: string;
  name: string;
  expected: string;
  actual: string;
  verdict: 'PASS' | 'FAIL';
}

interface SecRun {
  id: string;
  started_at: string;
  finished_at: string | null;
  total: number;
  passed: number;
  failed: number;
  report: SecCase[];
}

export function SecurityTestsPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const canRun = !!user && hasPermission('audit.view_all');

  const runsQ = useQuery({
    queryKey: ['security', 'runs'],
    queryFn: () => apiFetch<{ items: SecRun[]; total: number }>('/security/runs'),
  });

  const runMut = useMutation({
    mutationFn: () => authFetch<SecRun>('/security/run', { method: 'POST' }),
    onSuccess: (res) => {
      setErr(null);
      setSelectedId(res.id);
      void qc.invalidateQueries({ queryKey: ['security', 'runs'] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const activeRun =
    runsQ.data?.items.find((r) => r.id === selectedId) ?? runsQ.data?.items[0] ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Security Self-Tests (C12)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Execute deterministic negative and tamper tests against canonical decoding (<span className="font-mono">AD-28</span>),
            AEAD chunks, signatures, and Merkle trees.
          </p>
        </div>
        <button
          type="button"
          disabled={!canRun || runMut.isPending}
          onClick={() => runMut.mutate()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
        >
          {runMut.isPending ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
          {runMut.isPending ? 'Running suite…' : 'Run 12 security tests'}
        </button>
      </div>

      {!canRun && (
        <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600">
          Sign in as a platform admin or auditor (<span className="font-mono">audit.view_all</span>) to execute the
          security self-test suite.
        </div>
      )}

      {err && <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800">{err}</div>}

      {activeRun && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 text-sm font-semibold ${
            activeRun.failed === 0
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          <div className="flex items-center gap-2">
            {activeRun.failed === 0 ? (
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-rose-600" />
            )}
            <span>
              Run {activeRun.started_at.replace('T', ' ').slice(0, 19)}Z — {activeRun.passed} / {activeRun.total} passed
            </span>
          </div>
          <StatusChip
            tone={activeRun.failed === 0 ? 'green' : 'red'}
            label={activeRun.failed === 0 ? 'ALL PASS' : `${activeRun.failed} FAILED`}
          />
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-5 py-3.5 text-sm font-bold text-slate-900">
          Test Results Matrix
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">ID</th>
                <th className="px-4 py-2.5">Feature</th>
                <th className="px-4 py-2.5">Test Case</th>
                <th className="px-4 py-2.5">Expected</th>
                <th className="px-4 py-2.5">Actual</th>
                <th className="px-4 py-2.5">Verdict</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {!activeRun && (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    No security test runs yet. Click <strong>Run 12 security tests</strong> to begin.
                  </td>
                </tr>
              )}
              {activeRun?.report.map((c) => (
                <tr key={c.test_id} className="hover:bg-slate-50">
                  <td className="px-4 py-2.5 font-mono font-bold text-slate-900">{c.test_id}</td>
                  <td className="px-4 py-2.5 font-mono text-indigo-700">{c.feature}</td>
                  <td className="px-4 py-2.5 text-slate-700">{c.name}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-500">{c.expected}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-700">{c.actual}</td>
                  <td className="px-4 py-2.5">
                    <StatusChip tone={c.verdict === 'PASS' ? 'green' : 'red'} label={c.verdict} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
