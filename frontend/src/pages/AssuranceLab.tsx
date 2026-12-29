import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, RefreshCw } from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import { apiFetch, type DeploymentIndexResponse, type FuzzOperator } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { FormalVerificationPanel } from '../components/FormalVerificationPanel';
import { ProfileChip, StatusChip } from '../components/ui/Chip';

const PRESETS = ['balanced', 'standard', 'archival', 'bulk', 'cost_first'] as const;

interface FuzzRunSummary {
  id: string;
  started_at: string;
  status: string;
  total_cells: number;
  mutants_total: number;
  failures: number;
  compliance_permille: number;
  report_sha256_hex: string;
}

export function AssuranceLab() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const [labTab, setLabTab] = useState<'fuzz' | 'formal'>('fuzz');
  const [preset, setPreset] = useState<string>('balanced');
  const [fuzzErr, setFuzzErr] = useState<string | null>(null);
  const canFuzz = !!user && hasPermission('audit.view_all');

  const indexQuery = useQuery({
    queryKey: ['assurance', 'index', preset],
    queryFn: () => apiFetch<DeploymentIndexResponse>(`/assurance/index?preset=${preset}`),
  });

  const opsQuery = useQuery({
    queryKey: ['assurance', 'operators'],
    queryFn: () => apiFetch<FuzzOperator[]>('/assurance/fuzz/operators'),
  });

  const fuzzRunsQ = useQuery({
    queryKey: ['assurance', 'fuzz', 'runs'],
    queryFn: () => apiFetch<{ items: FuzzRunSummary[]; total: number }>('/assurance/fuzz/runs'),
  });

  const runFuzzMut = useMutation({
    mutationFn: () =>
      authFetch<FuzzRunSummary>('/assurance/fuzz/run', {
        method: 'POST',
        body: JSON.stringify({ scope: 'quick', seed: 20261228 }),
      }),
    onSuccess: () => {
      setFuzzErr(null);
      void qc.invalidateQueries({ queryKey: ['assurance', 'fuzz', 'runs'] });
    },
    onError: (e: Error) => setFuzzErr(e.message),
  });

  const latestFuzz = fuzzRunsQ.data?.items[0] ?? null;

  const chartData =
    indexQuery.data?.ranking.map((r) => ({
      name: r.profile_name,
      score: r.score,
      pareto: r.on_pareto,
    })) ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Assurance Lab (A11 / R4)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Multi-criteria Deployment Index, 22-operator adversarial fuzzer, and ProVerif symbolic protocol models.
          </p>
        </div>
        {labTab === 'fuzz' && (
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap gap-1.5 rounded-lg border border-slate-200 bg-white p-1">
            {PRESETS.map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setPreset(p)}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold capitalize transition ${
                  preset === p ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
                }`}
              >
                {p.replace('_', ' ')}
              </button>
            ))}
          </div>
          <button
            type="button"
            disabled={!canFuzz || runFuzzMut.isPending}
            onClick={() => runFuzzMut.mutate()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
          >
            {runFuzzMut.isPending ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {runFuzzMut.isPending ? 'Fuzzing…' : 'Run 22-Operator Fuzzer'}
          </button>
        </div>
        )}
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
        <button
          type="button"
          onClick={() => setLabTab('fuzz')}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
            labTab === 'fuzz' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
          }`}
        >
          Empirical Fuzzing &amp; Index (A11)
        </button>
        <button
          type="button"
          onClick={() => setLabTab('formal')}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
            labTab === 'formal' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
          }`}
        >
          Formal Verification &mdash; ProVerif (R4)
        </button>
      </div>

      {labTab === 'formal' ? (
        <FormalVerificationPanel />
      ) : (
      <>
      {fuzzErr && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs font-semibold text-rose-800">
          {fuzzErr}
        </div>
      )}

      {latestFuzz && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm text-xs">
          <div>
            <div className="font-bold text-slate-900">
              Latest Fuzzer Run — {latestFuzz.total_cells} cells · {latestFuzz.mutants_total} mutants
            </div>
            <div className="font-mono text-[11px] text-slate-500">
              report_sha256: {latestFuzz.report_sha256_hex?.slice(0, 24)}…
            </div>
          </div>
          <div className="flex items-center gap-2">
            <StatusChip tone={latestFuzz.failures === 0 ? 'green' : 'red'} label={`Failures: ${latestFuzz.failures}`} />
            <StatusChip
              tone={latestFuzz.compliance_permille === 1000 ? 'green' : 'amber'}
              label={`Compliance: ${(latestFuzz.compliance_permille / 10).toFixed(1)}%`}
            />
          </div>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">Deployment Index Scores (0–1000)</h2>
          <p className="text-xs text-slate-500">
            Preset: <span className="font-semibold capitalize">{preset.replace('_', ' ')}</span> · Source:{' '}
            {indexQuery.data?.source ?? 'loading'}
          </p>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} layout="vertical" margin={{ left: 20, right: 20 }}>
                <XAxis type="number" domain={[0, 1000]} fontSize={11} />
                <YAxis type="category" dataKey="name" width={100} fontSize={11} />
                <Tooltip />
                <Bar dataKey="score" radius={[0, 6, 6, 0]}>
                  {chartData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.pareto ? '#4f46e5' : '#94a3b8'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          {indexQuery.data?.notes[0] && (
            <p className="mt-3 text-xs text-slate-600">{indexQuery.data.notes[0]}</p>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">Ranked Profiles</h2>
          <div className="mt-3 space-y-2.5">
            {indexQuery.data?.ranking.map((r) => (
              <div
                key={r.profile_id}
                className="flex items-center justify-between rounded-lg border border-slate-100 bg-slate-50/70 px-3.5 py-2.5"
              >
                <div className="flex items-center gap-3">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-slate-900 text-xs font-bold text-white">
                    {r.rank}
                  </span>
                  <ProfileChip name={r.profile_name} />
                  {r.on_pareto && <StatusChip tone="blue" label="Pareto" />}
                </div>
                <div className="font-mono text-sm font-bold text-slate-900">{r.score}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-5 py-4">
          <h2 className="text-base font-semibold text-slate-900">Adversarial Mutation Operators (FZ-01 … FZ-22)</h2>
          <p className="text-xs text-slate-500">
            Systematic sandbox attacks — “all rejected” verifies these mutants, never proving absence of flaws.
          </p>
        </div>
        <div className="grid gap-2.5 p-5 md:grid-cols-2">
          {opsQuery.data?.map((op) => (
            <div key={op.id} className="rounded-lg border border-slate-200 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold text-indigo-700">
                  {op.id} · <span className="text-slate-500 uppercase">{op.layer}</span>
                </span>
                <StatusChip
                  tone={op.expect === 'warn' ? 'amber' : 'green'}
                  label={op.expect === 'warn' ? 'Expect Warn' : 'Expect Reject'}
                />
              </div>
              <p className="mt-1 text-xs font-medium text-slate-800">{op.title}</p>
            </div>
          ))}
        </div>
      </section>
      </>
      )}
    </div>
  );
}
