import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Download, Loader2, Play, ScanSearch, TrendingDown } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from './ui/Chip';

interface StochasticRes {
  preset: string;
  document_count: number;
  ewe_high_permille: number;
  ewe_low_permille: number;
  cvar95_permille: number;
  band_high: string;
  band_low: string;
  high_risk_count: number;
  cdf_curve: Array<{ year: number; prob_permille: number }>;
}

interface OptimizeRes {
  preset: string;
  plan: {
    solver: string;
    budget_mode: string;
    budget_value: number;
    budget_used: number;
    target_profile_id: number;
    target_profile_name: string;
    eligible_count: number;
    selected_count: number;
    selected_ids: string[];
    risk_reduction: number;
    ewe_before_permille: number;
    ewe_after_permille: number;
  };
  pareto_frontier: Array<{ budget: number; ewe_after_permille: number; docs_migrated: number }>;
}

interface ScanRes {
  filename: string;
  finding_count: number;
  risk_counts: Record<string, number>;
  findings: Array<{
    line: number;
    algorithm: string;
    risk: string;
    replacement: string;
    hndl_priority: string;
    excerpt: string;
  }>;
}

export function StochasticRiskPanel() {
  const { authFetch } = useAuth();
  const [preset, setPreset] = useState<'optimistic' | 'baseline' | 'pessimistic'>('baseline');
  const [budgetMode, setBudgetMode] = useState<'docs' | 'bytes' | 'cpu_ms'>('docs');
  const [budgetValue, setBudgetValue] = useState<number>(5);
  const [targetProfileId, setTargetProfileId] = useState<number>(3);
  const [scanResult, setScanResult] = useState<ScanRes | null>(null);
  const [execMsg, setExecMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const stochQ = useQuery({
    queryKey: ['risk-stochastic', preset],
    queryFn: () =>
      authFetch<StochasticRes>('/risk/stochastic', {
        method: 'POST',
        body: JSON.stringify({ preset }),
      }),
  });

  const optMut = useMutation({
    mutationFn: () =>
      authFetch<OptimizeRes>('/risk/optimize-migration', {
        method: 'POST',
        body: JSON.stringify({
          preset,
          budget_mode: budgetMode,
          budget_value: budgetValue,
          target_profile_id: targetProfileId,
        }),
      }),
    onSuccess: () => {
      setErr(null);
      setExecMsg(null);
    },
    onError: (e: Error) => setErr(e.message),
  });

  const execMut = useMutation({
    mutationFn: async (docIds: string[]) =>
      authFetch<{ migrated_count?: number; status?: string }>('/migrations/rewrap', {
        method: 'POST',
        body: JSON.stringify({ document_ids: docIds, target_profile_id: targetProfileId }),
      }),
    onSuccess: (res) => {
      setExecMsg(`Migration executed via A4 (${res.migrated_count ?? 0} migrated, status=${res.status ?? 'ok'}).`);
      setErr(null);
    },
    onError: (e: Error) => setErr(e.message),
  });

  const downloadCbom = async () => {
    try {
      const res = await authFetch<{ sha256_hex: string; cbom: Record<string, unknown> }>(
        `/risk/cbom/cyclonedx?preset=${preset}`
      );
      const blob = new Blob([JSON.stringify(res.cbom, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `quillgate-cbom-cyclonedx-1.6-${preset}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setErr(null);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'CBOM export failed');
    }
  };

  const handleScanFile = async (f: File | null) => {
    if (!f) return;
    try {
      const fd = new FormData();
      fd.append('file', f);
      const res = await authFetch<ScanRes>('/risk/scan-snippet', { method: 'POST', body: fd });
      setScanResult(res);
      setErr(null);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Scan failed');
    }
  };

  const s = stochQ.data;
  const plan = optMut.data?.plan;
  const frontier = optMut.data?.pareto_frontier ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-slate-900">
            Stochastic Mosca Engine &amp; CycloneDX 1.6 CBOM (R2)
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            Replaces scalar <code>Z=10</code> with configurable CRQC arrival CDFs (fixed-point integer{' '}
            <code>permille</code>), DP knapsack migration scheduling, and CycloneDX 1.6 export.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {(['optimistic', 'baseline', 'pessimistic'] as const).map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => setPreset(p)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-semibold capitalize transition ${
                preset === p
                  ? 'border-indigo-600 bg-indigo-600 text-white'
                  : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
              }`}
            >
              {p}
            </button>
          ))}
          <button
            type="button"
            onClick={downloadCbom}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50"
          >
            <Download className="h-3.5 w-3.5" />
            CycloneDX 1.6 CBOM
          </button>
        </div>
      </div>

      {err && <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{err}</div>}
      {execMsg && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">{execMsg}</div>
      )}

      {s && (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="text-[11px] font-semibold uppercase text-slate-500">EWE High (Origin)</div>
              <div className="mt-1 flex items-center gap-2">
                <span className="font-mono text-2xl font-bold text-slate-900">{(s.ewe_high_permille / 10).toFixed(1)}%</span>
                <StatusChip tone={s.ewe_high_permille >= 400 ? 'red' : 'amber'} label={s.band_high} />
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="text-[11px] font-semibold uppercase text-slate-500">EWE Low (Current)</div>
              <div className="mt-1 flex items-center gap-2">
                <span className="font-mono text-2xl font-bold text-slate-900">{(s.ewe_low_permille / 10).toFixed(1)}%</span>
                <StatusChip tone={s.ewe_low_permille >= 400 ? 'red' : 'green'} label={s.band_low} />
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="text-[11px] font-semibold uppercase text-slate-500">CVaR-95 Tail Risk</div>
              <div className="mt-1 font-mono text-2xl font-bold text-indigo-700">{(s.cvar95_permille / 10).toFixed(1)}%</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="text-[11px] font-semibold uppercase text-slate-500">Docs with P &ge; 50%</div>
              <div className="mt-1 font-mono text-2xl font-bold text-slate-900">
                {s.high_risk_count} / {s.document_count}
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="mb-3 text-sm font-bold text-slate-900">
              Assumed CRQC Arrival CDF &mdash; <span className="capitalize">{preset}</span> (permille)
            </h3>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={s.cdf_curve} margin={{ top: 8, right: 12, left: 0, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="year" tick={{ fontSize: 10 }} unit="y" />
                  <YAxis tick={{ fontSize: 10 }} domain={[0, 1000]} />
                  <Tooltip formatter={(v: number) => [`${(v / 10).toFixed(1)}%`, 'P(CRQC ≤ t)']} />
                  <Area type="monotone" dataKey="prob_permille" stroke="#4f46e5" fill="#e0e7ff" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </>
      )}

      {/* Knapsack Migration Optimizer */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <TrendingDown className="h-4 w-4 text-emerald-600" />
            Budget-Constrained Knapsack Migration Optimizer
          </h3>
          {plan && <StatusChip tone="blue" label={`Solver: ${plan.solver}`} />}
        </div>

        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label className="block text-[11px] font-semibold text-slate-600">Budget Mode</label>
            <select
              value={budgetMode}
              onChange={(e) => setBudgetMode(e.target.value as 'docs' | 'bytes' | 'cpu_ms')}
              className="mt-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs"
            >
              <option value="docs">Max Documents</option>
              <option value="bytes">Max Size (KB)</option>
              <option value="cpu_ms">Max Est. CPU (ms)</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold text-slate-600">Budget Value</label>
            <input
              type="number"
              min={0}
              max={100000}
              value={budgetValue}
              onChange={(e) => setBudgetValue(Math.max(0, Number(e.target.value) || 0))}
              className="mt-1 w-28 rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
            />
          </div>
          <div>
            <label className="block text-[11px] font-semibold text-slate-600">Target PQ Profile</label>
            <select
              value={targetProfileId}
              onChange={(e) => setTargetProfileId(Number(e.target.value))}
              className="mt-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs"
            >
              <option value={3}>3: HYBRID</option>
              <option value={5}>5: CROSS_DUAL</option>
              <option value={7}>7: LATTICE_L5</option>
              <option value={2}>2: LATTICE</option>
            </select>
          </div>
          <button
            type="button"
            disabled={optMut.isPending}
            onClick={() => optMut.mutate()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-60"
          >
            {optMut.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            Compute Optimal Plan
          </button>
          {plan && plan.selected_ids.length > 0 && (
            <button
              type="button"
              disabled={execMut.isPending}
              onClick={() => execMut.mutate(plan.selected_ids)}
              className="rounded-lg border border-indigo-300 bg-indigo-50 px-3.5 py-1.5 text-xs font-semibold text-indigo-700 hover:bg-indigo-100 disabled:opacity-60"
            >
              Execute Plan via A4 ({plan.selected_count} docs)
            </button>
          )}
        </div>

        {plan && (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-lg bg-slate-50 p-4 text-xs space-y-1.5">
              <div>
                Eligible legacy docs: <strong className="font-mono">{plan.eligible_count}</strong> · Selected:{' '}
                <strong className="font-mono">{plan.selected_count}</strong>
              </div>
              <div>
                Budget used: <strong className="font-mono">{plan.budget_used}</strong> / {plan.budget_value} ({plan.budget_mode})
              </div>
              <div>
                EWE: <strong className="font-mono">{(plan.ewe_before_permille / 10).toFixed(1)}%</strong> &rarr;{' '}
                <strong className="font-mono text-emerald-700">{(plan.ewe_after_permille / 10).toFixed(1)}%</strong>
              </div>
            </div>
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={frontier} margin={{ top: 8, right: 12, left: 0, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="budget" tick={{ fontSize: 10 }} />
                  <YAxis tick={{ fontSize: 10 }} domain={[0, 1000]} />
                  <Tooltip formatter={(v: number) => [`${(v / 10).toFixed(1)}%`, 'EWE After']} />
                  <Line type="monotone" dataKey="ewe_after_permille" stroke="#059669" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </div>

      {/* Quick Code PQC Scanner */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <ScanSearch className="h-4 w-4 text-indigo-600" />
            Quick Code PQC Readiness Scanner (≤ 1 MB)
          </h3>
          <input
            type="file"
            accept=".py,.js,.ts,.tsx,.jsx,.toml,.yaml,.yml,.json,.conf,.env"
            onChange={(e) => handleScanFile(e.target.files?.[0] ?? null)}
            className="text-xs text-slate-600"
          />
        </div>
        {scanResult && (
          <div className="space-y-2">
            <div className="text-xs text-slate-700">
              Scanned <code>{scanResult.filename}</code> &mdash; <strong>{scanResult.finding_count}</strong> quantum-vulnerable reference(s) found.
            </div>
            {scanResult.findings.length > 0 && (
              <div className="max-h-52 overflow-auto rounded-lg border border-slate-200">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-slate-50 text-slate-500">
                    <tr>
                      <th className="px-3 py-1.5">Line</th>
                      <th className="px-3 py-1.5">Alg</th>
                      <th className="px-3 py-1.5">Risk</th>
                      <th className="px-3 py-1.5">Replacement</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {scanResult.findings.map((f, idx) => (
                      <tr key={`${f.line}-${f.algorithm}-${idx}`}>
                        <td className="px-3 py-1.5 font-mono">{f.line}</td>
                        <td className="px-3 py-1.5 font-mono font-semibold">{f.algorithm}</td>
                        <td className="px-3 py-1.5">{f.risk}</td>
                        <td className="px-3 py-1.5 font-mono text-emerald-700">{f.replacement}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
