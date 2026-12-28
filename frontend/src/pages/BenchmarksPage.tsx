import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, Play, RefreshCw } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { apiFetch } from '../api/client';
import { ProfileChip, StatusChip } from '../components/ui/Chip';

interface BenchResult {
  id: string;
  profile_id: number;
  profile_name: string;
  category: string;
  metric: string;
  unit: string;
  n: number;
  min_v: number;
  median_v: number;
  mean_v: number;
  p95_v: number;
  max_v: number;
  stdev_v: number;
}

interface BenchRun {
  id: string;
  started_at: string;
  finished_at: string | null;
  status: string;
  system: { python: string; platform: string; cpu_count: number; liboqs_version: string };
  settings: { iterations: number; warmup: number; profile_ids: number[] };
  results?: BenchResult[];
}

export function BenchmarksPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const [iterations, setIterations] = useState(5);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const canRun = !!user && hasPermission('audit.view_all');

  const runsQ = useQuery({
    queryKey: ['benchmarks', 'runs'],
    queryFn: () => apiFetch<{ items: BenchRun[]; total: number }>('/benchmarks/runs'),
  });

  const activeId = selectedRunId ?? runsQ.data?.items[0]?.id ?? null;

  const detailQ = useQuery({
    queryKey: ['benchmarks', 'run', activeId],
    queryFn: () => apiFetch<BenchRun>(`/benchmarks/runs/${activeId}`),
    enabled: !!activeId,
  });

  const runMut = useMutation({
    mutationFn: () =>
      authFetch<BenchRun>('/benchmarks/run', {
        method: 'POST',
        body: JSON.stringify({ iterations, warmup: 1 }),
      }),
    onSuccess: (res) => {
      setErr(null);
      setSelectedRunId(res.id);
      void qc.invalidateQueries({ queryKey: ['benchmarks', 'runs'] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const results = detailQ.data?.results ?? [];

  // Group primitive timings per profile for chart
  const chartData = Array.from(new Set(results.map((r) => r.profile_name))).map((pname) => {
    const byMetric = Object.fromEntries(
      results.filter((r) => r.profile_name === pname && r.unit === 'ms').map((r) => [r.metric, r.median_v])
    );
    return {
      profile: pname,
      kem_encaps: byMetric.kem_encaps ?? 0,
      kem_decaps: byMetric.kem_decaps ?? 0,
      sign: byMetric.sign ?? 0,
      verify: byMetric.verify ?? 0,
    };
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Crypto Benchmarks (C11)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Measure real KEM encapsulation/decapsulation, signature sign/verify latency, and wire overhead across
            enabled profiles.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={iterations}
            onChange={(e) => setIterations(Number(e.target.value))}
            aria-label="Benchmark iterations"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs font-medium text-slate-700"
          >
            <option value={3}>3 iterations</option>
            <option value={5}>5 iterations</option>
            <option value={10}>10 iterations</option>
            <option value={20}>20 iterations</option>
          </select>
          <button
            type="button"
            disabled={!canRun || runMut.isPending}
            onClick={() => runMut.mutate()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            {runMut.isPending ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {runMut.isPending ? 'Running…' : 'Run benchmark'}
          </button>
        </div>
      </div>

      {!canRun && (
        <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600">
          Sign in as a platform admin or auditor (<span className="font-mono">audit.view_all</span>) to trigger a new
          benchmark run. Past runs are viewable below.
        </div>
      )}

      {err && <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800">{err}</div>}

      {/* Run selector */}
      {(runsQ.data?.items.length ?? 0) > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-slate-500">Runs:</span>
          {runsQ.data?.items.map((r) => (
            <button
              key={r.id}
              type="button"
              onClick={() => setSelectedRunId(r.id)}
              className={`rounded-lg border px-2.5 py-1 text-xs font-mono ${
                r.id === activeId
                  ? 'border-indigo-300 bg-indigo-50 font-semibold text-indigo-700'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
              }`}
            >
              {r.started_at.slice(11, 19)}Z · {r.settings.iterations}x
            </button>
          ))}
        </div>
      )}

      {chartData.length > 0 && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Activity className="h-4 w-4 text-indigo-600" />
              Median Primitive Latency (ms)
            </div>
            {detailQ.data && (
              <StatusChip tone="green" label={`liboqs: ${detailQ.data.system.liboqs_version}`} />
            )}
          </div>
          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 8, right: 16, left: 4, bottom: 12 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="profile" tick={{ fontSize: 11 }} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip formatter={(v: number) => `${v.toFixed(3)} ms`} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="kem_encaps" name="KEM Encaps" fill="#4f46e5" radius={[3, 3, 0, 0]} />
                <Bar dataKey="kem_decaps" name="KEM Decaps" fill="#818cf8" radius={[3, 3, 0, 0]} />
                <Bar dataKey="sign" name="Sign" fill="#059669" radius={[3, 3, 0, 0]} />
                <Bar dataKey="verify" name="Verify" fill="#34d399" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Detailed metrics table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-5 py-3.5 text-sm font-bold text-slate-900">
          Benchmark Measurements
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Profile</th>
                <th className="px-4 py-2.5">Metric</th>
                <th className="px-4 py-2.5">Unit</th>
                <th className="px-4 py-2.5">n</th>
                <th className="px-4 py-2.5">Min</th>
                <th className="px-4 py-2.5">Median</th>
                <th className="px-4 py-2.5">P95</th>
                <th className="px-4 py-2.5">Max</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {results.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    No benchmark runs recorded yet. Click <strong>Run benchmark</strong> to collect live timings.
                  </td>
                </tr>
              )}
              {results.map((r) => (
                <tr key={r.id} className="hover:bg-slate-50">
                  <td className="px-4 py-2.5">
                    <ProfileChip name={r.profile_name} />
                  </td>
                  <td className="px-4 py-2.5 font-mono font-medium text-slate-800">{r.metric}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-500">{r.unit}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600">{r.n}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600">{r.min_v.toFixed(3)}</td>
                  <td className="px-4 py-2.5 font-mono font-semibold text-indigo-700">{r.median_v.toFixed(3)}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600">{r.p95_v.toFixed(3)}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600">{r.max_v.toFixed(3)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
