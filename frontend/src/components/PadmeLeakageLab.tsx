import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { EyeOff, Loader2, Play } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from './ui/Chip';

interface SchemeRow {
  id: string;
  label: string;
  mi_millibits: number;
  bayes_accuracy_permille: number;
  unique_sizes: number;
  total_samples: number;
  avg_overhead_permille: number;
  max_overhead_permille: number;
}

interface EvalRes {
  seed: number;
  samples_per_type: number;
  total_samples: number;
  max_possible_mi_millibits: number;
  schemes: SchemeRow[];
}

export function PadmeLeakageLab() {
  const { authFetch } = useAuth();
  const [samplesPerType, setSamplesPerType] = useState(60);
  const [err, setErr] = useState<string | null>(null);

  const evalMut = useMutation({
    mutationFn: () =>
      authFetch<EvalRes>('/privacy/padme/evaluate', {
        method: 'POST',
        body: JSON.stringify({ samples_per_type: samplesPerType, seed: 42 }),
      }),
    onSuccess: () => setErr(null),
    onError: (e: Error) => setErr(e.message),
  });

  const data = evalMut.data;

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="flex items-center gap-2 text-base font-bold text-slate-900">
              <EyeOff className="h-4 w-4 text-indigo-600" />
              Padmé Length-Hiding &amp; Metadata Leakage Evaluator (R3)
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Quantifies how many bits of document-type identity leak from ciphertext lengths alone (Shannon Mutual
              Information <code>I(T; L)</code> and Bayes optimal accuracy) across Unpadded, Padmé, Fixed-64 KB, and
              Power-of-Two padding.
            </p>
          </div>
          <StatusChip tone="blue" label="PoPETs 2019 · ≤ 12% overhead" />
        </div>

        <div className="mt-4 flex flex-wrap items-end gap-3">
          <div>
            <label className="block text-[11px] font-semibold text-slate-600">Samples per doc type</label>
            <input
              type="number"
              min={10}
              max={500}
              value={samplesPerType}
              onChange={(e) => setSamplesPerType(Math.max(10, Math.min(500, Number(e.target.value) || 60)))}
              className="mt-1 w-28 rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
            />
          </div>
          <button
            type="button"
            disabled={evalMut.isPending}
            onClick={() => evalMut.mutate()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
          >
            {evalMut.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            Run Leakage Experiment
          </button>
        </div>
        {err && <div className="mt-3 text-xs text-rose-700">{err}</div>}
      </div>

      {data && (
        <div className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="mb-3 text-sm font-bold text-slate-900">
                Length Leakage: Mutual Information (millibits)
              </h3>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.schemes} margin={{ top: 8, right: 12, left: 4, bottom: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="label" tick={{ fontSize: 10 }} />
                    <YAxis tick={{ fontSize: 10 }} />
                    <Tooltip formatter={(v: number) => [`${(v / 1000).toFixed(3)} bits`, 'I(T; L)']} />
                    <Bar dataKey="mi_millibits" fill="#4f46e5" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="mb-3 text-sm font-bold text-slate-900">
                Storage Overhead (permille, max vs. avg)
              </h3>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.schemes} margin={{ top: 8, right: 12, left: 4, bottom: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="label" tick={{ fontSize: 10 }} />
                    <YAxis tick={{ fontSize: 10 }} />
                    <Tooltip formatter={(v: number) => [`${(v / 10).toFixed(1)}%`, 'Overhead']} />
                    <Bar dataKey="avg_overhead_permille" name="Avg" fill="#059669" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="max_overhead_permille" name="Max" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-2.5">Scheme</th>
                  <th className="px-3 py-2.5">I(T; L) bits</th>
                  <th className="px-3 py-2.5">Bayes Acc.</th>
                  <th className="px-3 py-2.5">Unique Sizes</th>
                  <th className="px-3 py-2.5">Avg Overhead</th>
                  <th className="px-3 py-2.5">Max Overhead</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.schemes.map((s) => (
                  <tr key={s.id} className={s.id === 'padme' ? 'bg-indigo-50/40 font-semibold' : ''}>
                    <td className="px-4 py-2.5">{s.label}</td>
                    <td className="px-3 py-2.5 font-mono">{(s.mi_millibits / 1000).toFixed(3)}</td>
                    <td className="px-3 py-2.5 font-mono">{(s.bayes_accuracy_permille / 10).toFixed(1)}%</td>
                    <td className="px-3 py-2.5 font-mono">
                      {s.unique_sizes} / {s.total_samples}
                    </td>
                    <td className="px-3 py-2.5 font-mono">{(s.avg_overhead_permille / 10).toFixed(1)}%</td>
                    <td className="px-3 py-2.5 font-mono">{(s.max_overhead_permille / 10).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
