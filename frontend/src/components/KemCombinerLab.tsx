import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { CheckCircle2, FlaskConical, Loader2, ShieldAlert, XCircle } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { apiFetch, type ProfileItem } from '../api/client';
import { StatusChip } from './ui/Chip';

interface CombinerSpec {
  id: string;
  label: string;
  production_safe: boolean;
  requires_c2pri: boolean;
  requires_two_components: boolean;
  kdf: string;
  transcript_binding: string;
  omits_pq_ct: boolean;
  summary: string;
  reference: string;
}

interface AttackResult {
  id: string;
  name: string;
  passed: boolean;
  detail: string;
}

interface SimRow {
  combiner_id: string;
  label: string;
  production_safe: boolean;
  kdf: string;
  omits_pq_ct: boolean;
  kdf_input_bytes: number;
  ct_bytes_omitted: number;
  iterations: number;
  total_us: number;
  avg_derive_us: number;
  attacks_passed: number;
  attacks_total: number;
  attacks: AttackResult[];
}

interface SimResponse {
  profile_id: number;
  profile_name: string;
  kem_algorithms: string[];
  total_kem_ct_bytes: number;
  total_kem_pk_bytes: number;
  iterations: number;
  results: SimRow[];
}

export function KemCombinerLab() {
  const { authFetch } = useAuth();
  const [profileId, setProfileId] = useState<number>(3);
  const [iterations, setIterations] = useState<number>(100);
  const [simErr, setSimErr] = useState<string | null>(null);

  const profilesQ = useQuery({
    queryKey: ['policy', 'profiles'],
    queryFn: () => apiFetch<ProfileItem[]>('/policy/profiles'),
  });

  const combinersQ = useQuery({
    queryKey: ['combiners'],
    queryFn: () => authFetch<{ default_combiner: string; items: CombinerSpec[] }>('/combiners'),
  });

  const simMutation = useMutation({
    mutationFn: () =>
      authFetch<SimResponse>('/combiners/simulate', {
        method: 'POST',
        body: JSON.stringify({ profile_id: profileId, iterations }),
      }),
    onSuccess: () => setSimErr(null),
    onError: (e: Error) => setSimErr(e.message),
  });

  const sim = simMutation.data;
  const enabledProfiles = (profilesQ.data ?? []).filter((p) => p.enabled);

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="flex items-center gap-2 text-base font-bold text-slate-900">
              <FlaskConical className="h-4 w-4 text-indigo-600" />
              Hybrid KEM Combiner Lab &amp; Attack Simulator (R1)
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Compare <strong>KitchenSink</strong>, <strong>QSF / X-Wing</strong> (C2PRI ciphertext omission),{' '}
              <strong>Dual-PRF</strong>, and the intentionally vulnerable <strong>LAB-NaiveXOR</strong> negative control
              against live <code className="rounded bg-slate-100 px-1">ATK-01..ATK-05</code> binding tests.
            </p>
          </div>
          <StatusChip tone="blue" label="ePrint 2024/039 · 2025/1397" />
        </div>

        <div className="mt-4 flex flex-wrap items-end gap-3">
          <div>
            <label className="block text-[11px] font-semibold text-slate-600">Profile</label>
            <select
              value={profileId}
              onChange={(e) => setProfileId(Number(e.target.value))}
              className="mt-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800"
            >
              {enabledProfiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.id}: {p.name} ({p.kem.join(' + ')})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] font-semibold text-slate-600">Iterations</label>
            <input
              type="number"
              min={10}
              max={1000}
              step={10}
              value={iterations}
              onChange={(e) => setIterations(Math.max(10, Math.min(1000, Number(e.target.value) || 100)))}
              className="mt-1 w-24 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono text-slate-800"
            />
          </div>
          <button
            type="button"
            disabled={simMutation.isPending}
            onClick={() => simMutation.mutate()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
          >
            {simMutation.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldAlert className="h-3.5 w-3.5" />}
            {simMutation.isPending ? 'Running Attacks…' : 'Run Attack & Benchmark Matrix'}
          </button>
        </div>

        {simErr && (
          <div className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{simErr}</div>
        )}
      </div>

      {/* Combiner catalog */}
      <div className="grid gap-3 md:grid-cols-2">
        {(combinersQ.data?.items ?? []).map((c) => (
          <div key={c.id} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
            <div className="flex items-center justify-between gap-2">
              <div className="font-mono text-xs font-bold text-slate-900">{c.id}</div>
              <StatusChip
                tone={c.production_safe ? 'green' : 'red'}
                label={c.production_safe ? 'Production-safe' : 'Lab-only'}
              />
            </div>
            <div className="mt-1 text-xs font-semibold text-slate-700">{c.label}</div>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-600">{c.summary}</p>
            <div className="mt-2 flex flex-wrap gap-2 text-[10px] text-slate-500">
              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono">KDF: {c.kdf}</span>
              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono">
                Binding: {c.transcript_binding}
              </span>
              {c.omits_pq_ct && (
                <span className="rounded bg-amber-50 px-1.5 py-0.5 font-mono text-amber-800">Omits PQ ct</span>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Simulation results */}
      {sim && (
        <div className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="mb-3 text-sm font-bold text-slate-900">
                KDF Input Bytes ({sim.profile_name})
              </h3>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={sim.results} margin={{ top: 8, right: 12, left: 4, bottom: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="combiner_id" tick={{ fontSize: 10 }} />
                    <YAxis tick={{ fontSize: 10 }} />
                    <Tooltip contentStyle={{ fontSize: 12, borderRadius: 8 }} />
                    <Bar dataKey="kdf_input_bytes" name="KDF Input (B)" fill="#4f46e5" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="mb-3 text-sm font-bold text-slate-900">
                Average Derivation Time (µs, {sim.iterations} runs)
              </h3>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={sim.results} margin={{ top: 8, right: 12, left: 4, bottom: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="combiner_id" tick={{ fontSize: 10 }} />
                    <YAxis tick={{ fontSize: 10 }} />
                    <Tooltip contentStyle={{ fontSize: 12, borderRadius: 8 }} />
                    <Bar dataKey="avg_derive_us" name="Avg (µs)" fill="#059669" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-2.5">Combiner</th>
                  <th className="px-3 py-2.5">Input (B)</th>
                  <th className="px-3 py-2.5">CT Omitted (B)</th>
                  <th className="px-3 py-2.5">Avg (µs)</th>
                  <th className="px-3 py-2.5">Attacks</th>
                  <th className="px-4 py-2.5">ATK-01 .. ATK-05</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {sim.results.map((r) => (
                  <tr key={r.combiner_id}>
                    <td className="px-4 py-2.5 font-mono font-semibold text-slate-900">
                      {r.combiner_id}
                      {!r.production_safe && (
                        <span className="ml-1.5 rounded bg-rose-100 px-1.5 py-0.5 text-[10px] text-rose-700">LAB</span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono">{r.kdf_input_bytes.toLocaleString()}</td>
                    <td className="px-3 py-2.5 font-mono text-amber-700">{r.ct_bytes_omitted.toLocaleString()}</td>
                    <td className="px-3 py-2.5 font-mono">{r.avg_derive_us}</td>
                    <td className="px-3 py-2.5 font-mono font-semibold">
                      {r.attacks_passed}/{r.attacks_total}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        {r.attacks.map((a) => (
                          <span
                            key={a.id}
                            title={`${a.name}: ${a.detail}`}
                            className={`inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                              a.passed ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'
                            }`}
                          >
                            {a.passed ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
                            {a.id}
                          </span>
                        ))}
                      </div>
                    </td>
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
