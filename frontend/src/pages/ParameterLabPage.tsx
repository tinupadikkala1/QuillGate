import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { BarChart3, Layers, Shield } from 'lucide-react';
import { apiFetch, type ProfileItem } from '../api/client';
import { KemCombinerLab } from '../components/KemCombinerLab';
import { PadmeLeakageLab } from '../components/PadmeLeakageLab';
import { ProfileChip, StatusChip } from '../components/ui/Chip';

const SIZE_PRESETS = [
  { label: '10 KB (Circular)', bytes: 10 * 1024 },
  { label: '100 KB (Transcript)', bytes: 100 * 1024 },
  { label: '1 MB (Medical Scan)', bytes: 1024 * 1024 },
  { label: '5 MB (Large Report)', bytes: 5 * 1024 * 1024 },
];

export function ParameterLabPage() {
  const [tab, setTab] = useState<'profiles' | 'combiners' | 'padme'>('profiles');
  const [docSize, setDocSize] = useState<number>(100 * 1024);

  const profilesQ = useQuery({
    queryKey: ['policy', 'profiles'],
    queryFn: () => apiFetch<ProfileItem[]>('/policy/profiles'),
  });

  const rows = useMemo(() => {
    const items = profilesQ.data ?? [];
    return items.map((p) => {
      const overheadPct = docSize > 0 ? (p.estimated_overhead_bytes / docSize) * 100 : 0;
      const totalBytes = docSize + p.estimated_overhead_bytes;
      return {
        ...p,
        overheadPct,
        totalBytes,
        overheadKB: Number((p.estimated_overhead_bytes / 1024).toFixed(2)),
      };
    });
  }, [profilesQ.data, docSize]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Parameter Lab (E2 / R1 / R3)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Compare cryptographic overhead, hybrid KEM combiners, and Padmé length-hiding privacy across profiles.
          </p>
        </div>
        <StatusChip tone="blue" label={`${rows.filter((r) => r.enabled).length} / ${rows.length} Enabled`} />
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
        <button
          type="button"
          onClick={() => setTab('profiles')}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
            tab === 'profiles' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
          }`}
        >
          Profiles &amp; Overhead (E2)
        </button>
        <button
          type="button"
          onClick={() => setTab('combiners')}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
            tab === 'combiners' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
          }`}
        >
          KEM Combiners &amp; Attacks (R1)
        </button>
        <button
          type="button"
          onClick={() => setTab('padme')}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
            tab === 'padme' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
          }`}
        >
          Metadata Leakage &amp; Padmé (R3)
        </button>
      </div>

      {tab === 'combiners' ? (
        <KemCombinerLab />
      ) : tab === 'padme' ? (
        <PadmeLeakageLab />
      ) : (
      <>
      {/* Document size selector */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-slate-900">Plaintext Document Size</h2>
            <p className="text-xs text-slate-500">
              Adjust to see how fixed KEM + signature overhead scales relative to file size.
            </p>
          </div>
          <div className="font-mono text-sm font-bold text-indigo-700">
            {(docSize / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} KB
          </div>
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          {SIZE_PRESETS.map((preset) => (
            <button
              key={preset.bytes}
              type="button"
              onClick={() => setDocSize(preset.bytes)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-semibold transition ${
                docSize === preset.bytes
                  ? 'border-indigo-300 bg-indigo-50 text-indigo-700'
                  : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
              }`}
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      {/* Chart */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-3 flex items-center gap-2 text-sm font-bold text-slate-900">
            <BarChart3 className="h-4 w-4 text-indigo-600" />
            Estimated Crypto Overhead (Bytes)
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rows} margin={{ top: 8, right: 12, left: 4, bottom: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} angle={-18} textAnchor="end" interval={0} />
                <YAxis tick={{ fontSize: 10 }} />
                <Tooltip
                  formatter={(v: number) => [`${v.toLocaleString()} B`, 'Overhead']}
                  contentStyle={{ fontSize: 12, borderRadius: 8 }}
                />
                <Bar dataKey="estimated_overhead_bytes" fill="#4f46e5" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-3 flex items-center gap-2 text-sm font-bold text-slate-900">
            <Shield className="h-4 w-4 text-emerald-600" />
            Security Rank by Profile
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rows} margin={{ top: 8, right: 12, left: 4, bottom: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} angle={-18} textAnchor="end" interval={0} />
                <YAxis tick={{ fontSize: 10 }} domain={[0, 100]} />
                <Tooltip contentStyle={{ fontSize: 12, borderRadius: 8 }} />
                <Bar dataKey="rank" fill="#059669" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Comparison Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="flex items-center gap-2 border-b border-slate-200 px-5 py-3.5 text-sm font-bold text-slate-900">
          <Layers className="h-4 w-4 text-indigo-600" />
          Profile Parameter Matrix
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Profile</th>
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">KEM</th>
                <th className="px-4 py-2.5">Signature</th>
                <th className="px-4 py-2.5">Rank</th>
                <th className="px-4 py-2.5">Overhead</th>
                <th className="px-4 py-2.5">Overhead %</th>
                <th className="px-4 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {profilesQ.isLoading && (
                <tr>
                  <td colSpan={8} className="px-4 py-6 text-center text-slate-500">
                    Loading profiles…
                  </td>
                </tr>
              )}
              {rows.map((p) => (
                <tr key={p.id} className="hover:bg-slate-50">
                  <td className="px-4 py-2.5">
                    <ProfileChip name={p.name} title={p.note ?? p.category} />
                  </td>
                  <td className="px-4 py-2.5 capitalize text-slate-600">{p.category}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-700">{p.kem.join(' + ')}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-700">{p.sig.join(' + ')}</td>
                  <td className="px-4 py-2.5 font-mono font-semibold text-slate-900">{p.rank}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-700">
                    {p.estimated_overhead_bytes.toLocaleString()} B
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600">
                    {p.overheadPct < 0.01 ? '<0.01%' : `${p.overheadPct.toFixed(2)}%`}
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusChip
                      tone={p.enabled ? 'green' : 'grey'}
                      label={p.enabled ? 'Available' : 'Unavailable'}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      </>
      )}
    </div>
  );
}
