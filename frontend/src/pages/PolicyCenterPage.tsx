import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, History, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { apiFetch, type ProfileItem } from '../api/client';
import { ProfileChip, StatusChip } from '../components/ui/Chip';

interface PolicyRecord {
  version: number;
  effective_from: string;
  created_by_user_id: string | null;
  allowed_profile_ids: number[];
  allowed_profiles: string[];
  default_profile_id: number;
  default_profile_name: string;
  min_rank: number;
  emergency_mode: boolean;
  lowered_min_rank: boolean;
  reason: string;
  signing_key_id: string;
  signature_valid: boolean;
  enabled_profile_ids?: number[];
  emergency_ready?: boolean;
}

export function PolicyCenterPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const canManage = !!user && hasPermission('policy.manage');

  const currentQ = useQuery({
    queryKey: ['policy', 'current'],
    queryFn: () => apiFetch<PolicyRecord>('/policy/current'),
  });

  const historyQ = useQuery({
    queryKey: ['policy', 'history'],
    queryFn: () => apiFetch<{ items: PolicyRecord[]; total: number }>('/policy/history'),
  });

  const profilesQ = useQuery({
    queryKey: ['policy', 'profiles'],
    queryFn: () => apiFetch<ProfileItem[]>('/policy/profiles'),
  });

  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [defaultId, setDefaultId] = useState<number>(1);
  const [minRank, setMinRank] = useState<number>(0);
  const [reason, setReason] = useState('');
  const [confirmText, setConfirmText] = useState('');
  const [emergencyConfirm, setEmergencyConfirm] = useState('');
  const [banner, setBanner] = useState<{ tone: 'green' | 'red'; text: string } | null>(null);

  const cur = currentQ.data;
  const profiles = profilesQ.data ?? [];
  const enabledIds = new Set(cur?.enabled_profile_ids ?? profiles.filter((p) => p.enabled).map((p) => p.id));
  const lowering = !!cur && minRank < cur.min_rank;

  const effectiveSelected = selectedIds.length > 0 ? selectedIds : cur?.allowed_profile_ids ?? [1];

  const toggleProfile = (pid: number) => {
    const base = new Set(effectiveSelected);
    if (base.has(pid)) {
      if (base.size > 1) base.delete(pid);
    } else {
      base.add(pid);
    }
    const next = Array.from(base).sort((a, b) => a - b);
    setSelectedIds(next);
    if (!next.includes(defaultId)) {
      setDefaultId(next[0]);
    }
  };

  const createMut = useMutation({
    mutationFn: () =>
      authFetch<PolicyRecord>('/policy', {
        method: 'POST',
        body: JSON.stringify({
          allowed_profile_ids: effectiveSelected,
          default_profile_id: effectiveSelected.includes(defaultId) ? defaultId : effectiveSelected[0],
          min_rank: minRank,
          emergency_mode: false,
          allow_lowering: lowering,
          confirm_text: lowering ? confirmText : null,
          reason: reason.trim(),
        }),
      }),
    onSuccess: (res) => {
      setBanner({ tone: 'green', text: `Published signed policy v${res.version}.` });
      setReason('');
      setConfirmText('');
      void qc.invalidateQueries({ queryKey: ['policy'] });
    },
    onError: (err: Error) => {
      setBanner({ tone: 'red', text: err.message });
    },
  });

  const emergencyMut = useMutation({
    mutationFn: () =>
      authFetch<PolicyRecord>('/policy/emergency/activate', {
        method: 'POST',
        body: JSON.stringify({
          confirm_text: emergencyConfirm,
          reason: 'Activated lattice emergency mode from Policy Center.',
        }),
      }),
    onSuccess: (res) => {
      setBanner({ tone: 'green', text: `Emergency mode activated in policy v${res.version}.` });
      setEmergencyConfirm('');
      void qc.invalidateQueries({ queryKey: ['policy'] });
    },
    onError: (err: Error) => {
      setBanner({ tone: 'red', text: err.message });
    },
  });

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setBanner(null);
    createMut.mutate();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Crypto Policy Center (A1)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Versioned, platform-signed policies controlling allowed profiles, minimum security rank, and lattice
            emergency fallback.
          </p>
        </div>
        {cur && (
          <StatusChip
            tone={cur.emergency_mode ? 'red' : cur.signature_valid ? 'green' : 'amber'}
            label={cur.emergency_mode ? `v${cur.version} · EMERGENCY` : `v${cur.version} · Active`}
          />
        )}
      </div>

      {banner && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs font-semibold ${
            banner.tone === 'green'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          {banner.text}
        </div>
      )}

      {/* Active Policy Card */}
      {cur && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-bold uppercase tracking-wide text-slate-500">In-Force Policy</div>
              <div className="mt-1 text-xl font-bold text-slate-900">Policy v{cur.version}</div>
            </div>
            <StatusChip
              tone={cur.signature_valid ? 'green' : 'red'}
              label={cur.signature_valid ? 'Signature Valid' : 'Signature Invalid'}
            />
          </div>
          <div className="mt-4 grid gap-4 sm:grid-cols-3 text-xs">
            <div className="rounded-lg bg-slate-50 p-3">
              <div className="font-semibold text-slate-500">Allowed Profiles</div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {cur.allowed_profiles.map((name) => (
                  <ProfileChip key={name} name={name} />
                ))}
              </div>
            </div>
            <div className="rounded-lg bg-slate-50 p-3">
              <div className="font-semibold text-slate-500">Default Profile</div>
              <div className="mt-2">
                <ProfileChip name={cur.default_profile_name} />
              </div>
            </div>
            <div className="rounded-lg bg-slate-50 p-3">
              <div className="font-semibold text-slate-500">Minimum Rank</div>
              <div className="mt-1 font-mono text-lg font-bold text-slate-900">{cur.min_rank}</div>
              <div className="text-[11px] text-slate-500">{cur.reason}</div>
            </div>
          </div>
        </div>
      )}

      {/* Manage Policy & Emergency Mode */}
      {canManage ? (
        <div className="grid gap-5 lg:grid-cols-3">
          <form onSubmit={onSubmit} className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <ShieldCheck className="h-4 w-4 text-indigo-600" />
              Publish New Policy Version
            </div>

            <div>
              <div className="text-xs font-semibold text-slate-700">Allowed Enabled Profiles</div>
              <div className="mt-2 flex flex-wrap gap-2">
                {profiles.map((p) => {
                  const enabled = enabledIds.has(p.id);
                  const checked = effectiveSelected.includes(p.id);
                  return (
                    <label
                      key={p.id}
                      className={`inline-flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-1.5 text-xs ${
                        !enabled
                          ? 'cursor-not-allowed border-slate-200 bg-slate-100 text-slate-400'
                          : checked
                          ? 'border-indigo-300 bg-indigo-50 text-indigo-800'
                          : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                      }`}
                    >
                      <input
                        type="checkbox"
                        disabled={!enabled}
                        checked={checked}
                        onChange={() => toggleProfile(p.id)}
                      />
                      <span className="font-semibold">{p.name}</span>
                      <span className="font-mono text-[10px]">r={p.rank}</span>
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="block text-xs font-semibold text-slate-700" htmlFor="default-profile">
                  Default Profile
                </label>
                <select
                  id="default-profile"
                  value={effectiveSelected.includes(defaultId) ? defaultId : effectiveSelected[0]}
                  onChange={(e) => setDefaultId(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-xs text-slate-800"
                >
                  {effectiveSelected.map((pid) => {
                    const p = profiles.find((x) => x.id === pid);
                    return (
                      <option key={pid} value={pid}>
                        {p ? p.name : `Profile ${pid}`}
                      </option>
                    );
                  })}
                </select>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700" htmlFor="min-rank">
                  Minimum Rank (0–100)
                </label>
                <input
                  id="min-rank"
                  type="number"
                  min={0}
                  max={100}
                  value={minRank}
                  onChange={(e) => setMinRank(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-xs text-slate-800"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700" htmlFor="policy-reason">
                Reason for change
              </label>
              <input
                id="policy-reason"
                type="text"
                required
                minLength={3}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="e.g., Annual crypto agility review"
                className="mt-1 w-full rounded-lg border border-slate-200 px-3 py-2 text-xs text-slate-800"
              />
            </div>

            {lowering && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900">
                <div className="flex items-center gap-1.5 font-semibold">
                  <AlertTriangle className="h-4 w-4" />
                  Lowering minimum rank requires explicit confirmation
                </div>
                <p className="mt-1 text-[11px]">
                  Type <span className="font-mono font-bold">LOWER MINIMUM PROFILE</span> to proceed.
                </p>
                <input
                  type="text"
                  value={confirmText}
                  onChange={(e) => setConfirmText(e.target.value)}
                  placeholder="LOWER MINIMUM PROFILE"
                  className="mt-2 w-full rounded border border-amber-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={createMut.isPending || !reason.trim()}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {createMut.isPending ? 'Signing…' : `Sign & publish v${(cur?.version ?? 0) + 1}`}
            </button>
          </form>

          {/* Emergency mode panel */}
          <div className="space-y-3 rounded-xl border border-rose-200 bg-rose-50/70 p-5 shadow-sm">
            <div className="flex items-center gap-2 text-sm font-bold text-rose-900">
              <ShieldAlert className="h-4 w-4 text-rose-600" />
              Lattice Emergency Mode
            </div>
            <p className="text-xs leading-relaxed text-rose-800">
              Immediately restricts all new transfers to hash-based non-lattice profiles (Profile 4 / 5,{' '}
              <span className="font-mono">min_rank = 50</span>).
            </p>
            {cur?.emergency_ready ? (
              <>
                <input
                  type="text"
                  value={emergencyConfirm}
                  onChange={(e) => setEmergencyConfirm(e.target.value)}
                  placeholder="ACTIVATE LATTICE EMERGENCY MODE"
                  className="w-full rounded-lg border border-rose-300 bg-white px-3 py-2 font-mono text-[11px]"
                />
                <button
                  type="button"
                  disabled={emergencyMut.isPending || emergencyConfirm !== 'ACTIVATE LATTICE EMERGENCY MODE'}
                  onClick={() => emergencyMut.mutate()}
                  className="w-full rounded-lg bg-rose-600 px-3 py-2 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
                >
                  {emergencyMut.isPending ? 'Activating…' : 'Activate Emergency Mode'}
                </button>
              </>
            ) : (
              <div className="rounded-lg border border-rose-200 bg-white p-3 text-[11px] text-rose-700">
                Emergency fallback is currently unavailable because Profile 4 (<span className="font-mono">NONLATTICE</span>)
                is not enabled on this backend runtime.
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600">
          Sign in as a platform administrator (<span className="font-mono">policy.manage</span>) to publish new policy
          versions or activate emergency mode.
        </div>
      )}

      {/* History Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="flex items-center gap-2 border-b border-slate-200 px-5 py-3.5 text-sm font-bold text-slate-900">
          <History className="h-4 w-4 text-indigo-600" />
          Policy Version History
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Version</th>
                <th className="px-4 py-2.5">Effective From</th>
                <th className="px-4 py-2.5">Allowed Profiles</th>
                <th className="px-4 py-2.5">Min Rank</th>
                <th className="px-4 py-2.5">Reason</th>
                <th className="px-4 py-2.5">Signature</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {(historyQ.data?.items ?? []).map((item) => (
                <tr key={item.version} className="hover:bg-slate-50">
                  <td className="px-4 py-2.5 font-mono font-bold text-slate-900">v{item.version}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600">
                    {item.effective_from.replace('T', ' ').slice(0, 19)}Z
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {item.allowed_profiles.map((name) => (
                        <ProfileChip key={name} name={name} />
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-800">{item.min_rank}</td>
                  <td className="px-4 py-2.5 text-slate-700">
                    {item.reason}
                    {item.emergency_mode && <span className="ml-2"><StatusChip tone="red" label="Emergency" /></span>}
                    {item.lowered_min_rank && <span className="ml-2"><StatusChip tone="amber" label="Lowered" /></span>}
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusChip
                      tone={item.signature_valid ? 'green' : 'red'}
                      label={item.signature_valid ? 'Valid' : 'Invalid'}
                    />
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
