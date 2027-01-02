import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ShieldCheck,
  Gauge,
  FlaskConical,
  Sliders,
  Server,
  Lock,
  CheckCircle2,
  Bell,
  Inbox,
  Send,
  KeyRound,
} from 'lucide-react';
import { apiFetch, type ProfileItem } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { ProfileChip, StatusChip } from '../components/ui/Chip';

interface HealthRes {
  status: string;
  time: string;
}

interface FuzzRun {
  started_at: string;
  status: string;
  total_cells: number | null;
  failures: number | null;
  nonconforming: number | null;
}

interface DashboardSummary {
  cards: {
    inbox_new: number;
    outbox_total: number;
    active_keys: number;
    unack_alerts: number;
    sealed_epochs: number;
    pending_audit: number;
  };
  alerts: Array<{
    id: string;
    severity: 'info' | 'warning' | 'critical';
    kind: string;
    message: string;
    created_at: string;
    acknowledged_at: string | null;
  }>;
}

export function Dashboard() {
  const { user, authFetch } = useAuth();
  const qc = useQueryClient();

  const health = useQuery({
    queryKey: ['public', 'health'],
    queryFn: () => apiFetch<HealthRes>('/public/health'),
  });

  const profiles = useQuery({
    queryKey: ['policy', 'profiles'],
    queryFn: () => apiFetch<ProfileItem[]>('/policy/profiles'),
  });

  const fuzzRuns = useQuery({
    queryKey: ['assurance', 'fuzz', 'runs'],
    queryFn: () => apiFetch<{ items: FuzzRun[] }>('/assurance/fuzz/runs'),
  });
  const lastRun = fuzzRuns.data?.items.find((r) => r.status === 'COMPLETED');

  const summary = useQuery({
    queryKey: ['dashboard', 'summary'],
    queryFn: () => authFetch<DashboardSummary>('/dashboard/summary'),
    enabled: !!user,
  });

  const ackMut = useMutation({
    mutationFn: (id: string) => authFetch(`/alerts/${id}/ack`, { method: 'POST' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['dashboard', 'summary'] }),
  });

  const enabledCount = profiles.data?.filter((p) => p.enabled).length ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Security Posture &amp; Workbench</h1>
          <p className="mt-1 text-sm text-slate-600">
            Live cryptographic status for QuillGate (PQDX v1.1.0) — built on strict canonical protocols and NIST PQC standards.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {health.isSuccess ? (
            <StatusChip tone="green" label="API Healthy" />
          ) : health.isLoading ? (
            <StatusChip tone="grey" label="Checking API…" />
          ) : (
            <StatusChip tone="amber" label="Backend Offline" />
          )}
          <StatusChip tone="blue" label={`${enabledCount} / 7 Profiles`} />
        </div>
      </div>

      {/* Live signed-in summary cards */}
      {user && summary.data && (
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <Link to="/inbox" className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm hover:border-indigo-300">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
                <span>New Inbox</span>
                <Inbox className="h-4 w-4 text-indigo-600" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-900">{summary.data.cards.inbox_new}</div>
            </Link>
            <Link to="/outbox" className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm hover:border-indigo-300">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
                <span>Outbox Sent</span>
                <Send className="h-4 w-4 text-indigo-600" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-900">{summary.data.cards.outbox_total}</div>
            </Link>
            <Link to="/keys" className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm hover:border-indigo-300">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
                <span>Active Keys</span>
                <KeyRound className="h-4 w-4 text-emerald-600" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-900">{summary.data.cards.active_keys}</div>
            </Link>
            <Link to="/advanced/audit-seals" className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm hover:border-indigo-300">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
                <span>Sealed Epochs</span>
                <Lock className="h-4 w-4 text-indigo-600" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-900">{summary.data.cards.sealed_epochs}</div>
              <div className="mt-0.5 text-[11px] text-slate-500">{summary.data.cards.pending_audit} pending audit</div>
            </Link>
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
                <span>Open Alerts</span>
                <Bell className="h-4 w-4 text-amber-600" />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-900">{summary.data.cards.unack_alerts}</div>
            </div>
          </div>

          {summary.data.alerts.length > 0 && (
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <h2 className="text-sm font-bold text-slate-900">Recent Alerts (C13)</h2>
              <div className="mt-3 divide-y divide-slate-100">
                {summary.data.alerts.map((a) => (
                  <div key={a.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                    <div className="flex items-center gap-2">
                      <StatusChip
                        tone={a.severity === 'critical' ? 'red' : a.severity === 'warning' ? 'amber' : 'blue'}
                        label={a.kind}
                      />
                      <span className="text-slate-700">{a.message}</span>
                    </div>
                    {a.acknowledged_at ? (
                      <span className="text-[11px] text-slate-400">Acknowledged</span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => ackMut.mutate(a.id)}
                        disabled={ackMut.isPending}
                        className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                      >
                        Acknowledge
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Posture strip */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Last Fuzzer Run</span>
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
          </div>
          {lastRun && lastRun.total_cells !== null ? (
            <>
              <div className="mt-2 text-2xl font-bold text-slate-900">
                {lastRun.total_cells - (lastRun.failures ?? 0) - (lastRun.nonconforming ?? 0)} / {lastRun.total_cells}
              </div>
              <p className="mt-1 text-xs text-slate-500">
                Attack checks passed on {lastRun.started_at.slice(0, 10)}
              </p>
            </>
          ) : (
            <>
              <div className="mt-2 text-2xl font-bold text-slate-900">—</div>
              <p className="mt-1 text-xs text-slate-500">
                {fuzzRuns.isLoading ? 'Loading…' : fuzzRuns.isError ? 'Could not load runs' : 'No completed run yet'}
              </p>
            </>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Database</span>
            <Server className="h-4 w-4 text-indigo-600" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900">SQLite DAL</div>
          <p className="mt-1 text-xs text-slate-500">D1-ready schema (no ORM)</p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Strict Decoding</span>
            <Lock className="h-4 w-4 text-emerald-600" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900">AD-28 On</div>
          <p className="mt-1 text-xs text-slate-500">Canonical base64url &amp; lowercase hex</p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Assurance Suite</span>
            <CheckCircle2 className="h-4 w-4 text-indigo-600" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900">22 Operators</div>
          <p className="mt-1 text-xs text-slate-500">A9 Epochs · A10 Mosca · A11 Fuzzer</p>
        </div>
      </div>

      {/* Quick interactive labs */}
      <div className="grid gap-4 md:grid-cols-3">
        <Link
          to="/advanced/modes"
          className="group rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300 hover:shadow-md"
        >
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-purple-50 text-purple-700">
            <Sliders className="h-5 w-5" />
          </div>
          <h2 className="mt-4 flex items-center justify-between text-base font-semibold text-slate-900">
            Protection Modes (E1)
            <ArrowRight className="h-4 w-4 text-slate-400 transition group-hover:translate-x-0.5 group-hover:text-indigo-600" />
          </h2>
          <p className="mt-1.5 text-sm text-slate-600">
            Interactive “What if…?” quantum-break simulator comparing Classical, Hybrid, and Post-Quantum profiles.
          </p>
        </Link>

        <Link
          to="/advanced/risk"
          className="group rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300 hover:shadow-md"
        >
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-50 text-indigo-700">
            <Gauge className="h-5 w-5" />
          </div>
          <h2 className="mt-4 flex items-center justify-between text-base font-semibold text-slate-900">
            Risk &amp; Mosca Lab (A10)
            <ArrowRight className="h-4 w-4 text-slate-400 transition group-hover:translate-x-0.5 group-hover:text-indigo-600" />
          </h2>
          <p className="mt-1.5 text-sm text-slate-600">
            Explore Mosca’s inequality (X + Y &gt; Z) live with the backend risk engine and see which profiles get blocked.
          </p>
        </Link>

        <Link
          to="/advanced/assurance"
          className="group rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300 hover:shadow-md"
        >
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-50 text-emerald-700">
            <FlaskConical className="h-5 w-5" />
          </div>
          <h2 className="mt-4 flex items-center justify-between text-base font-semibold text-slate-900">
            Assurance Lab (A11)
            <ArrowRight className="h-4 w-4 text-slate-400 transition group-hover:translate-x-0.5 group-hover:text-indigo-600" />
          </h2>
          <p className="mt-1.5 text-sm text-slate-600">
            Deployment Index ranking with Pareto front presets plus the 22-operator adversarial mutation catalogue.
          </p>
        </Link>
      </div>

      {/* Live profile registry */}
      <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-5 py-4">
          <h2 className="text-base font-semibold text-slate-900">Cryptographic Profile Registry</h2>
          <p className="text-xs text-slate-500">Live data from GET /api/v1/policy/profiles</p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3">Profile</th>
                <th className="px-5 py-3">KEM</th>
                <th className="px-5 py-3">Signatures</th>
                <th className="px-5 py-3">Rank</th>
                <th className="px-5 py-3">Est. Crypto Bytes</th>
                <th className="px-5 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {profiles.isLoading && (
                <tr>
                  <td colSpan={6} className="px-5 py-6 text-center text-slate-500">
                    Loading cryptographic profiles…
                  </td>
                </tr>
              )}
              {profiles.isError && (
                <tr>
                  <td colSpan={6} className="px-5 py-6 text-center text-amber-700">
                    Start the FastAPI backend on port 8000 to inspect live profiles.
                  </td>
                </tr>
              )}
              {profiles.data?.map((p) => (
                <tr key={p.id} className="hover:bg-slate-50/70">
                  <td className="px-5 py-3">
                    <ProfileChip name={p.name} title={p.note ?? p.category} />
                  </td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-700">{p.kem.join(' + ')}</td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-700">{p.sig.join(' + ')}</td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-600">{p.rank}</td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-700">
                    {p.estimated_overhead_bytes.toLocaleString()} B
                  </td>
                  <td className="px-5 py-3">
                    {p.enabled ? (
                      <StatusChip tone="green" label="Available" />
                    ) : (
                      <StatusChip tone="grey" label="Unavailable" />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
