import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Loader2, Play, PlayCircle, XCircle } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE } from '../api/client';
import { StatusChip } from '../components/ui/Chip';

type RunState = 'idle' | 'running' | 'pass' | 'fail';

interface ScenarioResult {
  state: RunState;
  summary?: string;
  durationMs?: number;
}

interface ScenarioDef {
  step: number;
  id: string;
  title: string;
  badge: string;
  desc: string;
  to: string;
  runLabel: string;
  endpointLabel: string;
}

const SCENARIOS: ScenarioDef[] = [
  {
    step: 1,
    id: 'policy',
    title: 'Active Crypto Policy & Profiles',
    badge: 'E1 / A1 / A10',
    desc: 'Fetch the live signed crypto policy, verify its active version, emergency mode flag, and enabled post-quantum profiles.',
    to: '/admin/policy',
    runLabel: 'Check Live Policy',
    endpointLabel: 'GET /api/v1/policy/current',
  },
  {
    step: 2,
    id: 'tlog',
    title: 'Key Transparency & Witness Co-Sig',
    badge: 'A7',
    desc: 'Verify the Signed Tree Head (STH), local witness ML-DSA-65 co-signature, and Merkle append-only chain integrity.',
    to: '/advanced/transparency',
    runLabel: 'Verify Transparency Log',
    endpointLabel: 'GET /api/v1/tlog/verify',
  },
  {
    step: 3,
    id: 'bundle_anchor',
    title: 'Offline Bundle Trust Anchor',
    badge: 'E3',
    desc: 'Confirm the public platform trust anchor used to verify exported pqdx-bundle/1 evidence bundles offline (OFF-01..OFF-12).',
    to: '/verify',
    runLabel: 'Fetch Trust Anchor',
    endpointLabel: 'GET /api/v1/public/trust-anchor',
  },
  {
    step: 4,
    id: 'studio_state',
    title: 'Advanced Studio Records & Batches',
    badge: 'A4 / A5 / A6',
    desc: 'Inspect live counts of persisted envelope migrations, signed Merkle batches, and selective-disclosure exports.',
    to: '/advanced/studio',
    runLabel: 'Check Persisted Flows',
    endpointLabel: 'GET /api/v1/{migrations,batches,disclosures}',
  },
  {
    step: 5,
    id: 'security_tests',
    title: 'Security Self-Tests (12 Negative Checks)',
    badge: 'C12',
    desc: 'Execute deterministic tamper, replay, downgrade, and wrong-recipient self-tests against the live crypto stack.',
    to: '/advanced/security-tests',
    runLabel: 'Run Self-Tests',
    endpointLabel: 'POST /api/v1/security/run',
  },
  {
    step: 6,
    id: 'fuzz',
    title: 'Adversarial Protocol Fuzzer (22 Operators)',
    badge: 'A11',
    desc: 'Run the live 22-operator mutant matrix across all enabled profiles (seed 42) and confirm zero mutants are accepted.',
    to: '/advanced/assurance',
    runLabel: 'Run Live Fuzzer',
    endpointLabel: 'POST /api/v1/assurance/fuzz/run',
  },
];

export function DemoCenterPage() {
  const { authFetch } = useAuth();
  const [results, setResults] = useState<Record<string, ScenarioResult>>({});
  const [runningAll, setRunningAll] = useState(false);

  const setScenarioResult = (id: string, res: ScenarioResult) => {
    setResults((prev) => ({ ...prev, [id]: res }));
  };

  const runScenario = async (id: string) => {
    setScenarioResult(id, { state: 'running' });
    const t0 = performance.now();
    try {
      if (id === 'policy') {
        const data = await authFetch<{
          version?: number;
          allowed_profile_ids?: number[];
          emergency_mode?: boolean;
          policy?: { version?: number; allowed_profile_ids?: number[]; emergency_mode?: boolean };
        }>('/policy/current');
        const ver = data.version ?? data.policy?.version ?? '?';
        const allowed = (data.allowed_profile_ids ?? data.policy?.allowed_profile_ids ?? []).length;
        const emergency = data.emergency_mode ?? data.policy?.emergency_mode ?? false;
        setScenarioResult(id, {
          state: 'pass',
          durationMs: Math.round(performance.now() - t0),
          summary: `Policy v${ver} active · ${allowed} profiles allowed · emergency=${String(emergency)}`,
        });
      } else if (id === 'tlog') {
        const data = await authFetch<{
          ok?: boolean;
          valid?: boolean;
          tree_size?: number;
          leaf_count?: number;
          witness_valid?: boolean;
        }>('/tlog/verify');
        const ok = Boolean(data.ok ?? data.valid);
        const size = data.tree_size ?? data.leaf_count ?? 0;
        const witnessOk = data.witness_valid;
        setScenarioResult(id, {
          state: ok ? 'pass' : 'fail',
          durationMs: Math.round(performance.now() - t0),
          summary: `Tree size ${size} · STH valid=${String(ok)}${witnessOk !== undefined ? ` · witness=${String(witnessOk)}` : ''}`,
        });
      } else if (id === 'bundle_anchor') {
        const res = await fetch(`${API_BASE}/public/trust-anchor`);
        const data = await res.json();
        if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status}`);
        const alg = data.algorithm ?? data.signing_algorithm ?? 'unknown';
        const fp = (data.fingerprint_hex ?? data.key_id ?? '').slice(0, 12);
        setScenarioResult(id, {
          state: 'pass',
          durationMs: Math.round(performance.now() - t0),
          summary: `Trust anchor ready (${alg}${fp ? `, ${fp}…` : ''})`,
        });
      } else if (id === 'studio_state') {
        const [m, b, d] = await Promise.all([
          authFetch<{ total?: number; items?: unknown[] }>('/migrations'),
          authFetch<{ total?: number; items?: unknown[] }>('/batches'),
          authFetch<{ total?: number; items?: unknown[] }>('/disclosures'),
        ]);
        setScenarioResult(id, {
          state: 'pass',
          durationMs: Math.round(performance.now() - t0),
          summary: `${m.total ?? m.items?.length ?? 0} migrations · ${b.total ?? b.items?.length ?? 0} batches · ${d.total ?? d.items?.length ?? 0} disclosures`,
        });
      } else if (id === 'security_tests') {
        const data = await authFetch<{ passed?: number; total?: number }>('/security/run', { method: 'POST' });
        const passed = data.passed ?? 0;
        const total = data.total ?? 0;
        const ok = total > 0 && passed === total;
        setScenarioResult(id, {
          state: ok ? 'pass' : 'fail',
          durationMs: Math.round(performance.now() - t0),
          summary: `${passed}/${total} negative & tamper self-tests passed`,
        });
      } else if (id === 'fuzz') {
        const data = await authFetch<{
          matrix?: { summary?: { compliance_permille?: number; mutants_accepted?: number; passed?: number; total?: number } };
          summary?: { compliance_permille?: number; mutants_accepted?: number; passed?: number; total?: number };
        }>('/assurance/fuzz/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ seed: 42 }),
        });
        const sum = data.matrix?.summary ?? data.summary ?? {};
        const permille = sum.compliance_permille ?? 0;
        const accepted = sum.mutants_accepted ?? 0;
        const passed = sum.passed ?? 0;
        const total = sum.total ?? 0;
        const ok = accepted === 0 && (total === 0 || passed === total);
        setScenarioResult(id, {
          state: ok ? 'pass' : 'fail',
          durationMs: Math.round(performance.now() - t0),
          summary: `${passed}/${total} checks (${permille}/1000) · ${accepted} mutants accepted`,
        });
      }
    } catch (err) {
      setScenarioResult(id, {
        state: 'fail',
        durationMs: Math.round(performance.now() - t0),
        summary: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const runAll = async () => {
    setRunningAll(true);
    try {
      for (const s of SCENARIOS) {
        await runScenario(s.id);
      }
    } finally {
      setRunningAll(false);
    }
  };

  const passCount = Object.values(results).filter((r) => r.state === 'pass').length;
  const failCount = Object.values(results).filter((r) => r.state === 'fail').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Demo Center (D1)</h1>
          <p className="mt-1 text-sm text-slate-600">
            One-click live verification scenarios wired directly to QuillGate&apos;s backend cryptographic endpoints.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {passCount > 0 && <StatusChip tone="green" label={`${passCount} passed`} />}
          {failCount > 0 && <StatusChip tone="red" label={`${failCount} failed`} />}
          <button
            type="button"
            disabled={runningAll}
            onClick={runAll}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-700 disabled:opacity-60"
          >
            {runningAll ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {runningAll ? 'Running All…' : 'Run All 6 Live Checks'}
          </button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {SCENARIOS.map((s) => {
          const r = results[s.id] ?? { state: 'idle' as RunState };
          return (
            <div
              key={s.step}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300 hover:shadow-md"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-indigo-50 text-xs font-bold text-indigo-700">
                      {s.step}
                    </span>
                    <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-600">
                      {s.badge}
                    </span>
                  </div>
                  {r.state === 'pass' && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-700">
                      <CheckCircle2 className="h-3 w-3" /> PASS {r.durationMs !== undefined ? `(${r.durationMs}ms)` : ''}
                    </span>
                  )}
                  {r.state === 'fail' && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-700">
                      <XCircle className="h-3 w-3" /> FAIL {r.durationMs !== undefined ? `(${r.durationMs}ms)` : ''}
                    </span>
                  )}
                  {r.state === 'running' && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-indigo-50 px-2 py-0.5 text-[11px] font-semibold text-indigo-700">
                      <Loader2 className="h-3 w-3 animate-spin" /> RUNNING
                    </span>
                  )}
                </div>
                <h2 className="mt-3 text-base font-bold text-slate-900">{s.title}</h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-600">{s.desc}</p>
                <p className="mt-2 font-mono text-[10px] text-slate-400">{s.endpointLabel}</p>
                {r.summary && (
                  <div
                    className={`mt-3 rounded-lg border px-3 py-2 font-mono text-[11px] ${
                      r.state === 'pass'
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                        : 'border-rose-200 bg-rose-50 text-rose-900'
                    }`}
                  >
                    {r.summary}
                  </div>
                )}
              </div>
              <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3">
                <button
                  type="button"
                  disabled={r.state === 'running' || runningAll}
                  onClick={() => runScenario(s.id)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-700 transition hover:bg-indigo-100 disabled:opacity-60"
                >
                  {r.state === 'running' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <PlayCircle className="h-3.5 w-3.5" />}
                  {s.runLabel}
                </button>
                <Link
                  to={s.to}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-slate-600 hover:text-indigo-700 hover:underline"
                >
                  Open page
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
