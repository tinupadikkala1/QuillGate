import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiFetch, type RiskAssessment } from '../api/client';
import { StochasticRiskPanel } from '../components/StochasticRiskPanel';
import { StatusChip } from '../components/ui/Chip';

const DOC_TYPES = [
  { value: 'circular', label: 'Circular (default 2 yrs)' },
  { value: 'financial_statement', label: 'Financial Statement (default 10 yrs)' },
  { value: 'medical_report', label: 'Medical Report (default 30 yrs)' },
  { value: 'degree_certificate', label: 'Degree Certificate (default 50 yrs)' },
  { value: 'transcript', label: 'Transcript (default 50 yrs)' },
  { value: 'other', label: 'Other (default 5 yrs)' },
];

const PROFILE_NAMES: Record<number, string> = {
  1: 'CLASSICAL',
  2: 'LATTICE',
  3: 'HYBRID',
  4: 'NONLATTICE',
  5: 'CROSS_DUAL',
  6: 'LATTICE_L1',
  7: 'LATTICE_L5',
};

export function RiskLab() {
  const [tab, setTab] = useState<'classic' | 'stochastic'>('classic');
  const [docType, setDocType] = useState('medical_report');
  const [shelfLife, setShelfLife] = useState(30);
  const [urgency, setUrgency] = useState<'normal' | 'urgent'>('normal');

  const assessment = useQuery({
    queryKey: ['risk', 'assess', docType, shelfLife, urgency],
    queryFn: () =>
      apiFetch<RiskAssessment>('/risk/assess', {
        method: 'POST',
        body: JSON.stringify({
          document_type: docType,
          shelf_life_years: shelfLife,
          urgency,
          size_bytes: 102400,
        }),
      }),
  });

  const m = assessment.data?.mosca;
  const maxScale = Math.max(m ? m.sum_years + 5 : 40, 25);
  const xPct = m ? Math.min(100, (m.x_years / maxScale) * 100) : 0;
  const yPct = m ? Math.min(100 - xPct, (m.y_years / maxScale) * 100) : 0;
  const zPct = m ? Math.min(100, (m.z_years / maxScale) * 100) : 0;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Risk Advisor &amp; Mosca Lab (A10 / R2)</h1>
        <p className="mt-1 text-sm text-slate-600">
          Deterministic Mosca policy advisor plus probabilistic CRQC arrival modeling, DP knapsack migration scheduling, and CycloneDX 1.6 CBOM export.
        </p>
      </div>

      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
        <button
          type="button"
          onClick={() => setTab('classic')}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
            tab === 'classic' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
          }`}
        >
          Mosca Advisor (A10)
        </button>
        <button
          type="button"
          onClick={() => setTab('stochastic')}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
            tab === 'stochastic' ? 'bg-indigo-600 text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
          }`}
        >
          Stochastic, Optimizer &amp; CBOM (R2)
        </button>
      </div>

      {tab === 'stochastic' ? (
        <StochasticRiskPanel />
      ) : (
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div>
            <label htmlFor="docType" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
              Document Type
            </label>
            <select
              id="docType"
              value={docType}
              onChange={(e) => setDocType(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              {DOC_TYPES.map((d) => (
                <option key={d.value} value={d.value}>
                  {d.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="shelfLife" className="flex justify-between text-xs font-semibold uppercase tracking-wide text-slate-600">
              <span>Shelf Life (X years)</span>
              <span className="font-mono text-indigo-700">{shelfLife} yrs</span>
            </label>
            <input
              id="shelfLife"
              type="range"
              min={1}
              max={60}
              value={shelfLife}
              onChange={(e) => setShelfLife(Number(e.target.value))}
              className="mt-2 w-full accent-indigo-600"
            />
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-600">Urgency</div>
            <div className="mt-1.5 flex gap-2">
              {(['normal', 'urgent'] as const).map((u) => (
                <button
                  key={u}
                  type="button"
                  onClick={() => setUrgency(u)}
                  className={`flex-1 rounded-lg border px-3 py-1.5 text-sm font-medium capitalize ${
                    urgency === u
                      ? 'border-indigo-600 bg-indigo-50 text-indigo-700'
                      : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100'
                  }`}
                >
                  {u}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">Live Mosca Gauge (X + Y vs Z)</h2>
            {m && (
              <StatusChip
                tone={m.at_risk ? 'red' : 'green'}
                label={m.at_risk ? `At Risk — Tier ${m.tier}` : 'Not at Risk — Tier 0'}
              />
            )}
          </div>

          <div className="relative mt-4 h-10 w-full overflow-hidden rounded-lg bg-slate-100">
            <div className="flex h-full">
              <div
                style={{ width: `${xPct}%` }}
                className="flex items-center justify-center bg-indigo-500 text-xs font-semibold text-white transition-all"
              >
                X ({m?.x_years ?? 0}y)
              </div>
              <div
                style={{ width: `${yPct}%` }}
                className="flex items-center justify-center bg-amber-400 text-xs font-semibold text-amber-950 transition-all"
              >
                Y
              </div>
            </div>
            <div
              style={{ left: `${zPct}%` }}
              className="absolute bottom-0 top-0 w-1 bg-rose-600"
              title={`Quantum horizon Z = ${m?.z_years ?? 10} years`}
            />
          </div>

          <div className="flex justify-between text-xs text-slate-500">
            <span>0 yrs</span>
            <span className="font-semibold text-rose-700">Z horizon = {m?.z_years ?? 10} yrs</span>
            <span>{maxScale} yrs</span>
          </div>

          {assessment.data && (
            <div className="grid gap-4 border-t border-slate-100 pt-4 sm:grid-cols-2">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Recommended</div>
                <div className="mt-1 text-lg font-bold text-indigo-700">
                  {assessment.data.recommended_profile_id
                    ? PROFILE_NAMES[assessment.data.recommended_profile_id]
                    : 'No compliant profile'}
                </div>
                <ul className="mt-2 space-y-1 text-xs text-slate-600">
                  {assessment.data.rationale.map((line, i) => (
                    <li key={i}>• {line}</li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Blocked Profiles</div>
                <div className="mt-2 space-y-1.5">
                  {assessment.data.blocked.length === 0 ? (
                    <div className="text-xs text-emerald-700">No profiles blocked under tier 0.</div>
                  ) : (
                    assessment.data.blocked.map((b) => (
                      <div key={b.profile_id} className="flex items-center justify-between rounded bg-rose-50 px-2.5 py-1 text-xs">
                        <span className="font-semibold text-rose-800">{PROFILE_NAMES[b.profile_id]}</span>
                        <span className="font-mono text-rose-600">{b.reason}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
      )}
    </div>
  );
}
