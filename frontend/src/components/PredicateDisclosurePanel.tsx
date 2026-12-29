import { useState } from 'react';
import { CheckCircle2, Download, ShieldCheck, XCircle } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE } from '../api/client';
import { StatusChip } from './ui/Chip';

interface IssuedPredicateRecord {
  record_header: Record<string, unknown>;
  record_content: Record<string, unknown>;
  issuer_signature: { key_id: string; algorithm: string; signature_b64u: string };
  available_predicates: Array<{ name: string; value: boolean }>;
}

interface VerifyRes {
  valid: boolean;
  merkle_valid: boolean;
  signature_valid: boolean;
  reason: string;
  revealed_predicates?: Array<{ name: string; value: boolean }>;
}

export function PredicateDisclosurePanel() {
  const { authFetch } = useAuth();
  const [gpa, setGpa] = useState(385);
  const [age, setAge] = useState(24);
  const [thresholdGpa, setThresholdGpa] = useState(350);
  const [thresholdAge, setThresholdAge] = useState(21);
  const [padTo, setPadTo] = useState(8);
  const [issued, setIssued] = useState<IssuedPredicateRecord | null>(null);
  const [selectedPred, setSelectedPred] = useState<string>('');
  const [bundle, setBundle] = useState<Record<string, unknown> | null>(null);
  const [verifyRes, setVerifyRes] = useState<VerifyRes | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const issue = async () => {
    setErr(null);
    setBundle(null);
    setVerifyRes(null);
    try {
      const res = await authFetch<IssuedPredicateRecord>('/privacy/predicates/issue', {
        method: 'POST',
        body: JSON.stringify({
          schema_id: 'pqdx.academic.v1',
          fields: [
            { name: 'gpa', value: gpa },
            { name: 'age', value: age },
          ],
          predicates: [
            { field: 'gpa', op: '>=', threshold: thresholdGpa },
            { field: 'age', op: '>=', threshold: thresholdAge },
          ],
          pad_to: padTo,
        }),
      });
      setIssued(res);
      if (res.available_predicates.length > 0) setSelectedPred(res.available_predicates[0].name);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Issue failed (unlock an institution sig key in Keys first).');
    }
  };

  const disclose = async () => {
    if (!issued || !selectedPred) return;
    setErr(null);
    setVerifyRes(null);
    try {
      const res = await authFetch<Record<string, unknown>>('/privacy/predicates/disclose', {
        method: 'POST',
        body: JSON.stringify({
          record_header: issued.record_header,
          record_content: issued.record_content,
          issuer_signature: issued.issuer_signature,
          reveal_predicate_names: [selectedPred],
        }),
      });
      setBundle(res);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Disclose failed.');
    }
  };

  const verifyBundle = async () => {
    if (!bundle) return;
    setErr(null);
    try {
      const res = await fetch(`${API_BASE}/privacy/predicates/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bundle }),
      });
      const data = (await res.json()) as VerifyRes;
      setVerifyRes(data);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Verify failed.');
    }
  };

  const downloadBundle = () => {
    if (!bundle) return;
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'pqdx-predicate-disclosure-v2.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
            Hash-Based Predicate Disclosure (R5 / A6+ · pqdx-disclosure/2)
          </h3>
          <p className="mt-1 text-xs text-slate-600">
            Prove boolean claims (e.g. <code>gpa &gt;= 350</code>) using salted Merkle predicate leaves with zero
            elliptic curves, zero pairings, and zero leakage of the exact underlying values.
          </p>
        </div>
        <StatusChip tone="green" label="0 extra bits leaked" />
      </div>

      <div className="grid gap-3 sm:grid-cols-5 text-xs">
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">Secret GPA (x100)</span>
          <input type="number" value={gpa} onChange={(e) => setGpa(Number(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono" />
        </label>
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">GPA Threshold</span>
          <input type="number" value={thresholdGpa} onChange={(e) => setThresholdGpa(Number(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono" />
        </label>
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">Secret Age</span>
          <input type="number" value={age} onChange={(e) => setAge(Number(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono" />
        </label>
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">Age Threshold</span>
          <input type="number" value={thresholdAge} onChange={(e) => setThresholdAge(Number(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono" />
        </label>
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">Pad Leaves To</span>
          <input type="number" min={4} max={64} value={padTo} onChange={(e) => setPadTo(Math.max(4, Math.min(64, Number(e.target.value) || 8)))} className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono" />
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button type="button" onClick={() => void issue()} className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700">
          1. Issue Signed Predicate Record
        </button>
        {issued && (
          <>
            <select value={selectedPred} onChange={(e) => setSelectedPred(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs">
              {issued.available_predicates.map((p) => (
                <option key={p.name} value={p.name}>
                  {p.name} ({String(p.value)})
                </option>
              ))}
            </select>
            <button type="button" onClick={() => void disclose()} className="rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700">
              2. Export pqdx-disclosure/2
            </button>
          </>
        )}
        {bundle && (
          <>
            <button type="button" onClick={() => void verifyBundle()} className="rounded-lg border border-indigo-300 bg-indigo-50 px-3.5 py-1.5 text-xs font-semibold text-indigo-700 hover:bg-indigo-100">
              3. Verify Publicly
            </button>
            <button type="button" onClick={downloadBundle} className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50">
              <Download className="h-3.5 w-3.5" />
              Download JSON
            </button>
          </>
        )}
      </div>

      {err && <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{err}</div>}
      {verifyRes && (
        <div
          className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-semibold ${
            verifyRes.valid ? 'border-emerald-200 bg-emerald-50 text-emerald-900' : 'border-rose-200 bg-rose-50 text-rose-900'
          }`}
        >
          {verifyRes.valid ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
          {verifyRes.valid ? 'VERIFIED' : 'REJECTED'} &mdash; merkle={String(verifyRes.merkle_valid)}, sig={String(verifyRes.signature_valid)} ({verifyRes.reason})
        </div>
      )}
      {bundle && (
        <pre className="max-h-60 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
          {JSON.stringify(bundle, null, 2)}
        </pre>
      )}
    </div>
  );
}
