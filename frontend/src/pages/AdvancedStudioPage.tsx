import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Cloud, EyeOff, FileStack, Layers, Lock, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { apiFetch } from '../api/client';
import { StatusChip } from '../components/ui/Chip';
import { PredicateDisclosurePanel } from '../components/PredicateDisclosurePanel';

type Tab = 'batch' | 'disclosure' | 'inspector' | 'cloud';

interface BatchResult {
  header: { batch_id: string; leaf_count: number; merkle_root_hex: string; created_at: string };
  proofs: Array<{ leaf_index: number; salt_b64u: string; path_hex: string[] }>;
  signature_algorithm?: string;
  signature_valid?: boolean;
  signing_ms?: number;
  naive_estimate_ms?: number;
}

interface SavedBatch {
  id: string;
  leaf_count: number;
  merkle_root_hex: string;
  signing_ms: number | null;
  naive_estimate_ms: number | null;
  signature_algorithm: string | null;
  signature_valid: boolean;
  created_at: string;
}

interface DisclosureResult {
  export_id: string;
  document_id: string;
  profile_id: number;
  header: { doc_id: string; schema_id: string; field_count: number; merkle_root_hex: string };
  revealed: Array<{ position: number; name: string; value: unknown; path_hex: string[] }>;
  hidden_count: number;
  proofs_verified: boolean;
  signature_algorithm: string;
  signing_key_id: string;
  signature_b64u: string;
  signature_valid: boolean;
  bundle_sha256_hex: string;
  dummy_padding_count?: number;
  bundle?: Record<string, unknown>;
}

interface SavedDisclosure {
  id: string;
  document_id: string;
  schema_id: string;
  field_count: number;
  hidden_count: number;
  bundle_sha256_hex: string;
  signature_algorithm: string | null;
  signature_valid: boolean;
  created_at: string;
}

interface CloudStatus {
  configured: boolean;
  storage_backend: string;
  db_backend: string;
  mode: string;
}

export function AdvancedStudioPage() {
  const { user, authFetch } = useAuth();
  const [tab, setTab] = useState<Tab>('batch');

  // A5 Batch state
  const [batchLines, setBatchLines] = useState('Degree Certificate — Asha Rao\nDegree Certificate — Ravi Kumar\nTranscript — Meera Nair');
  const [batchRes, setBatchRes] = useState<BatchResult | null>(null);
  const [batchErr, setBatchErr] = useState<string | null>(null);

  // A6 Disclosure state
  const [revealStudent, setRevealStudent] = useState(true);
  const [revealDegree, setRevealDegree] = useState(true);
  const [revealGpa, setRevealGpa] = useState(false);
  const [revealInternalId, setRevealInternalId] = useState(false);
  const [padTo, setPadTo] = useState<number>(8);
  const [discRes, setDiscRes] = useState<DisclosureResult | null>(null);
  const [discErr, setDiscErr] = useState<string | null>(null);
  const [discVerifyMsg, setDiscVerifyMsg] = useState<string | null>(null);

  // A4/E4 Inspector & migration state
  const [inspectDocId, setInspectDocId] = useState('');
  const [inspectRes, setInspectRes] = useState<Record<string, unknown> | null>(null);
  const [inspectErr, setInspectErr] = useState<string | null>(null);
  const [migTargetProfile, setMigTargetProfile] = useState<number>(2);
  const [migMode, setMigMode] = useState<'rewrap' | 'reencrypt'>('rewrap');
  const [migRes, setMigRes] = useState<{ id: string; mode?: string; status: string; target_profile_name: string; migrated_count: number; total_ms: number; total_bytes: number; items: Array<{ document_id: string; status: string; error_code?: string; generation?: number; witness_algorithms?: string[] }> } | null>(null);
  const [migErr, setMigErr] = useState<string | null>(null);

  const cloudQ = useQuery({
    queryKey: ['cloud', 'status'],
    queryFn: () => apiFetch<CloudStatus>('/cloud/status'),
  });

  const batchesQ = useQuery({
    queryKey: ['batches', user?.id],
    queryFn: () => authFetch<{ items: SavedBatch[]; total: number }>('/batches'),
    enabled: Boolean(user),
  });

  const disclosuresQ = useQuery({
    queryKey: ['disclosures', user?.id],
    queryFn: () => authFetch<{ items: SavedDisclosure[]; total: number }>('/disclosures'),
    enabled: Boolean(user),
  });

  const migrationsQ = useQuery({
    queryKey: ['migrations', user?.id],
    queryFn: () => authFetch<{ items: Array<{ id: string; mode: string; target_profile_id: number; status: string; document_count: number; total_ms: number | null; total_bytes: number | null; started_at: string }>; total: number }>('/migrations'),
    enabled: Boolean(user),
  });

  const profilesQ = useQuery({
    queryKey: ['policy', 'profiles'],
    queryFn: () => apiFetch<Array<{ id: number; name: string; enabled: boolean }>>('/policy/profiles'),
  });

  const runRewrap = async () => {
    setMigErr(null);
    setMigRes(null);
    try {
      const res = await authFetch<{ id: string; mode?: string; status: string; target_profile_name: string; migrated_count: number; total_ms: number; total_bytes: number; items: Array<{ document_id: string; status: string; error_code?: string; generation?: number; witness_algorithms?: string[] }> }>('/migrations/rewrap', {
        method: 'POST',
        body: JSON.stringify({
          document_ids: [inspectDocId.trim()],
          target_profile_id: migTargetProfile,
          mode: migMode,
        }),
      });
      setMigRes(res);
      void migrationsQ.refetch();
      void runInspect();
    } catch (e) {
      setMigErr(e instanceof Error ? e.message : 'Migration failed. Unlock old KEM and target signing keys first.');
    }
  };

  const runBatch = async () => {
    setBatchErr(null);
    const items = batchLines
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((title, i) => ({ title, ref: `REF-${i + 1}` }));
    try {
      const res = await authFetch<BatchResult>('/batches/build', {
        method: 'POST',
        body: JSON.stringify({ items, profile_id: 1 }),
      });
      setBatchRes(res);
      void batchesQ.refetch();
    } catch (e) {
      setBatchErr(e instanceof Error ? e.message : 'Batch build failed. Unlock a signing key on the Keys page first.');
    }
  };

  const runDisclosure = async () => {
    setDiscErr(null);
    setDiscVerifyMsg(null);
    const reveal_names = [
      revealStudent ? 'student_name' : '',
      revealDegree ? 'degree' : '',
      revealGpa ? 'gpa' : '',
      revealInternalId ? 'internal_id' : '',
    ].filter(Boolean);
    try {
      const res = await authFetch<DisclosureResult>('/disclosures/build', {
        method: 'POST',
        body: JSON.stringify({
          schema_id: 'degree.v1',
          document_type: 'degree_certificate',
          fields: [
            { name: 'student_name', value: 'Asha Rao' },
            { name: 'degree', value: 'B.Tech Computer Science' },
            { name: 'gpa', value: 9 },
            { name: 'internal_id', value: 'UNI-2026-0442' },
          ],
          reveal_names,
          pad_to: padTo > 4 ? padTo : null,
        }),
      });
      setDiscRes(res);
      void disclosuresQ.refetch();
    } catch (e) {
      setDiscErr(e instanceof Error ? e.message : 'Disclosure build failed. Unlock a signing key on the Keys page first.');
    }
  };

  const downloadDisclosureBundle = () => {
    if (!discRes?.bundle) return;
    const blob = new Blob([JSON.stringify(discRes.bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `disclosure-${discRes.export_id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const verifyCurrentDisclosure = async () => {
    if (!discRes) return;
    setDiscVerifyMsg(null);
    try {
      const v = await apiFetch<{ verdict: string; signature_algorithm: string | null; reason: string }>('/disclosures/verify', {
        method: 'POST',
        body: JSON.stringify({
          header: discRes.header,
          revealed: discRes.revealed,
          profile_id: discRes.profile_id,
          signature_b64u: discRes.signature_b64u,
          signing_key_id: discRes.signing_key_id,
        }),
      });
      setDiscVerifyMsg(`${v.verdict} (${v.signature_algorithm ?? 'unknown'}) — ${v.reason}`);
    } catch (e) {
      setDiscVerifyMsg(e instanceof Error ? e.message : 'Verification request failed.');
    }
  };

  const runInspect = async () => {
    setInspectErr(null);
    setInspectRes(null);
    try {
      const res = await authFetch<Record<string, unknown>>(`/documents/${inspectDocId.trim()}/inspector`);
      setInspectRes(res);
    } catch (e) {
      setInspectErr(e instanceof Error ? e.message : 'Inspect failed.');
    }
  };

  const tabs: Array<{ id: Tab; label: string; icon: typeof FileStack }> = [
    { id: 'batch', label: 'Batch Issuance (A5)', icon: FileStack },
    { id: 'disclosure', label: 'Selective Disclosure (A6)', icon: EyeOff },
    { id: 'inspector', label: 'Envelope & Chunks (A4/E4)', icon: Layers },
    { id: 'cloud', label: 'Cloud & Add-ons (E5/A2)', icon: Cloud },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Advanced Crypto Studio</h1>
        <p className="mt-1 text-sm text-slate-600">
          Interactive tools for signed Merkle batch issuance, selective redaction, envelope/chunk inspection, and cloud mode.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {tabs.map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition ${
                tab === t.id
                  ? 'border-indigo-300 bg-indigo-600 text-white shadow-sm'
                  : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {!user && tab !== 'cloud' && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-800">
          Sign in (and unlock an institution signing key on Keys) to sign and persist batches or selective disclosures.
        </div>
      )}

      {tab === 'batch' && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <h2 className="text-base font-bold text-slate-900">Merkle Batch Builder (A5)</h2>
          <p className="text-xs text-slate-600">
            Enter one document title per line to compute salted RFC 6962 leaves, sign the batch root with your
            institution&apos;s unlocked key (preferring ML-DSA-65), and persist inclusion proofs.
          </p>
          <textarea
            rows={4}
            value={batchLines}
            onChange={(e) => setBatchLines(e.target.value)}
            className="w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs"
          />
          <button
            type="button"
            disabled={!user}
            onClick={() => void runBatch()}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            Sign &amp; save Merkle batch
          </button>
          {batchErr && <div className="text-xs text-rose-700">{batchErr}</div>}
          {batchRes && (
            <div className="space-y-2 rounded-lg border border-emerald-200 bg-emerald-50 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 font-semibold text-emerald-900">
                <span>Batch {batchRes.header.batch_id.slice(0, 8)} — {batchRes.header.leaf_count} leaves</span>
                <StatusChip
                  tone={batchRes.signature_valid ? 'green' : 'amber'}
                  label={`SIGNED ${batchRes.signature_algorithm ?? ''}`}
                />
              </div>
              <div className="break-all font-mono text-[11px] text-emerald-800">
                merkle_root: {batchRes.header.merkle_root_hex}
              </div>
              <div className="text-[11px] text-emerald-700">
                {batchRes.proofs.length} salted proof(s) · Signing: {batchRes.signing_ms ?? '—'} ms vs naive{' '}
                {batchRes.naive_estimate_ms ?? '—'} ms estimate.
              </div>
            </div>
          )}

          {batchesQ.data && batchesQ.data.items.length > 0 && (
            <div className="space-y-2 border-t border-slate-100 pt-3">
              <div className="text-xs font-semibold text-slate-700">Saved signed batches ({batchesQ.data.total})</div>
              <div className="space-y-1.5">
                {batchesQ.data.items.map((b) => (
                  <div key={b.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-100 bg-slate-50 px-3 py-2 text-[11px]">
                    <div className="font-mono text-slate-700">
                      {b.id.slice(0, 8)} · {b.leaf_count} leaves · root {b.merkle_root_hex.slice(0, 14)}…
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-slate-500">{b.signing_ms ?? '—'} ms</span>
                      <StatusChip
                        tone={b.signature_valid ? 'green' : 'red'}
                        label={b.signature_valid ? `${b.signature_algorithm ?? 'SIG'} VALID` : 'SIG INVALID'}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'disclosure' && (
        <div className="space-y-6">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <h2 className="text-base font-bold text-slate-900">Selective Disclosure Builder (A6)</h2>
          <p className="text-xs text-slate-600">
            Choose which fields of a sample degree record to reveal. The record header is signed with your unlocked key
            (preferring ML-DSA-65) and saved to your disclosure history.
          </p>
          <div className="flex flex-wrap gap-3 text-xs">
            <label className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <input type="checkbox" checked={revealStudent} onChange={(e) => setRevealStudent(e.target.checked)} />
              student_name
            </label>
            <label className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <input type="checkbox" checked={revealDegree} onChange={(e) => setRevealDegree(e.target.checked)} />
              degree
            </label>
            <label className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <input type="checkbox" checked={revealGpa} onChange={(e) => setRevealGpa(e.target.checked)} />
              gpa
            </label>
            <label className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <input type="checkbox" checked={revealInternalId} onChange={(e) => setRevealInternalId(e.target.checked)} />
              internal_id
            </label>
            <label className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <span className="text-slate-600">pad_to:</span>
              <select value={padTo} onChange={(e) => setPadTo(Number(e.target.value))} className="bg-transparent font-mono">
                <option value={4}>none (4)</option>
                <option value={8}>8 fields</option>
                <option value={16}>16 fields</option>
              </select>
            </label>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!user}
              onClick={() => void runDisclosure()}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              Sign &amp; generate redacted proof
            </button>
            {discRes && (
              <>
                <button
                  type="button"
                  onClick={() => void verifyCurrentDisclosure()}
                  className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-2 text-xs font-semibold text-emerald-800 hover:bg-emerald-100"
                >
                  Verify proof publicly
                </button>
                <button
                  type="button"
                  onClick={downloadDisclosureBundle}
                  className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50"
                >
                  Download bundle (.json)
                </button>
              </>
            )}
          </div>
          {discErr && <div className="text-xs text-rose-700">{discErr}</div>}
          {discVerifyMsg && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 font-mono text-[11px] text-emerald-900">
              {discVerifyMsg}
            </div>
          )}
          {discRes && (
            <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">
                  Revealed {discRes.revealed.length} · Hidden {discRes.hidden_count} ({discRes.dummy_padding_count ?? 0} padded) · {discRes.signature_algorithm}
                </span>
                <StatusChip
                  tone={discRes.proofs_verified && discRes.signature_valid ? 'green' : 'red'}
                  label={discRes.proofs_verified && discRes.signature_valid ? 'SIGNED & VERIFIED' : 'INVALID'}
                />
              </div>
              <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                {JSON.stringify(discRes.revealed, null, 2)}
              </pre>
            </div>
          )}

          {disclosuresQ.data && disclosuresQ.data.items.length > 0 && (
            <div className="space-y-2 border-t border-slate-100 pt-3">
              <div className="text-xs font-semibold text-slate-700">Saved disclosures ({disclosuresQ.data.total})</div>
              <div className="space-y-1.5">
                {disclosuresQ.data.items.map((d) => (
                  <div key={d.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-100 bg-slate-50 px-3 py-2 text-[11px]">
                    <div className="font-mono text-slate-700">
                      {d.schema_id} · {d.field_count - d.hidden_count}/{d.field_count} revealed · sha {d.bundle_sha256_hex.slice(0, 12)}…
                    </div>
                    <StatusChip
                      tone={d.signature_valid ? 'green' : 'red'}
                      label={d.signature_valid ? `${d.signature_algorithm ?? 'SIG'} VALID` : 'SIG INVALID'}
                    />
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
        <PredicateDisclosurePanel />
        </div>
      )}

      {tab === 'inspector' && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <h2 className="text-base font-bold text-slate-900">Envelope Inspector &amp; Chunk Explorer (A4 / E4)</h2>
          <p className="text-xs text-slate-600">
            Paste any document ID from your Inbox or Outbox to inspect its wrapped keys, signature components, and
            encrypted chunk framing.
          </p>
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={inspectDocId}
              onChange={(e) => setInspectDocId(e.target.value)}
              placeholder="Document UUID"
              className="w-80 rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
            />
            <button
              type="button"
              disabled={!user || !inspectDocId.trim()}
              onClick={() => void runInspect()}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              Inspect envelope
            </button>
          </div>
          {inspectErr && <div className="text-xs text-rose-700">{inspectErr}</div>}
          {inspectRes && (
            <div className="space-y-3">
              {Array.isArray(inspectRes.key_wraps) && inspectRes.key_wraps.length > 0 && (
                <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                    Key Wraps &amp; KEM Combiners (R1)
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {(inspectRes.key_wraps as Array<Record<string, unknown>>).map((w, idx) => (
                      <div
                        key={String(w.id ?? idx)}
                        className="flex flex-wrap items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="font-mono font-bold text-slate-800">gen {String(w.generation ?? 1)}</span>
                        <span className="text-slate-500">
                          {Array.isArray(w.algorithms) ? w.algorithms.join(' + ') : ''}
                        </span>
                        <StatusChip
                          tone={String(w.combiner) === 'PQDX2-QSF' ? 'amber' : 'blue'}
                          label={String(w.combiner ?? 'PQDX2-KitchenSink')}
                        />
                        {Boolean(w.is_sender_copy) && (
                          <StatusChip tone="grey" label="sender copy" />
                        )}
                        {Boolean(w.is_current) && (
                          <StatusChip tone="green" label="current" />
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              <pre className="max-h-96 overflow-auto rounded-lg bg-slate-950 p-4 font-mono text-[11px] text-emerald-300">
                {JSON.stringify(inspectRes, null, 2)}
              </pre>
            </div>
          )}

          <div className="space-y-3 border-t border-slate-100 pt-4">
            <h3 className="text-sm font-bold text-slate-900">Envelope Re-wrap Migration (A4)</h3>
            <p className="text-xs text-slate-600">
              Upgrade the recipient&apos;s wrapped DEK for the document ID above to a stronger PQC profile without
              re-encrypting the document payload chunks. Requires unlocking your old KEM key and target signing key(s).
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={migMode}
                onChange={(e) => setMigMode(e.target.value as 'rewrap' | 'reencrypt')}
                className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-800"
              >
                <option value="rewrap">rewrap (DEK only)</option>
                <option value="reencrypt">reencrypt (new DEK + chunks)</option>
              </select>
              <select
                value={migTargetProfile}
                onChange={(e) => setMigTargetProfile(Number(e.target.value))}
                className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-800"
              >
                {(profilesQ.data ?? [{ id: 2, name: 'LATTICE', enabled: true }, { id: 3, name: 'HYBRID', enabled: true }]).map((p) => (
                  <option key={p.id} value={p.id} disabled={!p.enabled}>
                    {p.id}: {p.name}{p.enabled ? '' : ' (unavailable)'}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={!user || !inspectDocId.trim()}
                onClick={() => void runRewrap()}
                className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                Run {migMode} migration
              </button>
            </div>
            {migErr && <div className="text-xs text-rose-700">{migErr}</div>}
            {migRes && (
              <div className="space-y-1 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900">
                <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                  <span>Migration {migRes.id.slice(0, 8)} → {migRes.target_profile_name}</span>
                  <StatusChip tone={migRes.status === 'COMPLETED' ? 'green' : 'amber'} label={migRes.status} />
                </div>
                <div className="font-mono text-[11px]">
                  migrated: {migRes.migrated_count} · {migRes.total_ms} ms · {migRes.total_bytes} bytes re-wrapped
                </div>
                {migRes.items.map((it) => (
                  <div key={it.document_id} className="font-mono text-[11px] text-emerald-800">
                    {it.document_id.slice(0, 8)}: {it.status}{it.generation ? ` (gen ${it.generation})` : ''}{it.error_code ? ` (${it.error_code})` : ''}{it.witness_algorithms ? ` · witness: ${it.witness_algorithms.join(' + ')}` : ''}
                  </div>
                ))}
              </div>
            )}
            {migrationsQ.data && migrationsQ.data.items.length > 0 && (
              <div className="space-y-1.5 pt-1">
                <div className="text-xs font-semibold text-slate-700">Migration history ({migrationsQ.data.total})</div>
                {migrationsQ.data.items.map((m) => (
                  <div key={m.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-100 bg-slate-50 px-3 py-2 text-[11px]">
                    <span className="font-mono text-slate-700">
                      {m.id.slice(0, 8)} · {m.mode} → profile {m.target_profile_id} · {m.document_count} doc(s)
                    </span>
                    <div className="flex items-center gap-2">
                      <span className="text-slate-500">{m.total_ms ?? '—'} ms · {m.total_bytes ?? 0} B</span>
                      <StatusChip tone={m.status === 'COMPLETED' ? 'green' : 'amber'} label={m.status} />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'cloud' && (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
                <Cloud className="h-4 w-4 text-indigo-600" />
                Cloud Worker Proxy (E5)
              </div>
              <StatusChip
                tone={cloudQ.data?.configured ? 'green' : 'grey'}
                label={cloudQ.data?.mode ?? 'checking'}
              />
            </div>
            <p className="text-xs text-slate-600">
              DB backend: <span className="font-mono font-semibold">{cloudQ.data?.db_backend ?? '—'}</span> · Storage:{' '}
              <span className="font-mono font-semibold">{cloudQ.data?.storage_backend ?? '—'}</span>
            </p>
            <p className="text-[11px] text-slate-500">
              Platform administrators can test the connection and check the records on the{' '}
              <Link to="/admin/cloud" className="font-semibold text-indigo-700 hover:underline">Cloud Status</Link> page.
            </p>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Lock className="h-4 w-4 text-emerald-600" />
              Archival Seals &amp; Approvals (A2 / A3 / A8)
            </div>
            <ul className="space-y-1.5 text-xs text-slate-600">
              <li className="flex items-center gap-2">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                <span><span className="font-mono">/api/v1/documents/{'{id}'}/seals</span> — SLH-DSA archival seals (A2)</span>
              </li>
              <li className="flex items-center gap-2">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                <span><span className="font-mono">/api/v1/approvals/policies</span> &amp; <span className="font-mono">/receipts</span> (A3)</span>
              </li>
              <li className="flex items-center gap-2">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                <span><span className="font-mono">/api/v1/documents/{'{id}'}/addenda</span> — Broadcast addenda (A8)</span>
              </li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
