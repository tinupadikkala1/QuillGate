import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Download,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { apiFetch } from '../api/client';
import { StatusChip } from '../components/ui/Chip';

interface EpochItem {
  epoch_no: number;
  first_seq: number;
  last_seq: number;
  leaf_count: number;
  merkle_root_hex: string;
  prev_epoch_root_hex: string;
  chain_head_hex: string;
  sealed_at: string;
  trigger: string;
  signing_key_id: string;
  signature_b64u: string;
  signature_valid: boolean;
}

interface EpochStatus {
  sealed_epochs: number;
  sealed_through_seq: number;
  pending_entries: number;
  last_sealed_at: string | null;
}

interface VerifyEpochsResult {
  ok: boolean;
  epochs_checked: number;
  entries_checked: number;
  first_bad_epoch: number | null;
  reason: string | null;
  duration_ms: number;
}

interface ProofBundle {
  event: Record<string, unknown>;
  seal: Record<string, unknown>;
  seal_signature_b64u: string;
  seal_signing_key_id: string;
  proof: Record<string, unknown>;
}

interface ProofCheck {
  id: string;
  name: string;
  status: string;
  detail: string;
}

interface VerifyProofResult {
  verdict: string;
  checks: ProofCheck[];
}

function shortHex(h: string): string {
  return h.length > 18 ? `${h.slice(0, 10)}…${h.slice(-6)}` : h;
}

export function AuditSealsPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const [searchParams] = useSearchParams();

  const [seqInput, setSeqInput] = useState(searchParams.get('seq') ?? '');
  const [activeProof, setActiveProof] = useState<ProofBundle | null>(null);
  const [proofError, setProofError] = useState<string | null>(null);
  const [proofCheckRes, setProofCheckRes] = useState<VerifyProofResult | null>(null);
  const [tamperedMode, setTamperedMode] = useState(false);

  const canView = !!user && (hasPermission('audit.view_all') || hasPermission('audit.view_own'));
  const canVerify = hasPermission('audit.verify');
  const canSeal = hasPermission('audit.seal');

  const statusQ = useQuery({
    queryKey: ['audit-epoch-status'],
    queryFn: () => authFetch<EpochStatus>('/audit/epochs/status'),
    enabled: canView,
  });

  const epochsQ = useQuery({
    queryKey: ['audit-epochs'],
    queryFn: () => authFetch<{ items: EpochItem[]; total: number }>('/audit/epochs?limit=50'),
    enabled: canView,
  });

  const verifyAllMut = useMutation({
    mutationFn: () => authFetch<VerifyEpochsResult>('/audit/epochs/verify'),
  });

  const sealMut = useMutation({
    mutationFn: () =>
      authFetch<{ sealed: Array<{ epoch_no: number }>; pending_entries: number }>('/audit/epochs/seal', {
        method: 'POST',
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['audit-epochs'] });
      void qc.invalidateQueries({ queryKey: ['audit-epoch-status'] });
      void qc.invalidateQueries({ queryKey: ['audit-log'] });
    },
  });

  const verifyProofPublic = async (bundle: ProofBundle, isTampered: boolean) => {
    const res = await apiFetch<VerifyProofResult>('/public/verify-audit-proof', {
      method: 'POST',
      body: JSON.stringify({ proof: bundle }),
    });
    setProofCheckRes(res);
    setTamperedMode(isTampered);
  };

  const fetchProofForSeq = async (seqVal: string) => {
    setProofError(null);
    setProofCheckRes(null);
    setTamperedMode(false);
    const n = Number(seqVal);
    if (!Number.isInteger(n) || n < 1) {
      setProofError('Enter a positive integer sequence number.');
      return;
    }
    try {
      const bundle = await authFetch<ProofBundle>(`/audit/epochs/proof?seq=${n}`);
      setActiveProof(bundle);
      await verifyProofPublic(bundle, false);
    } catch (err) {
      setActiveProof(null);
      setProofError(err instanceof Error ? err.message : 'Failed to fetch proof.');
    }
  };

  useEffect(() => {
    const s = searchParams.get('seq');
    if (s && canView) {
      setSeqInput(s);
      void fetchProofForSeq(s);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, canView]);

  const handleCheat = async () => {
    if (!activeProof) return;
    const clone: ProofBundle = JSON.parse(JSON.stringify(activeProof));
    const ev = clone.event as { event_type?: string; payload?: Record<string, unknown> };
    ev.event_type = `${ev.event_type ?? 'event'}.TAMPERED`;
    await verifyProofPublic(clone, true);
  };

  const handleDownloadProof = () => {
    if (!activeProof) return;
    const seq = (activeProof.event as { seq?: number }).seq ?? 'event';
    const blob = new Blob([JSON.stringify(activeProof, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `audit-proof-seq-${seq}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!user) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        <Lock className="mx-auto h-8 w-8 text-slate-400" />
        <h1 className="mt-2 text-lg font-bold text-slate-900">Sign in required</h1>
        <p className="mt-1 text-sm text-slate-600">Sign in to inspect Merkle epoch seals and prove audit events.</p>
        <Link
          to="/login"
          className="mt-4 inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
        >
          Go to sign in
        </Link>
      </div>
    );
  }

  const epochs = epochsQ.data?.items ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Audit Epoch Seals (A9)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Contiguous ranges of audit entries are committed into Merkle trees and signed by the platform key.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/audit"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm hover:bg-slate-50"
          >
            Back to Audit Log
          </Link>
          {canVerify && (
            <button
              type="button"
              onClick={() => verifyAllMut.mutate()}
              disabled={verifyAllMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-xs font-semibold text-indigo-700 hover:bg-indigo-100 disabled:opacity-60"
            >
              {verifyAllMut.isPending ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              Verify all seals
            </button>
          )}
          {canSeal && (
            <button
              type="button"
              onClick={() => sealMut.mutate()}
              disabled={sealMut.isPending || (statusQ.data?.pending_entries ?? 0) === 0}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              <Lock className="h-3.5 w-3.5" />
              {sealMut.isPending ? 'Sealing…' : `Seal now (${statusQ.data?.pending_entries ?? 0} pending)`}
            </button>
          )}
        </div>
      </div>

      {verifyAllMut.data && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 text-sm ${
            verifyAllMut.data.ok
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          <div className="flex items-center gap-2 font-semibold">
            {verifyAllMut.data.ok ? (
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-rose-600" />
            )}
            {verifyAllMut.data.ok
              ? `Verified ${verifyAllMut.data.epochs_checked} epoch(s) and ${verifyAllMut.data.entries_checked} entries in ${verifyAllMut.data.duration_ms} ms.`
              : `Verification failed at epoch #${verifyAllMut.data.first_bad_epoch}: ${verifyAllMut.data.reason}.`}
          </div>
          <StatusChip tone={verifyAllMut.data.ok ? 'green' : 'red'} label={verifyAllMut.data.ok ? 'PASS' : 'FAIL'} />
        </div>
      )}

      {/* Prove an event panel */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h2 className="text-base font-bold text-slate-900">Prove an event (AP-01 … AP-05)</h2>
        <p className="mt-1 text-xs text-slate-600">
          Look up any sealed sequence number to generate and verify its standalone Merkle inclusion proof against the
          public verification endpoint.
        </p>

        <form
          className="mt-4 flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void fetchProofForSeq(seqInput);
          }}
        >
          <div className="relative w-56">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="number"
              min={1}
              value={seqInput}
              onChange={(e) => setSeqInput(e.target.value)}
              placeholder="Audit seq (e.g. 1)"
              className="w-full rounded-lg border border-slate-200 py-1.5 pl-9 pr-3 text-sm focus:border-indigo-400 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
          >
            Generate &amp; verify proof
          </button>
          {activeProof && (
            <>
              <button
                type="button"
                onClick={() => void handleCheat()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-semibold text-amber-800 hover:bg-amber-100"
              >
                <AlertTriangle className="h-3.5 w-3.5" />
                Try to cheat (tamper event)
              </button>
              <button
                type="button"
                onClick={() => void verifyProofPublic(activeProof, false)}
                className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                Restore original
              </button>
              <button
                type="button"
                onClick={handleDownloadProof}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                <Download className="h-3.5 w-3.5" />
                Download proof JSON
              </button>
            </>
          )}
        </form>

        {proofError && (
          <div className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-800">
            {proofError}
          </div>
        )}

        {proofCheckRes && (
          <div className="mt-4 space-y-3">
            <div
              className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-4 py-2.5 text-xs font-semibold ${
                proofCheckRes.verdict === 'VERIFIED'
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                  : 'border-rose-200 bg-rose-50 text-rose-800'
              }`}
            >
              <span>
                {tamperedMode ? 'Tampered proof submitted — ' : 'Public proof verifier verdict: '}
                {proofCheckRes.verdict}
              </span>
              <StatusChip
                tone={proofCheckRes.verdict === 'VERIFIED' ? 'green' : 'red'}
                label={tamperedMode ? `TAMPER ${proofCheckRes.verdict}` : proofCheckRes.verdict}
              />
            </div>

            <div className="grid gap-2 md:grid-cols-2 lg:grid-cols-3">
              {proofCheckRes.checks.map((c) => (
                <div key={c.id} className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-slate-800">{c.id}</span>
                    <StatusChip
                      tone={c.status === 'pass' ? 'green' : c.status === 'fail' ? 'red' : 'amber'}
                      label={c.status}
                    />
                  </div>
                  <div className="mt-1 text-xs font-semibold text-slate-700">{c.name}</div>
                  <div className="mt-0.5 text-[11px] text-slate-500">{c.detail}</div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Epoch timeline */}
      <div className="space-y-3">
        <h2 className="text-base font-bold text-slate-900">Epoch Timeline</h2>
        {epochsQ.isLoading && <div className="text-sm text-slate-500">Loading epochs…</div>}
        {!epochsQ.isLoading && epochs.length === 0 && (
          <div className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500">
            No sealed epochs yet. Click <strong>Seal now</strong> to commit pending audit entries into epoch #1.
          </div>
        )}
        <div className="grid gap-4 md:grid-cols-2">
          {epochs.map((ep) => (
            <div key={ep.epoch_no} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-indigo-50 text-xs font-bold text-indigo-700">
                    #{ep.epoch_no}
                  </span>
                  <div>
                    <div className="text-sm font-bold text-slate-900">
                      Seq #{ep.first_seq} – #{ep.last_seq}
                    </div>
                    <div className="text-[11px] text-slate-500">
                      {ep.leaf_count} leaves · trigger: <span className="font-mono">{ep.trigger}</span>
                    </div>
                  </div>
                </div>
                <StatusChip
                  tone={ep.signature_valid ? 'green' : 'red'}
                  label={ep.signature_valid ? 'Signature Valid' : 'Signature Invalid'}
                />
              </div>
              <dl className="mt-3 space-y-1.5 rounded-lg bg-slate-50 p-3 font-mono text-[11px]">
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">merkle_root</dt>
                  <dd className="text-slate-800">{shortHex(ep.merkle_root_hex)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">prev_root</dt>
                  <dd className="text-slate-600">{shortHex(ep.prev_epoch_root_hex)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">chain_head</dt>
                  <dd className="text-slate-600">{shortHex(ep.chain_head_hex)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">sealed_at</dt>
                  <dd className="text-slate-600">{ep.sealed_at.replace('T', ' ').slice(0, 19)}Z</dd>
                </div>
              </dl>
              <div className="mt-3 flex justify-end">
                <button
                  type="button"
                  onClick={() => {
                    const s = String(ep.first_seq);
                    setSeqInput(s);
                    void fetchProofForSeq(s);
                  }}
                  className="text-xs font-semibold text-indigo-600 hover:underline"
                >
                  Prove seq #{ep.first_seq} →
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
