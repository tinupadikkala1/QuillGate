import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Download, KeyRound, ShieldCheck, XCircle } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from './ui/Chip';

interface ShareCard {
  set_id: string;
  index: number;
  threshold_t: number;
  total_n: number;
  share_b64u: string;
  [k: string]: unknown;
}

interface RecoverySetRow {
  id: string;
  label: string;
  threshold_t: number;
  total_n: number;
  signing_algorithm: string;
  merkle_root_hex: string;
  created_at: string;
}

export function KeyRecoveryPanel() {
  const { authFetch } = useAuth();
  const qc = useQueryClient();
  const [label, setLabel] = useState('Institution Cold Recovery');
  const [thresholdT, setThresholdT] = useState(2);
  const [totalN, setTotalN] = useState(3);
  const [cards, setCards] = useState<ShareCard[] | null>(null);
  const [activeSetId, setActiveSetId] = useState<string>('');
  const [verifyMsg, setVerifyMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [reconstructMsg, setReconstructMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const setsQ = useQuery({
    queryKey: ['keys', 'recovery', 'sets'],
    queryFn: () => authFetch<{ items: RecoverySetRow[]; total: number }>('/keys/recovery/sets'),
  });

  const doSplit = async () => {
    setErr(null);
    setVerifyMsg(null);
    setReconstructMsg(null);
    try {
      const res = await authFetch<{ metadata: { set_id: string }; share_cards: ShareCard[] }>('/keys/recovery/split', {
        method: 'POST',
        body: JSON.stringify({ label, threshold_t: thresholdT, total_n: totalN }),
      });
      setCards(res.share_cards);
      setActiveSetId(res.metadata.set_id);
      void qc.invalidateQueries({ queryKey: ['keys', 'recovery', 'sets'] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Split failed (unlock an institution sig key first).');
    }
  };

  const downloadShare = (card: ShareCard) => {
    const blob = new Blob([JSON.stringify(card, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `pqdx-recovery-share-${card.index}-of-${card.total_n}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const verifyFirst = async (card: ShareCard) => {
    setErr(null);
    try {
      const res = await authFetch<{ valid: boolean; merkle_valid: boolean; signature_valid: boolean; reason: string }>(
        '/keys/recovery/verify-share',
        { method: 'POST', body: JSON.stringify({ share_card: card }) }
      );
      setVerifyMsg({
        ok: res.valid,
        text: `Share #${card.index}: ${res.valid ? 'VALID' : 'INVALID'} (merkle=${String(res.merkle_valid)}, sig=${String(res.signature_valid)}, ${res.reason})`,
      });
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Verify failed');
    }
  };

  const testReconstruct = async () => {
    if (!cards || !activeSetId) return;
    setErr(null);
    try {
      const subset = cards.slice(0, thresholdT);
      const res = await authFetch<{ ok: boolean; reason: string; secret_sha256_hex?: string }>('/keys/recovery/reconstruct', {
        method: 'POST',
        body: JSON.stringify({ set_id: activeSetId, share_cards: subset }),
      });
      setReconstructMsg({
        ok: res.ok,
        text: res.ok
          ? `Reconstructed using ${subset.length}-of-${cards.length} shares (SHA-256: ${res.secret_sha256_hex?.slice(0, 16)}…)`
          : `Failed: ${res.reason}`,
      });
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Reconstruct failed');
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-2 text-base font-bold text-slate-900">
            <KeyRound className="h-4 w-4 text-indigo-600" />
            Quantum-Safe Key Recovery Shares (R6: PQ-VSS-Lite)
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            Splits a 32-byte recovery secret via Shamir <code>(t, n)</code> over <code>GF(2⁸)</code> with salted
            SHA-256 Merkle share commitments (no discrete-log Feldman groups). Share bytes are never stored in the DB.
          </p>
        </div>
        <StatusChip tone="blue" label="Shamir + Merkle" />
      </div>

      <div className="flex flex-wrap items-end gap-3 text-xs">
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">Set Label</span>
          <input type="text" value={label} onChange={(e) => setLabel(e.target.value)} className="w-56 rounded-lg border border-slate-300 px-3 py-1.5" />
        </label>
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">Threshold (t)</span>
          <input type="number" min={2} max={totalN} value={thresholdT} onChange={(e) => setThresholdT(Math.max(2, Math.min(totalN, Number(e.target.value) || 2)))} className="w-20 rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono" />
        </label>
        <label className="space-y-1">
          <span className="font-semibold text-slate-600">Total Shares (n)</span>
          <input type="number" min={2} max={10} value={totalN} onChange={(e) => setTotalN(Math.max(2, Math.min(10, Number(e.target.value) || 3)))} className="w-20 rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono" />
        </label>
        <button type="button" onClick={() => void doSplit()} className="rounded-lg bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700">
          Split Fresh Secret ({thresholdT}-of-{totalN})
        </button>
      </div>

      {err && <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{err}</div>}
      {verifyMsg && (
        <div className={`flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold ${verifyMsg.ok ? 'border-emerald-200 bg-emerald-50 text-emerald-800' : 'border-rose-200 bg-rose-50 text-rose-800'}`}>
          {verifyMsg.ok ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
          {verifyMsg.text}
        </div>
      )}
      {reconstructMsg && (
        <div className={`flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold ${reconstructMsg.ok ? 'border-emerald-200 bg-emerald-50 text-emerald-800' : 'border-rose-200 bg-rose-50 text-rose-800'}`}>
          <ShieldCheck className="h-4 w-4" />
          {reconstructMsg.text}
        </div>
      )}

      {cards && (
        <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-bold text-slate-800">
              One-Time Issued Share Cards (download &amp; store offline)
            </span>
            <button type="button" onClick={() => void testReconstruct()} className="rounded-lg bg-emerald-600 px-3 py-1 text-xs font-semibold text-white hover:bg-emerald-700">
              Test Reconstruct ({thresholdT}-of-{cards.length})
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            {cards.map((c) => (
              <div key={c.index} className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs">
                <span className="font-mono font-bold text-slate-800">Share #{c.index}</span>
                <button type="button" onClick={() => void verifyFirst(c)} className="rounded bg-indigo-50 px-2 py-0.5 text-[11px] font-semibold text-indigo-700 hover:bg-indigo-100">
                  Verify
                </button>
                <button type="button" onClick={() => downloadShare(c)} className="inline-flex items-center gap-1 rounded bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-200">
                  <Download className="h-3 w-3" /> JSON
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {(setsQ.data?.items ?? []).length > 0 && (
        <div className="border-t border-slate-100 pt-3">
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Persisted Recovery Sets (Metadata Only)
          </div>
          <div className="space-y-1.5 text-xs">
            {(setsQ.data?.items ?? []).map((s) => (
              <div key={s.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 px-3 py-2">
                <span className="font-semibold text-slate-800">{s.label}</span>
                <span className="font-mono text-[11px] text-slate-500">
                  {s.threshold_t}-of-{s.total_n} · root {s.merkle_root_hex.slice(0, 12)}… · {s.signing_algorithm}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
