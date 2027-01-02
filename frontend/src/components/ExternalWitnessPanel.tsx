import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Anchor, Copy, Download, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE } from '../api/client';
import { StatusChip } from './ui/Chip';

interface AnchorRow {
  id: string;
  target_type: string;
  target_id: string;
  digest_hex: string;
  provider: string;
  status: string;
  created_at: string;
}

export function ExternalWitnessPanel() {
  const { user, authFetch, accessToken } = useAuth();
  const qc = useQueryClient();
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const cpQ = useQuery({
    queryKey: ['tlog', 'c2sp-checkpoint'],
    queryFn: async () => {
      const res = await fetch(`${API_BASE}/tlog/witness/checkpoint`);
      if (!res.ok) throw new Error('No STH checkpoint available yet.');
      return res.json() as Promise<{ origin: string; tree_size: number; root_hex: string; checkpoint_note: string }>;
    },
  });

  const anchorsQ = useQuery({
    queryKey: ['tlog', 'anchors'],
    queryFn: () => authFetch<{ items: AnchorRow[]; total: number }>('/tlog/anchors'),
    enabled: !!user,
  });

  const recordCheckpoint = async () => {
    if (!cpQ.data) return;
    setErr(null);
    setMsg(null);
    try {
      const res = await authFetch<{ reason: string; tree_size: number }>('/tlog/witness/add-checkpoint', {
        method: 'POST',
        body: JSON.stringify({ note: cpQ.data.checkpoint_note }),
      });
      setMsg(`C2SP witness accepted checkpoint (tree_size=${res.tree_size}, reason=${res.reason}).`);
      void qc.invalidateQueries({ queryKey: ['tlog', 'anchors'] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Checkpoint rejected');
    }
  };

  const anchorOts = async () => {
    setErr(null);
    setMsg(null);
    try {
      const res = await authFetch<{ id: string; status: string; tree_size: number }>('/tlog/sth/anchor-ots', {
        method: 'POST',
      });
      setMsg(`Submitted STH (tree_size=${res.tree_size}) to OpenTimestamps (status=${res.status}).`);
      void qc.invalidateQueries({ queryKey: ['tlog', 'anchors'] });
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'OpenTimestamps calendar unreachable (503 fail-closed).');
    }
  };

  const downloadOts = async (anchorId: string, digest: string) => {
    try {
      const res = await fetch(`${API_BASE}/tlog/anchors/${anchorId}/ots`, {
        headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
      });
      if (!res.ok) throw new Error('Receipt not available');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `sth-${digest.slice(0, 12)}.ots`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Download failed');
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-2 text-base font-bold text-slate-900">
            <Anchor className="h-4 w-4 text-indigo-600" />
            External C2SP Witness &amp; OpenTimestamps Anchoring (R7)
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            Canonical C2SP <code>tlog-witness</code> checkpoint note with rollback/fork rejection, plus \$0 Bitcoin
            proof-of-work timestamp anchoring via OpenTimestamps (fails closed <code>503</code> when offline).
          </p>
        </div>
        <StatusChip tone="blue" label="C2SP · OTS ($0)" />
      </div>

      {cpQ.data && (
        <div className="space-y-2">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-600">
            <span>Current C2SP Checkpoint Note</span>
            <button
              type="button"
              onClick={() => void navigator.clipboard?.writeText(cpQ.data!.checkpoint_note)}
              className="inline-flex items-center gap-1 text-indigo-600 hover:underline"
            >
              <Copy className="h-3 w-3" /> Copy
            </button>
          </div>
          <pre className="rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300 overflow-x-auto">
            {cpQ.data.checkpoint_note}
          </pre>
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={!cpQ.data}
          onClick={() => void recordCheckpoint()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          Record &amp; Verify C2SP Checkpoint
        </button>
        <button
          type="button"
          disabled={!cpQ.data}
          onClick={() => void anchorOts()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-1.5 text-xs font-semibold text-emerald-800 hover:bg-emerald-100 disabled:opacity-50"
        >
          <Anchor className="h-3.5 w-3.5" />
          Anchor STH (OpenTimestamps)
        </button>
      </div>

      {err && <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{err}</div>}
      {msg && <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">{msg}</div>}

      {(anchorsQ.data?.items ?? []).length > 0 && (
        <div className="border-t border-slate-100 pt-3 space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Persisted External Anchors
          </div>
          {(anchorsQ.data?.items ?? []).map((a) => (
            <div key={a.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 px-3 py-2 text-xs">
              <div className="flex items-center gap-2">
                <StatusChip tone={a.provider === 'ots' ? 'amber' : 'green'} label={a.provider.toUpperCase()} />
                <span className="font-mono text-[11px] text-slate-700">{a.target_id} · {a.digest_hex.slice(0, 12)}…</span>
                <StatusChip tone="grey" label={a.status} />
              </div>
              {a.provider === 'ots' && (
                <button
                  type="button"
                  onClick={() => void downloadOts(a.id, a.digest_hex)}
                  className="inline-flex items-center gap-1 rounded bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-200"
                >
                  <Download className="h-3 w-3" /> .ots
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
