import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileCheck2, Lock, MessageSquarePlus } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from './ui/Chip';

interface Props {
  docId: string;
  myRole: 'sender' | 'recipient' | 'admin' | string;
}

export function DocumentExtrasPanel({ docId, myRole }: Props) {
  const { authFetch } = useAuth();
  const qc = useQueryClient();
  const [addAction, setAddAction] = useState<'add' | 'remove'>('add');
  const [addNote, setAddNote] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const receiptsQ = useQuery({
    queryKey: ['doc-receipts', docId],
    queryFn: () =>
      authFetch<{
        items: Array<{ id: string; verdict: string; signature_valid?: boolean; signature_algorithm?: string; created_at: string }>;
        total: number;
      }>(`/documents/${docId}/receipts`),
  });

  const sealsQ = useQuery({
    queryKey: ['doc-seals', docId],
    queryFn: () =>
      authFetch<{
        slh_dsa_available: boolean;
        items: Array<{ id: string; seq: number; algorithm: string; sealed_at: string }>;
        total: number;
      }>(`/documents/${docId}/seals`),
  });

  const addendaQ = useQuery({
    queryKey: ['doc-addenda', docId],
    queryFn: () =>
      authFetch<{
        items: Array<{
          id: string;
          signature_valid?: boolean;
          signature_algorithm?: string;
          addendum: { action: string; note: string; at: string };
        }>;
        total: number;
      }>(`/documents/${docId}/addenda`),
  });

  const signReceiptMut = useMutation({
    mutationFn: (verdict: 'verified' | 'rejected') =>
      authFetch(`/documents/${docId}/receipts`, {
        method: 'POST',
        body: JSON.stringify({ verdict }),
      }),
    onSuccess: () => {
      setErr(null);
      setMsg('Signed receipt recorded.');
      void qc.invalidateQueries({ queryKey: ['doc-receipts', docId] });
    },
    onError: (e: Error) => {
      setMsg(null);
      setErr(e.message);
    },
  });

  const addAddendumMut = useMutation({
    mutationFn: () =>
      authFetch(`/documents/${docId}/addenda`, {
        method: 'POST',
        body: JSON.stringify({ action: addAction, note: addNote.trim() }),
      }),
    onSuccess: () => {
      setErr(null);
      setAddNote('');
      setMsg('Signed broadcast addendum recorded.');
      void qc.invalidateQueries({ queryKey: ['doc-addenda', docId] });
    },
    onError: (e: Error) => {
      setMsg(null);
      setErr(e.message);
    },
  });

  const [sealStatus, setSealStatus] = useState<string | null>(null);

  const createSealMut = useMutation({
    mutationFn: () => authFetch<{ seq: number; algorithm: string }>(`/documents/${docId}/seals`, { method: 'POST' }),
    onSuccess: (res) => {
      setErr(null);
      setMsg(`Created archival seal #${res.seq} (${res.algorithm}).`);
      void qc.invalidateQueries({ queryKey: ['doc-seals', docId] });
    },
    onError: (e: Error) => {
      setMsg(null);
      setErr(e.message);
    },
  });

  const verifySealsMut = useMutation({
    mutationFn: () => authFetch<{ status: string; seal_count: number }>(`/documents/${docId}/seals/verify`),
    onSuccess: (res) => {
      setErr(null);
      setSealStatus(res.status);
    },
    onError: (e: Error) => {
      setMsg(null);
      setErr(e.message);
    },
  });

  return (
    <div className="space-y-4">
      {msg && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-800">
          {msg}
        </div>
      )}
      {err && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-semibold text-rose-800">
          {err}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        {/* A3 Receipts */}
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
              <FileCheck2 className="h-4 w-4 text-indigo-600" />
              Signed Receipts (A3)
            </div>
            <StatusChip tone="blue" label={`${receiptsQ.data?.total ?? 0}`} />
          </div>
          <div className="space-y-1.5 text-xs">
            {(receiptsQ.data?.items ?? []).length === 0 && (
              <div className="text-slate-500">No recipient receipts recorded yet.</div>
            )}
            {receiptsQ.data?.items.map((r) => (
              <div key={r.id} className="flex items-center justify-between rounded bg-slate-50 px-2.5 py-1.5">
                <StatusChip
                  tone={!r.signature_valid ? 'red' : r.verdict === 'verified' ? 'green' : 'amber'}
                  label={r.signature_valid ? r.verdict : 'signature invalid'}
                />
                <span className="font-mono text-[10px] text-slate-500">{r.created_at.slice(0, 10)}</span>
              </div>
            ))}
          </div>
          {myRole === 'recipient' && (
            <button
              type="button"
              disabled={signReceiptMut.isPending}
              onClick={() => signReceiptMut.mutate('verified')}
              className="w-full rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-semibold text-indigo-700 hover:bg-indigo-100 disabled:opacity-50"
            >
              Sign verified receipt
            </button>
          )}
        </div>

        {/* A2 Archival Seals */}
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
              <Lock className="h-4 w-4 text-emerald-600" />
              Archival Seals (A2)
            </div>
            <StatusChip
              tone={sealsQ.data?.slh_dsa_available ? 'green' : 'grey'}
              label={sealsQ.data?.slh_dsa_available ? 'SLH-DSA Ready' : 'Offline Mode'}
            />
          </div>
          <div className="space-y-1.5 text-xs">
            {(sealsQ.data?.items ?? []).length === 0 ? (
              <div className="text-slate-500">
                No long-term <span className="font-mono">SLH-DSA-SHA2-128s</span> seals attached yet.
              </div>
            ) : (
              sealsQ.data?.items.map((s) => (
                <div key={s.id} className="flex items-center justify-between rounded bg-slate-50 px-2.5 py-1.5 font-mono text-[11px]">
                  <span>#{s.seq} {s.algorithm}</span>
                  <span className="text-slate-500">{s.sealed_at.slice(0, 10)}</span>
                </div>
              ))
            )}
          </div>
          {sealsQ.data?.slh_dsa_available && (
            <div className="flex gap-1.5">
              <button
                type="button"
                disabled={createSealMut.isPending}
                onClick={() => createSealMut.mutate()}
                className="flex-1 rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-100 disabled:opacity-50"
              >
                {createSealMut.isPending ? 'Sealing…' : (sealsQ.data?.total ?? 0) > 0 ? 'Renew seal' : 'Create SLH-DSA seal'}
              </button>
              <button
                type="button"
                disabled={verifySealsMut.isPending}
                onClick={() => verifySealsMut.mutate()}
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                Verify chain
              </button>
            </div>
          )}
          {sealStatus && (
            <StatusChip
              tone={sealStatus === 'valid' ? 'green' : sealStatus === 'renewal_due' ? 'amber' : 'red'}
              label={`Chain: ${sealStatus}`}
            />
          )}
        </div>

        {/* A8 Addenda */}
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
              <MessageSquarePlus className="h-4 w-4 text-indigo-600" />
              Broadcast Addenda (A8)
            </div>
            <StatusChip tone="blue" label={`${addendaQ.data?.total ?? 0}`} />
          </div>
          <div className="space-y-1.5 text-xs">
            {(addendaQ.data?.items ?? []).length === 0 && (
              <div className="text-slate-500">No recipient addenda yet.</div>
            )}
            {addendaQ.data?.items.map((a) => (
              <div key={a.id} className="rounded bg-slate-50 px-2.5 py-1.5">
                <span className="font-mono font-semibold uppercase text-indigo-700">{a.addendum.action}: </span>
                <span className="text-slate-700">{a.addendum.note}</span>
              </div>
            ))}
          </div>
          {myRole === 'sender' && (
            <div className="flex gap-1.5">
              <select
                value={addAction}
                onChange={(e) => setAddAction(e.target.value as 'add' | 'remove')}
                aria-label="Addendum action"
                className="rounded border border-slate-200 px-1.5 py-1 text-[11px]"
              >
                <option value="add">add</option>
                <option value="remove">remove</option>
              </select>
              <input
                type="text"
                value={addNote}
                onChange={(e) => setAddNote(e.target.value)}
                placeholder="Note…"
                className="min-w-0 flex-1 rounded border border-slate-200 px-2 py-1 text-[11px]"
              />
              <button
                type="button"
                disabled={!addNote.trim() || addAddendumMut.isPending}
                onClick={() => addAddendumMut.mutate()}
                className="rounded bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white disabled:opacity-50"
              >
                Post
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
