import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { PenLine, X } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { docTypeLabel } from '../lib/documentTypes';
import { ProfileChip, StatusChip } from './ui/Chip';

interface PendingApproval {
  document_id: string;
  title: string;
  document_type: string;
  filename: string;
  size_bytes: number;
  sha256_hex: string;
  sender_name: string;
  recipients: string[];
  profile_name: string;
  prepared_at: string;
  manifest_hash_hex: string;
  approval: { threshold_t: number; allowed_roles: string[] };
  signed_roles: string[];
  my_keys: Array<{ algorithm: string; key_id: string | null; unlocked: boolean }>;
}

interface MyApprovals {
  pending: PendingApproval[];
  history: Array<{
    document_id: string;
    title: string;
    status: string;
    reject_reason: string | null;
    decided_at: string;
  }>;
}

export function useMyApprovals() {
  const { user, authFetch, hasPermission } = useAuth();
  return useQuery({
    queryKey: ['my-approvals', user?.id],
    queryFn: () => authFetch<MyApprovals>('/approvals/mine'),
    enabled: Boolean(user) && hasPermission('approval.sign'),
    refetchInterval: 15000,
  });
}

const inputCls = 'mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm';

function PendingCard({ item }: { item: PendingApproval }) {
  const { user, authFetch } = useAuth();
  const qc = useQueryClient();
  const [mode, setMode] = useState<'sign' | 'reject' | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [reason, setReason] = useState('');
  const [err, setErr] = useState<string | null>(null);

  const missing = item.my_keys.filter((k) => !k.key_id);
  const locked = item.my_keys.filter((k) => k.key_id && !k.unlocked);
  const needsPassphrase = missing.length > 0 || locked.length > 0;

  const post = <T,>(path: string, body: unknown) =>
    authFetch<T>(path, { method: 'POST', body: JSON.stringify(body) });

  const decide = useMutation({
    mutationFn: async () => {
      if (mode === 'reject') {
        return post(`/documents/${item.document_id}/approvals/reject`, {
          reason: reason.trim(),
          manifest_hash_hex: item.manifest_hash_hex,
        });
      }
      // Existing keys first, so a mistyped passphrase fails before any new key is made with it
      if (locked.length > 0) {
        await post('/keys/unlock', { key_ids: locked.map((k) => k.key_id), passphrase });
      }
      for (const k of missing) {
        const made = await post<{ id: string }>('/keys/generate', {
          purpose: 'officer_sig',
          algorithm: k.algorithm,
          passphrase,
        });
        await post('/keys/unlock', { key_ids: [made.id], passphrase });
      }
      return post(`/documents/${item.document_id}/approvals/sign`, { manifest_hash_hex: item.manifest_hash_hex });
    },
    onError: (e: Error) => setErr(e.message),
    onSuccess: () => {
      setErr(null);
      void qc.invalidateQueries({ queryKey: ['doc-approvals', item.document_id] });
    },
    onSettled: () => {
      setPassphrase('');
      void qc.invalidateQueries({ queryKey: ['my-approvals'] });
      void qc.invalidateQueries({ queryKey: ['keys'] });
    },
  });

  function open(next: 'sign' | 'reject') {
    setErr(null);
    setMode(next);
  }

  const facts: Array<[string, string]> = [
    ['File', `${item.filename} (${item.size_bytes.toLocaleString()} B)`],
    ['Prepared by', `${item.sender_name}, ${new Date(item.prepared_at).toLocaleString()}`],
    ['Going to', item.recipients.join(', ')],
    [
      'Signatures',
      `${item.signed_roles.length} so far${item.signed_roles.length ? ` (${item.signed_roles.join(', ')})` : ''}, ` +
        `${item.approval.threshold_t} of ${item.approval.allowed_roles.length} needed`,
    ],
  ];

  return (
    <article className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-base font-bold text-slate-900">{item.title}</h3>
        <StatusChip tone="blue" label={docTypeLabel(item.document_type)} />
        <ProfileChip name={item.profile_name} />
      </div>
      <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
        {facts.map(([k, v]) => (
          <div key={k}>
            <dt className="text-xs font-semibold text-slate-500">{k}</dt>
            <dd className="text-slate-900">{v}</dd>
          </div>
        ))}
        <div className="sm:col-span-2">
          <dt className="text-xs font-semibold text-slate-500">File fingerprint (SHA-256)</dt>
          <dd className="break-all font-mono text-xs text-slate-700">{item.sha256_hex}</dd>
        </div>
      </dl>

      {err && (
        <div role="alert" className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-800">
          {err}
        </div>
      )}

      {mode === null ? (
        <div className="mt-4 flex gap-2">
          <button
            type="button"
            onClick={() => open('sign')}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-700"
          >
            <PenLine className="h-4 w-4" /> Sign
          </button>
          <button
            type="button"
            onClick={() => open('reject')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-sm font-semibold text-rose-700 hover:bg-rose-100"
          >
            <X className="h-4 w-4" /> Reject
          </button>
        </div>
      ) : (
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            decide.mutate();
          }}
          className="mt-4 space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
        >
          {mode === 'reject' ? (
            <div>
              <label htmlFor={`reason-${item.document_id}`} className="text-sm font-semibold text-slate-800">
                Why are you rejecting this document?
              </label>
              <input
                id={`reason-${item.document_id}`}
                required
                minLength={3}
                maxLength={300}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                className={inputCls}
              />
              <p className="mt-1 text-xs text-slate-600">
                It goes back to the sender with your reason, and any signatures already given are removed.
              </p>
            </div>
          ) : (
            <>
              <p className="text-sm text-slate-800">You are signing this exact document as {user?.officer_role}.</p>
              {needsPassphrase && (
                <div>
                  <label htmlFor={`pass-${item.document_id}`} className="text-sm font-semibold text-slate-800">
                    {locked.length > 0 ? 'Your signing key passphrase' : 'Choose a passphrase for your new signing key'}
                  </label>
                  <input
                    id={`pass-${item.document_id}`}
                    type="password"
                    required
                    minLength={12}
                    autoComplete={locked.length > 0 ? 'current-password' : 'new-password'}
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    className={inputCls}
                  />
                  {missing.length > 0 && (
                    <p className="mt-1 text-xs text-slate-600">
                      Your personal {missing.map((k) => k.algorithm).join(' + ')} key will be created first. Use 12 or
                      more characters and remember them: you need this passphrase to sign again.
                    </p>
                  )}
                </div>
              )}
            </>
          )}
          <div className="flex gap-2">
            <button
              type="submit"
              disabled={decide.isPending}
              className={`rounded-lg px-4 py-2 text-sm font-semibold text-white disabled:opacity-50 ${
                mode === 'sign' ? 'bg-emerald-600 hover:bg-emerald-700' : 'bg-rose-600 hover:bg-rose-700'
              }`}
            >
              {decide.isPending ? 'Working…' : mode === 'sign' ? 'Sign document' : 'Reject document'}
            </button>
            <button
              type="button"
              onClick={() => setMode(null)}
              className="rounded-lg border border-slate-200 bg-white px-4 py-2 text-sm font-medium text-slate-700"
            >
              Cancel
            </button>
          </div>
        </form>
      )}
    </article>
  );
}

/** Documents waiting for this officer, and what they decided before (A3). */
export function OfficerInbox() {
  const q = useMyApprovals();
  if (q.error) {
    return (
      <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
        {q.error.message}
      </div>
    );
  }
  if (!q.data) return <p className="text-sm text-slate-500">Loading approvals…</p>;
  return (
    <div className="space-y-6">
      {q.data.pending.length === 0 && (
        <p className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500">
          Nothing is waiting for your signature.
        </p>
      )}
      {q.data.pending.map((p) => (
        <PendingCard key={`${p.document_id}-${p.manifest_hash_hex}`} item={p} />
      ))}
      {q.data.history.length > 0 && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="text-base font-bold text-slate-900">Your past decisions</h2>
          <ul className="mt-3 divide-y divide-slate-100">
            {q.data.history.map((h) => (
              <li key={h.document_id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                <div>
                  <Link to={`/documents/${h.document_id}`} className="font-semibold text-indigo-700 hover:underline">
                    {h.title}
                  </Link>
                  {h.reject_reason && <span className="ml-2 text-slate-600">“{h.reject_reason}”</span>}
                </div>
                <div className="flex items-center gap-3 text-xs text-slate-500">
                  {new Date(h.decided_at).toLocaleString()}
                  <StatusChip
                    tone={h.status === 'SIGNED' ? 'green' : 'red'}
                    label={h.status === 'SIGNED' ? 'Signed' : 'Rejected'}
                  />
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
