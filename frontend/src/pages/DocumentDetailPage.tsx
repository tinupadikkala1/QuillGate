import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { CheckCircle2, XCircle, ShieldCheck, Download, Ban, Send, RotateCcw } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE } from '../api/client';
import { ProfileChip, StatusChip } from '../components/ui/Chip';
import { ApprovalsPanel, useDocApprovals } from '../components/ApprovalsPanel';
import { DocumentExtrasPanel } from '../components/DocumentExtrasPanel';

interface CheckItem {
  id: string;
  name: string;
  status: 'pass' | 'fail' | 'warn' | 'skipped' | 'not_applicable';
  detail: string;
}

interface DocDetail {
  id: string;
  title: string;
  document_type: string;
  original_filename: string;
  size_bytes: number;
  sha256_hex: string;
  status: string;
  sender: { id: string; name: string };
  profile: { id: number; name: string } | null;
  sent_at: string | null;
  draft_available: boolean;
  my_role: 'sender' | 'recipient' | 'observer';
  recipients: Array<{ institution: { id: string; name: string }; status: string }>;
}

interface VerifyRes {
  overall: 'verified' | 'failed';
  summary: string;
  duration_ms: number;
  checks: CheckItem[];
}

export function DocumentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user, accessToken, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const [err, setErr] = useState<string | null>(null);
  const [verifyRes, setVerifyRes] = useState<VerifyRes | null>(null);
  const [revokeText, setRevokeText] = useState('');
  const [showRevoke, setShowRevoke] = useState(false);

  const docQuery = useQuery({
    queryKey: ['document', id],
    queryFn: () => authFetch<DocDetail>(`/documents/${id}`),
    enabled: Boolean(user && id),
  });

  const acceptMutation = useMutation({
    mutationFn: () => authFetch(`/documents/${id}/accept`, { method: 'POST' }),
    onSuccess: () => {
      setErr(null);
      void qc.invalidateQueries({ queryKey: ['document', id] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const verifyMutation = useMutation({
    mutationFn: () => authFetch<VerifyRes>(`/documents/${id}/verify`, { method: 'POST' }),
    onSuccess: (res) => {
      setVerifyRes(res);
      setErr(null);
      void qc.invalidateQueries({ queryKey: ['document', id] });
    },
    onError: (e: Error & { code?: string }) => {
      if (e.code === 'KEY_LOCKED') {
        setErr('Unlock your decryption (KEM) key in Keys & Directory first, then verify again.');
      } else {
        setErr(e.message);
      }
    },
  });

  const sendMutation = useMutation({
    mutationFn: () => authFetch(`/documents/${id}/send`, { method: 'POST' }),
    onSuccess: () => {
      setErr(null);
      void qc.invalidateQueries({ queryKey: ['document', id] });
      void qc.invalidateQueries({ queryKey: ['doc-approvals', id] });
    },
    onError: (e: Error & { code?: string }) =>
      setErr(
        e.code === 'KEY_LOCKED'
          ? 'Your signing key is locked. Unlock it in Keys & Directory, then send again.'
          : e.message,
      ),
  });

  // The last officer's decision changes the document's status, so reload it when that happens
  const approvalStatus = useDocApprovals(id).data?.status;
  useEffect(() => {
    if (approvalStatus) void qc.invalidateQueries({ queryKey: ['document', id] });
  }, [approvalStatus, id, qc]);

  const revokeMutation = useMutation({
    mutationFn: () =>
      authFetch(`/documents/${id}/revoke`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'sender_withdrawn', confirm_text: revokeText }),
      }),
    onSuccess: () => {
      setShowRevoke(false);
      setRevokeText('');
      void qc.invalidateQueries({ queryKey: ['document', id] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  async function handleDownload() {
    if (!id || !accessToken) return;
    const res = await fetch(`${API_BASE}/documents/${id}/plaintext`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) {
      const b = await res.json().catch(() => ({}));
      setErr(b?.error?.message ?? 'Download failed.');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = docQuery.data?.original_filename ?? 'document';
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleExportBundle() {
    if (!id || !accessToken) return;
    setErr(null);
    const res = await fetch(`${API_BASE}/documents/${id}/bundle`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) {
      const b = await res.json().catch(() => ({}));
      setErr(b?.error?.message ?? 'Bundle export failed.');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `evidence-bundle-${id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const doc = docQuery.data;
  if (!doc) return <div className="p-6 text-sm text-slate-500">Loading document…</div>;

  const canSendDocs = doc.my_role === 'sender' && hasPermission('doc.send');
  const myRec = doc.recipients.find((r) => r.institution.id === user?.institution.id);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">{doc.title}</h1>
            {doc.profile && <ProfileChip name={doc.profile.name} />}
            <StatusChip
              tone={doc.status === 'REVOKED' ? 'red' : doc.status === 'SENT' ? 'green' : 'blue'}
              label={doc.status}
            />
          </div>
          <p className="mt-1 font-mono text-xs text-slate-500">
            SHA-256: {doc.sha256_hex}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {canSendDocs && doc.status === 'READY' && (
            <button
              type="button"
              disabled={sendMutation.isPending}
              onClick={() => sendMutation.mutate()}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
            >
              <Send className="h-4 w-4" /> {sendMutation.isPending ? 'Sending…' : 'Send Securely'}
            </button>
          )}
          {canSendDocs && doc.draft_available && ['UPLOADED', 'AWAITING_APPROVAL', 'READY'].includes(doc.status) && (
            <Link
              to={`/documents/new?resume=${doc.id}`}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-800 hover:bg-slate-50"
            >
              <RotateCcw className="h-4 w-4" /> {doc.status === 'UPLOADED' ? 'Prepare to Send' : 'Prepare Again'}
            </Link>
          )}
          {(doc.status === 'SENT' || doc.status === 'REVOKED') && (
            <button
              type="button"
              onClick={() => void handleExportBundle()}
              className="inline-flex items-center gap-2 rounded-lg border border-indigo-200 bg-indigo-50 px-4 py-2 text-sm font-semibold text-indigo-700 hover:bg-indigo-100"
            >
              <Download className="h-4 w-4" /> Export Bundle (E3)
            </button>
          )}
          {doc.my_role === 'recipient' && myRec?.status === 'DELIVERED' && doc.status !== 'REVOKED' && (
            <button
              type="button"
              onClick={() => acceptMutation.mutate()}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
            >
              Accept Document
            </button>
          )}
          {doc.my_role === 'recipient' &&
            myRec &&
            ['ACCEPTED', 'VERIFIED', 'VERIFICATION_FAILED'].includes(myRec.status) && (
              <button
                type="button"
                onClick={() => verifyMutation.mutate()}
                disabled={verifyMutation.isPending}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-700"
              >
                <ShieldCheck className="h-4 w-4" />
                {verifyMutation.isPending ? 'Verifying…' : 'Verify Now'}
              </button>
            )}
          {doc.my_role === 'recipient' && myRec?.status === 'VERIFIED' && doc.status !== 'REVOKED' && (
            <button
              type="button"
              onClick={() => void handleDownload()}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-800 hover:bg-slate-50"
            >
              <Download className="h-4 w-4" /> Download Plaintext
            </button>
          )}
          {(doc.my_role === 'sender' || user?.role === 'platform_admin') && hasPermission('doc.revoke') && doc.status !== 'REVOKED' && (
            <button
              type="button"
              onClick={() => setShowRevoke(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-sm font-semibold text-rose-700 hover:bg-rose-100"
            >
              <Ban className="h-4 w-4" /> Revoke
            </button>
          )}
        </div>
      </div>

      {err && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {err}
        </div>
      )}

      {verifyRes && (
        <div
          className={`rounded-xl border p-5 shadow-sm ${
            verifyRes.overall === 'verified'
              ? 'border-emerald-200 bg-emerald-50/60'
              : 'border-rose-200 bg-rose-50/60'
          }`}
        >
          <div className="flex items-center gap-2">
            {verifyRes.overall === 'verified' ? (
              <CheckCircle2 className="h-5 w-5 text-emerald-700" />
            ) : (
              <XCircle className="h-5 w-5 text-rose-700" />
            )}
            <span className="text-sm font-bold text-slate-900">
              {verifyRes.overall === 'verified' ? 'Verified' : 'Not Verified'} ({verifyRes.duration_ms} ms)
            </span>
          </div>
          <p className="mt-1.5 text-sm text-slate-800">{verifyRes.summary}</p>
          <div className="mt-4 grid gap-2 sm:grid-cols-2">
            {verifyRes.checks.map((c) => (
              <div key={c.id} className="flex items-start justify-between gap-2 rounded-lg border border-white bg-white/90 px-3 py-2 text-xs">
                <div>
                  <span className="font-mono font-bold text-slate-700">{c.id}</span>{' '}
                  <span className="font-medium text-slate-900">{c.name}</span>
                  <div className="text-slate-500">{c.detail}</div>
                </div>
                <StatusChip
                  tone={c.status === 'pass' ? 'green' : c.status === 'fail' ? 'red' : c.status === 'warn' ? 'amber' : 'grey'}
                  label={c.status}
                />
              </div>
            ))}
          </div>
        </div>
      )}

      <ApprovalsPanel docId={doc.id} />

      <DocumentExtrasPanel docId={doc.id} myRole={doc.my_role} />

      {showRevoke && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-md rounded-xl bg-white p-6 shadow-xl">
            <h3 className="text-base font-bold text-slate-900">Revoke Document?</h3>
            <p className="mt-1 text-xs text-slate-600">
              Recipients will no longer be able to verify or download this document. Already downloaded copies cannot be recalled.
            </p>
            <input
              value={revokeText}
              onChange={(e) => setRevokeText(e.target.value)}
              placeholder="Type REVOKE to confirm"
              className="mt-3 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowRevoke(false)}
                className="rounded-lg border border-slate-200 px-3 py-1.5 text-sm"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={revokeText !== 'REVOKE'}
                onClick={() => revokeMutation.mutate()}
                className="rounded-lg bg-rose-600 px-4 py-1.5 text-sm font-semibold text-white disabled:opacity-50"
              >
                Confirm Revoke
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
