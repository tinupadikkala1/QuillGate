import { useQuery } from '@tanstack/react-query';
import { Users } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from './ui/Chip';

interface ApprovalItem {
  id: string;
  officer_name: string | null;
  officer_role: string;
  status: 'PENDING' | 'SIGNED' | 'REJECTED';
  reject_reason: string | null;
  decided_at: string | null;
}

export interface DocApprovals {
  status: string;
  approval: { policy_id: string; threshold_t: number; allowed_roles: string[] } | null;
  items: ApprovalItem[];
  threshold: { ok: boolean; distinct_roles: number; required: number } | null;
}

/** Approval state of one document; refreshes by itself while officers are still deciding. */
export function useDocApprovals(docId: string | undefined) {
  const { user, authFetch } = useAuth();
  return useQuery({
    queryKey: ['doc-approvals', docId],
    queryFn: () => authFetch<DocApprovals>(`/documents/${docId}/approvals`),
    enabled: Boolean(user && docId),
    refetchInterval: (q) => (q.state.data?.status === 'AWAITING_APPROVAL' ? 5000 : false),
  });
}

const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '');

/** Officer seats and progress for a document that needs approval (A3). Renders nothing otherwise. */
export function ApprovalsPanel({ docId }: { docId: string }) {
  const { data } = useDocApprovals(docId);
  if (!data) return null;

  const rejected = data.items.find((i) => i.status === 'REJECTED');
  if (!data.approval) {
    if (!rejected) return null;
    return (
      <section className="rounded-xl border border-rose-200 bg-rose-50 p-5 text-sm text-rose-900 shadow-sm">
        <h2 className="font-bold">Rejected by {rejected.officer_role}</h2>
        {rejected.reject_reason && <p className="mt-1">“{rejected.reject_reason}”</p>}
        <p className="mt-1 text-xs text-rose-700">
          {[rejected.officer_name, when(rejected.decided_at)].filter(Boolean).join(' · ')}
        </p>
      </section>
    );
  }

  const { allowed_roles: roles, threshold_t: needed } = data.approval;
  const signedCount = data.threshold?.distinct_roles ?? 0;
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-base font-bold text-slate-900">
          <Users className="h-4 w-4 text-indigo-600" /> Officer Approvals (A3)
        </h2>
        <StatusChip
          tone={data.threshold?.ok ? 'green' : 'amber'}
          label={`${signedCount} signed, ${needed} of ${roles.length} needed`}
        />
      </div>
      <div
        role="progressbar"
        aria-label="Approvals collected"
        aria-valuenow={Math.min(signedCount, needed)}
        aria-valuemin={0}
        aria-valuemax={needed}
        className="mt-3 h-2 overflow-hidden rounded-full bg-slate-100"
      >
        <div
          className={`h-full rounded-full ${data.threshold?.ok ? 'bg-emerald-500' : 'bg-amber-400'}`}
          style={{ width: `${Math.min(100, (signedCount / needed) * 100)}%` }}
        />
      </div>
      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        {roles.map((role) => {
          const signed = data.items.find((i) => i.officer_role === role && i.status === 'SIGNED');
          return (
            <div key={role} className="rounded-lg border border-slate-200 bg-slate-50 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-slate-900">{role}</span>
                <StatusChip
                  tone={signed ? 'green' : 'grey'}
                  label={signed ? 'Signed' : data.status === 'AWAITING_APPROVAL' ? 'Waiting' : 'Not needed'}
                />
              </div>
              <div className="mt-1 text-xs text-slate-500">
                {signed ? [signed.officer_name, when(signed.decided_at)].filter(Boolean).join(' · ') : 'No signature yet'}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
