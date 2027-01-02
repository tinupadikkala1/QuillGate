import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Building2, Check, X } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from '../components/ui/Chip';

interface InstitutionItem {
  id: string;
  slug: string;
  name: string;
  institution_type: string;
  contact_email: string;
  status: 'pending' | 'approved' | 'rejected' | 'suspended';
  created_at: string;
  key_summary: { active_keys: number; standby_keys: number };
}

export function InstitutionsPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();

  const instQuery = useQuery({
    queryKey: ['institutions'],
    queryFn: () => authFetch<{ items: InstitutionItem[] }>('/institutions?limit=100'),
    enabled: Boolean(user && hasPermission('institution.view_all')),
  });

  const actionMutation = useMutation({
    mutationFn: (vars: { id: string; action: 'approve' | 'reject' | 'suspend' | 'reinstate'; note?: string }) =>
      authFetch(`/institutions/${vars.id}/${vars.action}`, {
        method: 'POST',
        body: JSON.stringify({ note: vars.note ?? null }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['institutions'] }),
  });

  const allowAllMutation = useMutation({
    mutationFn: () => authFetch('/send-permissions/allow-all', { method: 'POST' }),
  });

  if (!user || !hasPermission('institution.view_all')) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        <Building2 className="mx-auto h-10 w-10 text-indigo-500" />
        <h2 className="mt-3 text-lg font-bold text-slate-900">Platform Admin Access Required</h2>
        <p className="mt-1 text-sm text-slate-600">
          Sign in as the platform administrator to review institutions and manage send permissions.
        </p>
        <Link
          to="/login"
          className="mt-4 inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
        >
          Go to Sign In
        </Link>
      </div>
    );
  }

  const tone = (s: string) =>
    s === 'approved' ? 'green' : s === 'pending' ? 'amber' : s === 'suspended' ? 'red' : 'grey';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Institutions &amp; Permissions (C1)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Approve participating institutions and control which pairs may exchange documents.
          </p>
        </div>
        <button
          type="button"
          onClick={() => allowAllMutation.mutate()}
          disabled={allowAllMutation.isPending}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
        >
          {allowAllMutation.isPending ? 'Updating…' : 'Allow All Approved Pairs'}
        </button>
      </div>

      {(actionMutation.error ?? allowAllMutation.error) && (
        <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
          {(actionMutation.error ?? allowAllMutation.error)?.message}
        </p>
      )}
      {allowAllMutation.isSuccess && (
        <p role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900">
          All approved institutions can now send documents to each other.
        </p>
      )}

      <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3">Institution</th>
                <th className="px-5 py-3">Type</th>
                <th className="px-5 py-3">Contact</th>
                <th className="px-5 py-3">Keys</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {instQuery.data?.items.map((inst) => (
                <tr key={inst.id} className="hover:bg-slate-50/70">
                  <td className="px-5 py-3">
                    <div className="font-semibold text-slate-900">{inst.name}</div>
                    <div className="font-mono text-xs text-slate-500">{inst.slug}</div>
                  </td>
                  <td className="px-5 py-3 capitalize text-slate-700">{inst.institution_type}</td>
                  <td className="px-5 py-3 text-slate-600">{inst.contact_email}</td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-700">{inst.key_summary.active_keys}</td>
                  <td className="px-5 py-3">
                    <StatusChip tone={tone(inst.status)} label={inst.status} />
                  </td>
                  <td className="px-5 py-3 text-right">
                    {inst.slug !== 'platform' && inst.status === 'pending' && (
                      <div className="inline-flex gap-2">
                        <button
                          type="button"
                          onClick={() => actionMutation.mutate({ id: inst.id, action: 'approve', note: 'Approved' })}
                          className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-700"
                        >
                          <Check className="h-3.5 w-3.5" /> Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => actionMutation.mutate({ id: inst.id, action: 'reject', note: 'Rejected by admin' })}
                          className="inline-flex items-center gap-1 rounded bg-rose-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-rose-700"
                        >
                          <X className="h-3.5 w-3.5" /> Reject
                        </button>
                      </div>
                    )}
                    {inst.slug !== 'platform' && inst.status === 'approved' && (
                      <button
                        type="button"
                        onClick={() => actionMutation.mutate({ id: inst.id, action: 'suspend', note: 'Suspended by admin' })}
                        className="rounded border border-rose-200 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-700 hover:bg-rose-100"
                      >
                        Suspend
                      </button>
                    )}
                    {inst.slug !== 'platform' && inst.status === 'suspended' && (
                      <button
                        type="button"
                        onClick={() => actionMutation.mutate({ id: inst.id, action: 'reinstate', note: 'Reinstated' })}
                        className="rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-xs font-semibold text-emerald-700 hover:bg-emerald-100"
                      >
                        Reinstate
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
