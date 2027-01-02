import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useAuth } from '../auth/AuthContext';
import { DOC_TYPES, docTypeLabel } from '../lib/documentTypes';
import { StatusChip } from './ui/Chip';

interface Rule {
  id: string;
  document_type: string;
  threshold_t: number;
  allowed_roles: string[];
  is_active: boolean;
  version: number;
  signature_valid: boolean;
}

interface RulesRes {
  items: Rule[];
  officer_roles: Array<{ role: string; officers: number }>;
}

/** Which document types need officer signatures, and whose (A3). Editable by the institution's admin. */
export function ApprovalRulesPanel() {
  const { user, authFetch, hasPermission } = useAuth();
  const canEdit = hasPermission('approval.policy_manage');
  const qc = useQueryClient();
  const [docType, setDocType] = useState('degree_certificate');
  const [roles, setRoles] = useState<string[]>([]);
  const [needed, setNeeded] = useState(1);
  const [err, setErr] = useState<string | null>(null);

  const rulesQ = useQuery({
    queryKey: ['approval-rules', user?.id],
    queryFn: () => authFetch<RulesRes>('/approvals/policies'),
    enabled: Boolean(user),
  });
  const refresh = () => {
    setErr(null);
    void qc.invalidateQueries({ queryKey: ['approval-rules'] });
  };

  const createMut = useMutation({
    mutationFn: () =>
      authFetch('/approvals/policies', {
        method: 'POST',
        body: JSON.stringify({ document_type: docType, threshold_t: needed, allowed_roles: roles }),
      }),
    onSuccess: () => {
      setRoles([]);
      setNeeded(1);
      refresh();
    },
    onError: (e: Error) => setErr(e.message),
  });
  const offMut = useMutation({
    mutationFn: (id: string) => authFetch(`/approvals/policies/${id}/deactivate`, { method: 'PUT' }),
    onSuccess: refresh,
    onError: (e: Error) => setErr(e.message),
  });

  function toggleRole(role: string) {
    const next = roles.includes(role) ? roles.filter((r) => r !== role) : [...roles, role];
    setRoles(next);
    setNeeded((n) => Math.max(1, Math.min(n, next.length)));
  }

  const officerRoles = rulesQ.data?.officer_roles ?? [];
  const staffed = officerRoles.filter((r) => roles.includes(r.role) && r.officers > 0).length;
  const replaces = rulesQ.data?.items.some((r) => r.is_active && r.document_type === docType);

  return (
    <div className="space-y-5">
      {err && (
        <div role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {err}
        </div>
      )}

      {canEdit && (
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            createMut.mutate();
          }}
          className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
        >
          <h2 className="text-base font-bold text-slate-900">New rule</h2>
          <div className="grid gap-4 sm:grid-cols-3">
            <div>
              <label htmlFor="rule-type" className="block text-xs font-semibold text-slate-600">
                Document type
              </label>
              <select
                id="rule-type"
                value={docType}
                onChange={(e) => setDocType(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
              >
                {DOC_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
            </div>
            <fieldset>
              <legend className="text-xs font-semibold text-slate-600">Who may sign</legend>
              <div className="mt-2 space-y-1.5">
                {officerRoles.map((r) => (
                  <label key={r.role} className="flex items-center gap-2 text-sm text-slate-800">
                    <input
                      type="checkbox"
                      checked={roles.includes(r.role)}
                      onChange={() => toggleRole(r.role)}
                      className="h-4 w-4 rounded border-slate-300 text-indigo-600"
                    />
                    {r.role}
                    {r.officers === 0 && <span className="text-xs text-amber-700">(no officer yet)</span>}
                  </label>
                ))}
              </div>
            </fieldset>
            <div>
              <label htmlFor="rule-needed" className="block text-xs font-semibold text-slate-600">
                Signatures needed
              </label>
              <select
                id="rule-needed"
                value={needed}
                disabled={roles.length === 0}
                onChange={(e) => setNeeded(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm disabled:bg-slate-100"
              >
                {Array.from({ length: Math.max(1, roles.length) }, (_, i) => i + 1).map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <p className="rounded-lg bg-slate-50 px-3 py-2 text-sm text-slate-700">
            {roles.length === 0
              ? 'Choose at least one role.'
              : `${needed} of ${roles.length} must sign every ${docTypeLabel(docType)}: ${[...roles].sort().join(', ')}.`}
            {replaces && ' This replaces the current rule for that type.'}
          </p>
          {roles.length > 0 && staffed < needed && (
            <p className="text-sm text-amber-800">
              Only {staffed} of these roles {staffed === 1 ? 'has' : 'have'} an officer, so these documents could not be
              sent until more officers are added.
            </p>
          )}
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={roles.length === 0 || createMut.isPending}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {createMut.isPending ? 'Saving…' : 'Save rule'}
            </button>
          </div>
        </form>
      )}

      <section className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">
            <tr>
              <th className="px-5 py-3">Document type</th>
              <th className="px-5 py-3">Rule</th>
              <th className="px-5 py-3">Status</th>
              <th className="px-5 py-3">Platform signature</th>
              {canEdit && <th className="px-5 py-3">Action</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rulesQ.data?.items.length === 0 && (
              <tr>
                <td colSpan={5} className="px-5 py-8 text-center text-slate-500">
                  No rules yet. Documents can be sent without officer approval.
                </td>
              </tr>
            )}
            {rulesQ.data?.items.map((r) => (
              <tr key={r.id} className={r.is_active ? '' : 'text-slate-400'}>
                <td className="px-5 py-3 font-semibold">
                  {docTypeLabel(r.document_type)} <span className="text-xs font-normal text-slate-500">v{r.version}</span>
                </td>
                <td className="px-5 py-3">
                  {r.threshold_t} of {r.allowed_roles.length}: {r.allowed_roles.join(', ')}
                </td>
                <td className="px-5 py-3">
                  <StatusChip tone={r.is_active ? 'green' : 'grey'} label={r.is_active ? 'On' : 'Off'} />
                </td>
                <td className="px-5 py-3">
                  <StatusChip tone={r.signature_valid ? 'green' : 'red'} label={r.signature_valid ? 'Valid' : 'Invalid'} />
                </td>
                {canEdit && (
                  <td className="px-5 py-3">
                    {r.is_active && (
                      <button
                        type="button"
                        disabled={offMut.isPending}
                        onClick={() => offMut.mutate(r.id)}
                        className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        Turn off
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
