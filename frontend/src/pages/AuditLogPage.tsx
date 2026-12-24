import { Fragment, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  ChevronDown,
  ChevronRight,
  Download,
  Link2,
  Lock,
  RefreshCw,
  ScrollText,
  Search,
  ShieldCheck,
  ShieldAlert,
} from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE } from '../api/client';
import { StatusChip } from '../components/ui/Chip';

interface AuditItem {
  seq: number;
  ts: string;
  actor_user_id: string | null;
  actor_institution_id: string | null;
  event_type: string;
  entity_type: string | null;
  entity_id: string | null;
  payload: Record<string, unknown>;
  prev_hash_hex: string;
  entry_hash_hex: string;
  epoch_no: number | null;
}

interface AuditResponse {
  items: AuditItem[];
  total: number;
  limit: number;
  offset: number;
}

interface VerifyResult {
  ok: boolean;
  checked: number;
  first_bad_seq: number | null;
  reason: string | null;
  duration_ms: number;
}

interface EpochStatus {
  sealed_epochs: number;
  sealed_through_seq: number;
  pending_entries: number;
  oldest_pending_at: string | null;
  last_sealed_at: string | null;
  last_chain_check_ok: boolean;
}

function shortHex(h: string): string {
  return h.length > 16 ? `${h.slice(0, 8)}…${h.slice(-6)}` : h;
}

export function AuditLogPage() {
  const { user, accessToken, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();

  const [eventFilter, setEventFilter] = useState('');
  const [entityFilter, setEntityFilter] = useState('');
  const [offset, setOffset] = useState(0);
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);
  const [sealBanner, setSealBanner] = useState<{ tone: 'green' | 'red'; text: string } | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const limit = 25;

  const canView = !!user && (hasPermission('audit.view_all') || hasPermission('audit.view_own'));
  const canVerify = hasPermission('audit.verify');
  const canSeal = hasPermission('audit.seal');

  const queryParams = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (eventFilter.trim()) queryParams.set('event_type', eventFilter.trim());
  if (entityFilter.trim()) queryParams.set('entity_id', entityFilter.trim());

  const auditQ = useQuery({
    queryKey: ['audit-log', eventFilter.trim(), entityFilter.trim(), offset],
    queryFn: () => authFetch<AuditResponse>(`/audit?${queryParams.toString()}`),
    enabled: canView,
  });

  const statusQ = useQuery({
    queryKey: ['audit-epoch-status'],
    queryFn: () => authFetch<EpochStatus>('/audit/epochs/status'),
    enabled: canView,
  });

  const verifyMut = useMutation({
    mutationFn: () => authFetch<VerifyResult>('/audit/verify'),
    onSuccess: (res) => {
      setVerifyResult(res);
      void qc.invalidateQueries({ queryKey: ['audit-log'] });
      void qc.invalidateQueries({ queryKey: ['audit-epoch-status'] });
    },
  });

  const sealMut = useMutation({
    mutationFn: () =>
      authFetch<{ sealed: Array<{ epoch_no: number }>; pending_entries: number }>('/audit/epochs/seal', {
        method: 'POST',
      }),
    onSuccess: (res) => {
      const nums = res.sealed.map((e) => `#${e.epoch_no}`).join(', ');
      setSealBanner({ tone: 'green', text: `Sealed epoch ${nums}. Pending entries: ${res.pending_entries}.` });
      void qc.invalidateQueries({ queryKey: ['audit-log'] });
      void qc.invalidateQueries({ queryKey: ['audit-epoch-status'] });
      void qc.invalidateQueries({ queryKey: ['audit-epochs'] });
    },
    onError: (err: Error) => {
      setSealBanner({ tone: 'red', text: err.message });
    },
  });

  const handleExport = async () => {
    setExportError(null);
    try {
      const res = await fetch(`${API_BASE}/audit/export`, {
        credentials: 'include',
        headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body?.error?.message ?? `Export failed (${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'audit-log.jsonl';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Export failed.');
    }
  };

  if (!user) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        <ScrollText className="mx-auto h-8 w-8 text-slate-400" />
        <h1 className="mt-2 text-lg font-bold text-slate-900">Sign in required</h1>
        <p className="mt-1 text-sm text-slate-600">Sign in to inspect the tamper-evident audit log.</p>
        <Link
          to="/login"
          className="mt-4 inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
        >
          Go to sign in
        </Link>
      </div>
    );
  }

  if (!canView) {
    return (
      <div className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-800">
        Your role does not have permission to view the audit log.
      </div>
    );
  }

  const items = auditQ.data?.items ?? [];
  const total = auditQ.data?.total ?? 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Audit Log (C9)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Hash-chained event history where every entry commits to the previous entry&apos;s digest.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/advanced/audit-seals"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm hover:bg-slate-50"
          >
            <Lock className="h-3.5 w-3.5 text-indigo-600" />
            Epoch Seals (A9)
          </Link>
          {canVerify && (
            <button
              type="button"
              onClick={() => verifyMut.mutate()}
              disabled={verifyMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-xs font-semibold text-indigo-700 hover:bg-indigo-100 disabled:opacity-60"
            >
              {verifyMut.isPending ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              Verify chain integrity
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
              {sealMut.isPending ? 'Sealing…' : 'Seal now'}
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleExport()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm hover:bg-slate-50"
          >
            <Download className="h-3.5 w-3.5" />
            Export JSONL
          </button>
        </div>
      </div>

      {/* Status summary strip */}
      <div className="grid gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-xs font-medium text-slate-500">Total events shown</div>
          <div className="mt-1 text-2xl font-bold text-slate-900">{total}</div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-xs font-medium text-slate-500">Sealed epochs</div>
          <div className="mt-1 text-2xl font-bold text-indigo-700">{statusQ.data?.sealed_epochs ?? 0}</div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-xs font-medium text-slate-500">Sealed through seq</div>
          <div className="mt-1 text-2xl font-bold text-slate-900">#{statusQ.data?.sealed_through_seq ?? 0}</div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-xs font-medium text-slate-500">Pending unsealed</div>
          <div className="mt-1 flex items-center gap-2 text-2xl font-bold text-slate-900">
            <span>{statusQ.data?.pending_entries ?? 0}</span>
            {(statusQ.data?.pending_entries ?? 0) > 0 && <StatusChip tone="amber" label="Unsealed" />}
          </div>
        </div>
      </div>

      {verifyResult && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 text-sm ${
            verifyResult.ok
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          <div className="flex items-center gap-2 font-semibold">
            {verifyResult.ok ? (
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-rose-600" />
            )}
            {verifyResult.ok
              ? `Hash chain intact — verified ${verifyResult.checked} entries in ${verifyResult.duration_ms} ms.`
              : `Hash chain broken at seq #${verifyResult.first_bad_seq}: ${verifyResult.reason}.`}
          </div>
          <StatusChip tone={verifyResult.ok ? 'green' : 'red'} label={verifyResult.ok ? 'PASS' : 'FAIL'} />
        </div>
      )}

      {sealBanner && (
        <div
          className={`rounded-xl border p-3 text-xs font-medium ${
            sealBanner.tone === 'green'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          {sealBanner.text}
        </div>
      )}

      {exportError && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs font-medium text-rose-800">
          {exportError}
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white p-3 shadow-sm">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={eventFilter}
            onChange={(e) => {
              setEventFilter(e.target.value);
              setOffset(0);
            }}
            placeholder="Filter by event_type (e.g. document.sent)"
            className="w-full rounded-lg border border-slate-200 py-1.5 pl-9 pr-3 text-xs text-slate-800 focus:border-indigo-400 focus:outline-none"
          />
        </div>
        <input
          type="text"
          value={entityFilter}
          onChange={(e) => {
            setEntityFilter(e.target.value);
            setOffset(0);
          }}
          placeholder="Filter by entity_id"
          className="min-w-[180px] flex-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs text-slate-800 focus:border-indigo-400 focus:outline-none"
        />
        <button
          type="button"
          onClick={() => void auditQ.refetch()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="w-8 px-3 py-2.5" aria-label="Expand" />
                <th className="px-3 py-2.5">Seq</th>
                <th className="px-3 py-2.5">Timestamp</th>
                <th className="px-3 py-2.5">Event</th>
                <th className="px-3 py-2.5">Entity</th>
                <th className="px-3 py-2.5">Seal</th>
                <th className="px-3 py-2.5">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {auditQ.isLoading && (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    Loading audit entries…
                  </td>
                </tr>
              )}
              {!auditQ.isLoading && items.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No audit entries match your filter.
                  </td>
                </tr>
              )}
              {items.map((item) => {
                const open = expandedSeq === item.seq;
                return (
                  <Fragment key={item.seq}>
                    <tr
                      onClick={() => setExpandedSeq(open ? null : item.seq)}
                      className="cursor-pointer transition hover:bg-slate-50"
                    >
                      <td className="px-3 py-2.5 text-slate-400">
                        {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      </td>
                      <td className="px-3 py-2.5 font-mono font-semibold text-slate-900">#{item.seq}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-600">{item.ts.replace('T', ' ').slice(0, 19)}Z</td>
                      <td className="px-3 py-2.5 font-mono font-medium text-indigo-700">{item.event_type}</td>
                      <td className="px-3 py-2.5 text-slate-600">
                        {item.entity_type ? `${item.entity_type}` : '—'}
                        {item.entity_id ? (
                          <span className="ml-1 font-mono text-slate-400">({shortHex(item.entity_id)})</span>
                        ) : null}
                      </td>
                      <td className="px-3 py-2.5">
                        {item.epoch_no !== null ? (
                          <StatusChip tone="green" label={`Sealed · epoch ${item.epoch_no}`} />
                        ) : (
                          <StatusChip tone="amber" label="Pending" />
                        )}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-500">{shortHex(item.entry_hash_hex)}</td>
                    </tr>
                    {open && (
                      <tr className="bg-slate-50/80">
                        <td colSpan={7} className="px-6 py-4">
                          <div className="space-y-3">
                            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-white p-3 font-mono text-[11px]">
                              <Link2 className="h-3.5 w-3.5 text-indigo-500" />
                              <span className="font-semibold text-slate-500">prev:</span>
                              <span className="break-all text-slate-700">{item.prev_hash_hex}</span>
                              <span className="px-1 text-indigo-500">→</span>
                              <span className="font-semibold text-slate-500">entry:</span>
                              <span className="break-all text-emerald-700">{item.entry_hash_hex}</span>
                            </div>
                            <div className="grid gap-3 md:grid-cols-2">
                              <div className="rounded-lg border border-slate-200 bg-white p-3">
                                <div className="text-[11px] font-semibold uppercase text-slate-500">Actor</div>
                                <div className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-700">
                                  <div>user_id: {item.actor_user_id ?? 'system'}</div>
                                  <div>institution_id: {item.actor_institution_id ?? 'platform'}</div>
                                </div>
                              </div>
                              <div className="flex items-center justify-between rounded-lg border border-slate-200 bg-white p-3">
                                <div>
                                  <div className="text-[11px] font-semibold uppercase text-slate-500">
                                    Inclusion proof
                                  </div>
                                  <div className="mt-1 text-xs text-slate-600">
                                    {item.epoch_no !== null
                                      ? `Sealed inside epoch #${item.epoch_no}.`
                                      : 'Not sealed yet — seal an epoch to generate proofs.'}
                                  </div>
                                </div>
                                {item.epoch_no !== null && (
                                  <Link
                                    to={`/advanced/audit-seals?seq=${item.seq}`}
                                    className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700"
                                  >
                                    Prove event
                                  </Link>
                                )}
                              </div>
                            </div>
                            <div className="rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                              <pre className="overflow-x-auto whitespace-pre-wrap">
                                {JSON.stringify(item.payload, null, 2)}
                              </pre>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-600">
          <span>
            Showing {items.length === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)} of {total}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset((v) => Math.max(0, v - limit))}
              className="rounded border border-slate-200 bg-white px-2.5 py-1 font-medium hover:bg-slate-100 disabled:opacity-50"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={offset + limit >= total}
              onClick={() => setOffset((v) => v + limit)}
              className="rounded border border-slate-200 bg-white px-2.5 py-1 font-medium hover:bg-slate-100 disabled:opacity-50"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
