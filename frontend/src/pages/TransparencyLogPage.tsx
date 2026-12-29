import { Fragment, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, GitBranch, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from '../components/ui/Chip';
import { ExternalWitnessPanel } from '../components/ExternalWitnessPanel';

interface SthData {
  tree_size: number;
  root_hash_hex: string | null;
  timestamp: string | null;
  signature_algorithm?: string;
  signature_valid: boolean;
  witness_key_id?: string | null;
  witness_algorithm?: string | null;
  witness_signature_valid?: boolean | null;
  witness_mode?: string;
}

interface TlogEntry {
  seq: number;
  event_type: string;
  institution_id: string;
  key_id: string;
  event: Record<string, unknown>;
  leaf_hash_hex: string;
  created_at: string;
}

interface InclusionRes {
  seq: number;
  tree_size: number;
  root_hash_hex: string;
  leaf_hash_hex: string;
  path_hex: string[];
  inclusion_valid: boolean;
  sth_signature_valid: boolean;
}

interface ConsistencyRes {
  first: number;
  second: number;
  first_root_hex: string;
  second_root_hex: string;
  path_hex: string[];
  consistency_valid: boolean;
}

interface VerifyRes {
  ok: boolean;
  entries_checked: number;
  tree_size: number;
  signature_valid?: boolean;
  reason: string | null;
}

function shortHex(h: string | null): string {
  if (!h) return '—';
  return h.length > 18 ? `${h.slice(0, 10)}…${h.slice(-6)}` : h;
}

export function TransparencyLogPage() {
  const { user, authFetch } = useAuth();
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [incSeq, setIncSeq] = useState('0');
  const [incRes, setIncRes] = useState<InclusionRes | null>(null);
  const [incErr, setIncErr] = useState<string | null>(null);

  const [consFirst, setConsFirst] = useState('1');
  const [consSecond, setConsSecond] = useState('');
  const [consRes, setConsRes] = useState<ConsistencyRes | null>(null);
  const [consErr, setConsErr] = useState<string | null>(null);

  const sthQ = useQuery({
    queryKey: ['tlog', 'sth'],
    queryFn: () => apiFetch<SthData>('/tlog/sth'),
  });

  const entriesQ = useQuery({
    queryKey: ['tlog', 'entries'],
    queryFn: () => apiFetch<{ items: TlogEntry[]; total: number }>('/tlog/entries?limit=50'),
  });

  const verifyMut = useMutation({
    mutationFn: () => apiFetch<VerifyRes>('/tlog/verify'),
  });

  const gossipQ = useQuery({
    queryKey: ['tlog', 'head-exchange'],
    queryFn: () =>
      apiFetch<{ items: Array<{ id: string; tree_size: number; root_hash_hex: string; posted_at: string }>; total: number }>(
        '/tlog/head-exchange'
      ),
  });

  const [gossipResult, setGossipResult] = useState<{ fork_detected: boolean; verdict: string; tree_size: number } | null>(null);
  const [gossipErr, setGossipErr] = useState<string | null>(null);

  const runGossip = async (tamper: boolean) => {
    setGossipErr(null);
    if (!user) {
      setGossipErr('Sign in first to post a gossip head observation.');
      return;
    }
    if (!sthQ.data?.root_hash_hex) return;
    try {
      const res = await authFetch<{ fork_detected: boolean; verdict: string; tree_size: number }>('/tlog/head-exchange', {
        method: 'POST',
        body: JSON.stringify({
          tree_size: sthQ.data.tree_size,
          root_hash_hex: tamper ? 'ff'.repeat(32) : sthQ.data.root_hash_hex,
        }),
      });
      setGossipResult(res);
      void gossipQ.refetch();
    } catch (e) {
      setGossipErr(e instanceof Error ? e.message : 'Gossip check failed.');
    }
  };

  const runInclusion = async (seqStr: string) => {
    setIncErr(null);
    setIncRes(null);
    try {
      const res = await apiFetch<InclusionRes>(`/tlog/inclusion?seq=${Number(seqStr)}`);
      setIncRes(res);
    } catch (err) {
      setIncErr(err instanceof Error ? err.message : 'Inclusion proof failed.');
    }
  };

  const runConsistency = async () => {
    setConsErr(null);
    setConsRes(null);
    const secondVal = consSecond.trim() || String(sthQ.data?.tree_size ?? 1);
    try {
      const res = await apiFetch<ConsistencyRes>(
        `/tlog/consistency?first=${Number(consFirst)}&second=${Number(secondVal)}`
      );
      setConsRes(res);
    } catch (err) {
      setConsErr(err instanceof Error ? err.message : 'Consistency proof failed.');
    }
  };

  const sth = sthQ.data;
  const entries = entriesQ.data?.items ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Key Transparency Log (A7)</h1>
          <p className="mt-1 text-sm text-slate-600">
            RFC 6962-style append-only Merkle log recording every key registration, rotation, and revocation.
          </p>
        </div>
        <button
          type="button"
          onClick={() => verifyMut.mutate()}
          disabled={verifyMut.isPending}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
        >
          {verifyMut.isPending ? (
            <RefreshCw className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <ShieldCheck className="h-3.5 w-3.5" />
          )}
          Verify full log
        </button>
      </div>

      {/* STH card */}
      <div className="grid gap-4 sm:grid-cols-5">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-xs font-medium text-slate-500">Tree Size (STH)</div>
          <div className="mt-1 text-2xl font-bold text-slate-900">{sth?.tree_size ?? 0}</div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:col-span-2">
          <div className="text-xs font-medium text-slate-500">Latest Root Hash</div>
          <div className="mt-1.5 truncate font-mono text-xs font-semibold text-indigo-700" title={sth?.root_hash_hex ?? ''}>
            {sth?.root_hash_hex ?? '—'}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-xs font-medium text-slate-500">STH Signature</div>
          <div className="mt-2">
            <StatusChip
              tone={sth?.signature_valid ? 'green' : 'red'}
              label={sth?.signature_valid ? `Valid (${sth.signature_algorithm ?? 'sig'})` : 'Invalid'}
            />
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="text-xs font-medium text-slate-500" title="Local prototype witness_sig key (not an external third-party witness service)">
            Local Witness Co-Sig
          </div>
          <div className="mt-2">
            <StatusChip
              tone={sth?.witness_signature_valid === true ? 'green' : sth?.witness_signature_valid === false ? 'red' : 'grey'}
              label={
                sth?.witness_signature_valid === true
                  ? `Valid (${sth.witness_algorithm ?? 'witness'})`
                  : sth?.witness_signature_valid === false
                  ? 'Invalid'
                  : 'Unwitnessed'
              }
            />
          </div>
        </div>
      </div>

      {verifyMut.data && (
        <div
          className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border p-4 text-sm font-semibold ${
            verifyMut.data.ok
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          <div className="flex items-center gap-2">
            {verifyMut.data.ok ? (
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-rose-600" />
            )}
            {verifyMut.data.ok
              ? `Transparency log intact — checked ${verifyMut.data.entries_checked} leaves against signed tree head.`
              : `Verification failed: ${verifyMut.data.reason}.`}
          </div>
          <StatusChip tone={verifyMut.data.ok ? 'green' : 'red'} label={verifyMut.data.ok ? 'PASS' : 'FAIL'} />
        </div>
      )}

      {/* Proof explorers */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <GitBranch className="h-4 w-4 text-indigo-600" />
            Inclusion Proof
          </div>
          <div className="flex items-center gap-2">
            <input
              type="number"
              min={0}
              value={incSeq}
              onChange={(e) => setIncSeq(e.target.value)}
              className="w-28 rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
              placeholder="seq"
            />
            <button
              type="button"
              onClick={() => void runInclusion(incSeq)}
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700"
            >
              Prove leaf
            </button>
          </div>
          {incErr && <div className="text-xs text-rose-700">{incErr}</div>}
          {incRes && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">
                  Leaf #{incRes.seq} in tree size {incRes.tree_size}
                </span>
                <StatusChip
                  tone={incRes.inclusion_valid && incRes.sth_signature_valid ? 'green' : 'red'}
                  label={incRes.inclusion_valid && incRes.sth_signature_valid ? 'VALID' : 'INVALID'}
                />
              </div>
              <div className="font-mono text-[11px] text-slate-600">
                path depth: {incRes.path_hex.length} sibling hash(es)
              </div>
              {incRes.path_hex.map((h, i) => (
                <div key={i} className="truncate font-mono text-[10px] text-slate-500">
                  [{i}] {h}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <GitBranch className="h-4 w-4 text-emerald-600" />
            Consistency Proof (Append-Only)
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="number"
              min={1}
              value={consFirst}
              onChange={(e) => setConsFirst(e.target.value)}
              className="w-24 rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
              placeholder="first"
            />
            <span className="text-xs text-slate-400">→</span>
            <input
              type="number"
              min={1}
              value={consSecond}
              onChange={(e) => setConsSecond(e.target.value)}
              className="w-24 rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
              placeholder={String(sth?.tree_size ?? 1)}
            />
            <button
              type="button"
              onClick={() => void runConsistency()}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700"
            >
              Verify prefix
            </button>
          </div>
          {consErr && <div className="text-xs text-rose-700">{consErr}</div>}
          {consRes && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">
                  Size {consRes.first} is prefix of {consRes.second}
                </span>
                <StatusChip
                  tone={consRes.consistency_valid ? 'green' : 'red'}
                  label={consRes.consistency_valid ? 'CONSISTENT' : 'BROKEN'}
                />
              </div>
              <div className="font-mono text-[11px] text-slate-600">
                root₁: {shortHex(consRes.first_root_hex)} → root₂: {shortHex(consRes.second_root_hex)}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Split-View Gossip Monitor */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-slate-900">Split-View Gossip Monitor (A7)</h2>
            <p className="text-xs text-slate-500">
              Compare an observed Signed Tree Head against the platform&apos;s current STH to detect equivocation or
              forks.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!sth?.root_hash_hex}
              onClick={() => void runGossip(false)}
              className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-700 hover:bg-emerald-100 disabled:opacity-50"
            >
              Verify matching head
            </button>
            <button
              type="button"
              disabled={!sth?.root_hash_hex}
              onClick={() => void runGossip(true)}
              className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100 disabled:opacity-50"
            >
              Simulate fork
            </button>
          </div>
        </div>
        {gossipErr && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-semibold text-rose-800">
            {gossipErr}
          </div>
        )}
        {gossipResult && (
          <div
            className={`flex items-center justify-between rounded-lg border px-3 py-2 text-xs font-semibold ${
              gossipResult.fork_detected
                ? 'border-rose-200 bg-rose-50 text-rose-800'
                : 'border-emerald-200 bg-emerald-50 text-emerald-800'
            }`}
          >
            <span>
              Tree size {gossipResult.tree_size}:{' '}
              {gossipResult.fork_detected ? 'Split-view fork detected and alert raised.' : 'Heads match consistently.'}
            </span>
            <StatusChip tone={gossipResult.fork_detected ? 'red' : 'green'} label={gossipResult.verdict} />
          </div>
        )}
      </div>

      <ExternalWitnessPanel />

      {/* Entries table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-5 py-3.5 text-sm font-bold text-slate-900">
          Logged Key Events ({entriesQ.data?.total ?? 0})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase text-slate-500">
              <tr>
                <th className="w-8 px-3 py-2.5" aria-label="Expand" />
                <th className="px-3 py-2.5">Seq</th>
                <th className="px-3 py-2.5">Event</th>
                <th className="px-3 py-2.5">Key ID</th>
                <th className="px-3 py-2.5">Leaf Hash</th>
                <th className="px-3 py-2.5">Created At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {entries.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    No key transparency events yet.
                  </td>
                </tr>
              )}
              {entries.map((item) => {
                const open = expandedSeq === item.seq;
                return (
                  <Fragment key={item.seq}>
                    <tr
                      onClick={() => setExpandedSeq(open ? null : item.seq)}
                      className="cursor-pointer hover:bg-slate-50"
                    >
                      <td className="px-3 py-2.5 text-slate-400">
                        {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      </td>
                      <td className="px-3 py-2.5 font-mono font-bold text-slate-900">#{item.seq}</td>
                      <td className="px-3 py-2.5 font-mono font-medium text-indigo-700">{item.event_type}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-600">{shortHex(item.key_id)}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-500">{shortHex(item.leaf_hash_hex)}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-500">
                        {item.created_at.replace('T', ' ').slice(0, 19)}Z
                      </td>
                    </tr>
                    {open && (
                      <tr className="bg-slate-50">
                        <td colSpan={6} className="px-6 py-3">
                          <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                            {JSON.stringify(item.event, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
