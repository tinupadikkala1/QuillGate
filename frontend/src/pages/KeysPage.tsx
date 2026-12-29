import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, ShieldCheck, Lock, Unlock, Plus, RefreshCw } from 'lucide-react';
import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from '../components/ui/Chip';
import { KeyRecoveryPanel } from '../components/KeyRecoveryPanel';

interface KeyItem {
  id: string;
  institution: { id: string; slug: string; name: string };
  purpose: string;
  algorithm: string;
  family: string;
  fingerprint_hex: string;
  fingerprint_grouped: string;
  status: 'active' | 'retired' | 'revoked' | 'expired';
  is_standby: boolean;
  valid_until: string;
  directory_signature_valid: boolean;
  tlog_leaf_index: number | null;
  unlocked_until: string | null;
}

interface CoverageItem {
  profile: { id: number; name: string };
  ready: boolean;
  missing: Array<{ purpose: string; algorithm: string }>;
}

const KEM_ALGS = ['X25519', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'];
const SIG_ALGS = ['ECDSA-P256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

export function KeysPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const [tab, setTab] = useState<'mine' | 'directory'>('mine');
  const [purpose, setPurpose] = useState<'kem' | 'sig'>('kem');
  const [algorithm, setAlgorithm] = useState('ML-KEM-768');
  const [passphrase, setPassphrase] = useState('');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [unlockTarget, setUnlockTarget] = useState<KeyItem | null>(null);
  const [unlockPass, setUnlockPass] = useState('');

  const mineQuery = useQuery({
    queryKey: ['keys', 'mine'],
    queryFn: () => authFetch<KeyItem[]>('/keys/mine'),
    enabled: Boolean(user),
  });

  const dirQuery = useQuery({
    queryKey: ['keys', 'directory'],
    queryFn: () => authFetch<{ items: KeyItem[] }>('/keys?limit=100'),
    enabled: Boolean(user),
  });

  const covQuery = useQuery({
    queryKey: ['keys', 'coverage'],
    queryFn: () => authFetch<CoverageItem[]>('/keys/coverage'),
    enabled: Boolean(user),
  });

  const genMutation = useMutation({
    mutationFn: () =>
      authFetch<KeyItem>('/keys/generate', {
        method: 'POST',
        body: JSON.stringify({ purpose, algorithm, passphrase }),
      }),
    onSuccess: (k) => {
      setFeedback(`Created ${k.algorithm} (${k.purpose}) key — tlog leaf #${k.tlog_leaf_index ?? '—'}.`);
      setErrorMsg(null);
      setPassphrase('');
      void qc.invalidateQueries({ queryKey: ['keys'] });
    },
    onError: (e: Error) => {
      setErrorMsg(e.message);
      setFeedback(null);
    },
  });

  const unlockMutation = useMutation({
    mutationFn: (vars: { keyId: string; pass: string }) =>
      authFetch('/keys/unlock', {
        method: 'POST',
        body: JSON.stringify({ key_ids: [vars.keyId], passphrase: vars.pass }),
      }),
    onSuccess: () => {
      setUnlockTarget(null);
      setUnlockPass('');
      setFeedback('Key unlocked in server KeyVault memory.');
      setErrorMsg(null);
      void qc.invalidateQueries({ queryKey: ['keys'] });
    },
    onError: (e: Error) => setErrorMsg(e.message),
  });

  const lockMutation = useMutation({
    mutationFn: (keyId: string) =>
      authFetch('/keys/lock', {
        method: 'POST',
        body: JSON.stringify({ key_ids: [keyId] }),
      }),
    onSuccess: () => {
      setFeedback('Key locked.');
      void qc.invalidateQueries({ queryKey: ['keys'] });
    },
  });

  if (!user) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        <KeyRound className="mx-auto h-10 w-10 text-indigo-500" />
        <h2 className="mt-3 text-lg font-bold text-slate-900">Sign in to manage keys</h2>
        <p className="mt-1 text-sm text-slate-600">
          Generate, unlock, rotate, and verify post-quantum keys bound to the signed directory.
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

  function handleGen(e: FormEvent) {
    e.preventDefault();
    genMutation.mutate();
  }

  const statusTone = (s: string) =>
    s === 'active' ? 'green' : s === 'revoked' ? 'red' : s === 'expired' ? 'amber' : 'grey';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Keys &amp; Trusted Directory (C3)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Private keys stay encrypted at rest (<span className="font-mono">0600</span> Argon2id + AES-256-GCM) and never enter the database.
          </p>
        </div>
        <div className="flex gap-1.5 rounded-lg border border-slate-200 bg-white p-1">
          <button
            type="button"
            onClick={() => setTab('mine')}
            className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
              tab === 'mine' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            My Keys
          </button>
          <button
            type="button"
            onClick={() => setTab('directory')}
            className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
              tab === 'directory' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            Key Directory
          </button>
        </div>
      </div>

      {feedback && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-sm text-emerald-800">
          {feedback}
        </div>
      )}
      {errorMsg && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-sm text-rose-800">
          {errorMsg}
        </div>
      )}

      {tab === 'mine' && (
        <div className="space-y-6">
          {/* Profile coverage strip */}
          {covQuery.data && (
            <div className="flex flex-wrap gap-2">
              {covQuery.data.map((c) => (
                <StatusChip
                  key={c.profile.id}
                  tone={c.ready ? 'green' : 'grey'}
                  label={`${c.profile.name}: ${c.ready ? 'Ready' : 'Missing keys'}`}
                />
              ))}
            </div>
          )}

          {/* Generate key form */}
          {hasPermission('key.manage_own') && (
            <form onSubmit={handleGen} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Plus className="h-4 w-4 text-indigo-600" />
                Generate New Key Pair
              </div>
              <div className="mt-3 grid gap-3 sm:grid-cols-4">
                <select
                  value={purpose}
                  onChange={(e) => {
                    const p = e.target.value as 'kem' | 'sig';
                    setPurpose(p);
                    setAlgorithm(p === 'kem' ? 'ML-KEM-768' : 'ML-DSA-65');
                  }}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  <option value="kem">Encryption (KEM)</option>
                  <option value="sig">Signing (SIG)</option>
                </select>
                <select
                  value={algorithm}
                  onChange={(e) => setAlgorithm(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  {(purpose === 'kem' ? KEM_ALGS : SIG_ALGS).map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
                <input
                  type="password"
                  required
                  minLength={12}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Key passphrase (12+ chars)"
                  className="rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
                <button
                  type="submit"
                  disabled={genMutation.isPending}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
                >
                  {genMutation.isPending ? 'Generating…' : 'Generate Key'}
                </button>
              </div>
            </form>
          )}

          {/* Key cards */}
          <div className="grid gap-4 md:grid-cols-2">
            {mineQuery.data?.map((k) => (
              <div key={k.id} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-bold text-slate-900">{k.algorithm}</div>
                    <div className="text-xs text-slate-500">
                      Purpose: <span className="font-mono">{k.purpose}</span> · Family: {k.family}
                    </div>
                  </div>
                  <StatusChip tone={statusTone(k.status)} label={k.status} />
                </div>
                <div className="mt-3 rounded bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-600">
                  {k.fingerprint_hex.slice(0, 16)}…{k.fingerprint_hex.slice(-16)}
                </div>
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="inline-flex items-center gap-1 text-emerald-700">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {k.directory_signature_valid ? 'Directory sig valid' : 'Sig invalid'}
                    {k.tlog_leaf_index !== null && ` · Log #${k.tlog_leaf_index}`}
                  </span>
                  {k.unlocked_until ? (
                    <button
                      type="button"
                      onClick={() => lockMutation.mutate(k.id)}
                      className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100"
                    >
                      <Lock className="h-3 w-3" /> Lock
                    </button>
                  ) : (
                    hasPermission('key.unlock_own') && (
                      <button
                        type="button"
                        onClick={() => setUnlockTarget(k)}
                        className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50 px-2.5 py-1 font-medium text-indigo-700 hover:bg-indigo-100"
                      >
                        <Unlock className="h-3 w-3" /> Unlock
                      </button>
                    )
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'directory' && (
        <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
            <h2 className="text-base font-semibold text-slate-900">Signed Public Key Directory</h2>
            <button
              type="button"
              onClick={() => void qc.invalidateQueries({ queryKey: ['keys', 'directory'] })}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-5 py-3">Institution</th>
                  <th className="px-5 py-3">Purpose</th>
                  <th className="px-5 py-3">Algorithm</th>
                  <th className="px-5 py-3">Status</th>
                  <th className="px-5 py-3">Directory Sig</th>
                  <th className="px-5 py-3">Fingerprint</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {dirQuery.data?.items.map((k) => (
                  <tr key={k.id} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3 font-medium text-slate-800">{k.institution.name}</td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-600">{k.purpose}</td>
                    <td className="px-5 py-3 font-mono text-xs font-semibold text-slate-800">{k.algorithm}</td>
                    <td className="px-5 py-3">
                      <StatusChip tone={statusTone(k.status)} label={k.status} />
                    </td>
                    <td className="px-5 py-3">
                      <StatusChip
                        tone={k.directory_signature_valid ? 'green' : 'red'}
                        label={k.directory_signature_valid ? 'Verified' : 'Invalid'}
                      />
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-600">
                      {k.fingerprint_hex.slice(0, 12)}…{k.fingerprint_hex.slice(-8)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Unlock modal */}
      {unlockTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4">
          <div className="w-full max-w-md rounded-xl bg-white p-6 shadow-xl">
            <h3 className="text-base font-bold text-slate-900">Unlock {unlockTarget.algorithm} Key</h3>
            <p className="mt-1 text-xs text-slate-600">
              Decrypted key stays in server process memory only until TTL expiry or logout.
            </p>
            <input
              type="password"
              value={unlockPass}
              onChange={(e) => setUnlockPass(e.target.value)}
              placeholder="Enter key passphrase"
              className="mt-4 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setUnlockTarget(null);
                  setUnlockPass('');
                }}
                className="rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-medium text-slate-700"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={unlockMutation.isPending}
                onClick={() => unlockMutation.mutate({ keyId: unlockTarget.id, pass: unlockPass })}
                className="rounded-lg bg-indigo-600 px-4 py-1.5 text-sm font-semibold text-white hover:bg-indigo-700"
              >
                {unlockMutation.isPending ? 'Unlocking…' : 'Unlock'}
              </button>
            </div>
          </div>
        </div>
      )}
      <KeyRecoveryPanel />
    </div>
  );
}
