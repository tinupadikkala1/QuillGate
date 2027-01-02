import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { CheckCircle2, Code2, Loader2, Play, ShieldCheck, XCircle } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { StatusChip } from './ui/Chip';

interface FormalModel {
  id: string;
  filename: string;
  title: string;
  linked_feature: string;
  is_mutant: boolean;
  expected_holds: boolean;
  description: string;
}

interface ModelsRes {
  proverif_installed: boolean;
  binary_path: string | null;
  models: FormalModel[];
}

interface RunRes {
  model_id: string;
  title: string;
  is_mutant: boolean;
  expected_holds: boolean;
  matched_expected: boolean;
  elapsed_ms: number;
  results: Array<{ query: string; outcome: string; kind: 'property' | 'reachability' }>;
  trace_excerpt: string;
}

export function FormalVerificationPanel() {
  const { authFetch } = useAuth();
  const [sourceView, setSourceView] = useState<{ id: string; source: string } | null>(null);
  const [runResults, setRunResults] = useState<Record<string, RunRes>>({});
  const [err, setErr] = useState<string | null>(null);

  const modelsQ = useQuery({
    queryKey: ['assurance', 'formal', 'models'],
    queryFn: () => authFetch<ModelsRes>('/assurance/formal/models'),
  });

  const viewSource = async (modelId: string) => {
    try {
      const res = await authFetch<{ id: string; source: string }>(`/assurance/formal/source/${modelId}`);
      setSourceView(res);
      setErr(null);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to load model source');
    }
  };

  const runMut = useMutation({
    mutationFn: (modelId: string) =>
      authFetch<RunRes>('/assurance/formal/run', {
        method: 'POST',
        body: JSON.stringify({ model_id: modelId }),
      }),
    onSuccess: (res) => {
      setRunResults((prev) => ({ ...prev, [res.model_id]: res }));
      setErr(null);
    },
    onError: (e: Error) => setErr(e.message),
  });

  const data = modelsQ.data;

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-base font-bold text-slate-900">
              <ShieldCheck className="h-4 w-4 text-indigo-600" />
              Formal Protocol Verification &amp; Mutant Validation (ProVerif, R4)
            </h2>
            <p className="mt-1 text-xs text-slate-600">
              Complements the empirical <code>A11</code> runtime fuzzer with symbolic Dolev&ndash;Yao models of{' '}
              <code>derive_kek</code>, <code>cosign/v2</code>, <code>tlog_sth</code> non-equivocation, and{' '}
              <code>A4</code> witness chains.
            </p>
          </div>
          <StatusChip
            tone={data?.proverif_installed ? 'green' : 'amber'}
            label={data?.proverif_installed ? 'ProVerif installed' : 'ProVerif not installed (503 fail-closed)'}
          />
        </div>
        {!data?.proverif_installed && (
          <div className="mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
            All 8 <code>.pv</code> models (4 base + 4 deliberate mutants) are authored and inspectable below. To run
            live symbolic proofs on this host, install via <code>sudo apt install proverif</code>.
          </div>
        )}
        {err && <div className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">{err}</div>}
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        {(data?.models ?? []).map((m) => {
          const r = runResults[m.id];
          return (
            <div key={m.id} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold text-slate-900">{m.filename}</span>
                <StatusChip
                  tone={m.is_mutant ? 'amber' : 'blue'}
                  label={m.is_mutant ? 'Mutant (expect attack)' : 'Base (expect true)'}
                />
              </div>
              <div className="text-xs font-semibold text-slate-800">{m.title}</div>
              <p className="text-[11px] text-slate-600">{m.description}</p>
              <div className="text-[10px] font-mono text-slate-400">Linked: {m.linked_feature}</div>
              {r && (
                <div
                  className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold ${
                    r.matched_expected
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      : 'border-rose-200 bg-rose-50 text-rose-800'
                  }`}
                >
                  {r.matched_expected ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
                  {r.matched_expected ? 'Matched expected' : 'Unexpected result'} ({r.elapsed_ms} ms)
                </div>
              )}
              {r && (
                <ul className="space-y-1 text-[11px] text-slate-600">
                  {r.results.map((q) => (
                    <li key={q.query} className="break-all">
                      <span className="font-semibold text-slate-800">
                        {q.kind === 'reachability'
                          ? q.outcome === 'false'
                            ? 'Not vacuous'
                            : 'Vacuous'
                          : q.outcome === 'true'
                          ? 'Proved'
                          : q.outcome === 'false'
                          ? 'Attack found'
                          : 'Not proved'}
                        :
                      </span>{' '}
                      <span className="font-mono">{q.query}</span>
                    </li>
                  ))}
                </ul>
              )}
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => void viewSource(m.id)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                >
                  <Code2 className="h-3.5 w-3.5" />
                  View .pv Source
                </button>
                <button
                  type="button"
                  disabled={runMut.isPending}
                  onClick={() => runMut.mutate(m.id)}
                  className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-60"
                >
                  {runMut.isPending && runMut.variables === m.id ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  Run Proof
                </button>
              </div>
            </div>
          );
        })}
      </div>

      {sourceView && (
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs font-bold text-slate-900">formal/proverif/{sourceView.id}.pv</span>
            <button
              type="button"
              onClick={() => setSourceView(null)}
              className="text-xs font-semibold text-slate-500 hover:text-slate-800"
            >
              Close
            </button>
          </div>
          <pre className="max-h-96 overflow-auto rounded-lg bg-slate-950 p-4 font-mono text-[11px] text-emerald-300">
            {sourceView.source}
          </pre>
        </div>
      )}
    </div>
  );
}
