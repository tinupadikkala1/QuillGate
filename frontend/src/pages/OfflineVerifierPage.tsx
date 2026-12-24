import { useState, type ChangeEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Download,
  FileCheck2,
  FileJson,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react';
import { apiFetch } from '../api/client';
import { StatusChip } from '../components/ui/Chip';

interface TrustAnchor {
  key_id: string;
  purpose: string;
  algorithm: string;
  public_key_b64u: string;
  fingerprint_hex: string;
}

interface CheckResult {
  id: string;
  name: string;
  status: 'pass' | 'warn' | 'fail' | 'skipped';
  detail: string;
}

interface VerifyResponse {
  verdict: string;
  status_issued_at: string | null;
  checks: CheckResult[];
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function OfflineVerifierPage() {
  const [bundleJson, setBundleJson] = useState<string>('');
  const [bundleName, setBundleName] = useState<string | null>(null);
  const [origFileB64u, setOrigFileB64u] = useState<string | null>(null);
  const [origFileName, setOrigFileName] = useState<string | null>(null);
  const [result, setResult] = useState<VerifyResponse | null>(null);
  const [tamperedMode, setTamperedMode] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);

  const anchorQ = useQuery({
    queryKey: ['public', 'trust-anchor'],
    queryFn: () => apiFetch<TrustAnchor>('/public/trust-anchor'),
  });

  const handleBundleUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setResult(null);
    setTamperedMode(false);
    setBundleName(file.name);
    setBundleJson(await file.text());
  };

  const handleOriginalUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    setOrigFileB64u(bytesToBase64Url(buf));
    setOrigFileName(file.name);
  };

  const runVerify = async (rawJson: string, isTampered: boolean) => {
    setError(null);
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(rawJson) as Record<string, unknown>;
    } catch {
      setError('Invalid JSON in evidence bundle.');
      return;
    }
    setVerifying(true);
    try {
      const res = await apiFetch<VerifyResponse>('/public/verify-bundle', {
        method: 'POST',
        body: JSON.stringify({
          bundle: parsed,
          trust_anchor: anchorQ.data ?? undefined,
          file_b64u: origFileB64u ?? undefined,
        }),
      });
      setResult(res);
      setTamperedMode(isTampered);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
      setResult(null);
    } finally {
      setVerifying(false);
    }
  };

  const handleCheat = async () => {
    if (!bundleJson.trim()) return;
    try {
      const clone = JSON.parse(bundleJson) as {
        document?: { manifest?: { doc_id?: string } };
      };
      if (clone.document?.manifest) {
        clone.document.manifest.doc_id = `${clone.document.manifest.doc_id ?? 'doc'}-TAMPERED`;
      }
      await runVerify(JSON.stringify(clone), true);
    } catch {
      setError('Cannot tamper invalid JSON.');
    }
  };

  const downloadAnchor = () => {
    if (!anchorQ.data) return;
    const blob = new Blob([JSON.stringify(anchorQ.data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'trust-anchor.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Offline Evidence Verifier (E3)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Verify any exported <span className="font-mono">pqdx-bundle/1</span> file against the platform trust anchor
            across all 12 checks (<span className="font-mono">OFF-01</span> … <span className="font-mono">OFF-12</span>).
          </p>
        </div>
        <button
          type="button"
          onClick={downloadAnchor}
          disabled={!anchorQ.data}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm hover:bg-slate-50 disabled:opacity-50"
        >
          <Download className="h-3.5 w-3.5" />
          Download trust-anchor.json
        </button>
      </div>

      {/* Trust anchor card */}
      <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-bold uppercase tracking-wide text-slate-500">Active Platform Trust Anchor</div>
          {anchorQ.data ? (
            <StatusChip tone="green" label={anchorQ.data.algorithm} />
          ) : (
            <StatusChip tone="grey" label={anchorQ.isLoading ? 'Loading…' : 'Unavailable'} />
          )}
        </div>
        {anchorQ.data && (
          <div className="mt-2 grid gap-2 font-mono text-[11px] text-slate-700 sm:grid-cols-2">
            <div>
              <span className="text-slate-400">key_id: </span>
              {anchorQ.data.key_id}
            </div>
            <div className="truncate" title={anchorQ.data.fingerprint_hex}>
              <span className="text-slate-400">fingerprint: </span>
              {anchorQ.data.fingerprint_hex}
            </div>
          </div>
        )}
      </div>

      {/* Upload & Verify form */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
        <div className="grid gap-4 md:grid-cols-2">
          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-300 bg-slate-50 p-5 text-center transition hover:border-indigo-400 hover:bg-indigo-50/30">
            <FileJson className="h-7 w-7 text-indigo-600" />
            <span className="mt-2 text-xs font-semibold text-slate-800">
              {bundleName ? `Loaded: ${bundleName}` : 'Upload evidence bundle (.json)'}
            </span>
            <span className="mt-0.5 text-[11px] text-slate-500">Exported from any sent document detail page</span>
            <input type="file" accept=".json,application/json" onChange={(e) => void handleBundleUpload(e)} className="hidden" />
          </label>

          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-300 bg-slate-50 p-5 text-center transition hover:border-emerald-400 hover:bg-emerald-50/30">
            <Upload className="h-7 w-7 text-emerald-600" />
            <span className="mt-2 text-xs font-semibold text-slate-800">
              {origFileName ? `Original file: ${origFileName}` : 'Optional: upload original file (OFF-09)'}
            </span>
            <span className="mt-0.5 text-[11px] text-slate-500">Matches SHA-256 and byte size against manifest</span>
            <input type="file" onChange={(e) => void handleOriginalUpload(e)} className="hidden" />
          </label>
        </div>

        <div>
          <label className="block text-xs font-semibold text-slate-700" htmlFor="bundle-paste">
            Or paste bundle JSON directly
          </label>
          <textarea
            id="bundle-paste"
            rows={5}
            value={bundleJson}
            onChange={(e) => {
              setBundleJson(e.target.value);
              setResult(null);
              setTamperedMode(false);
            }}
            placeholder='{"format": "pqdx-bundle/1", ...}'
            className="mt-1.5 w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800 focus:border-indigo-400 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!bundleJson.trim() || verifying}
            onClick={() => void runVerify(bundleJson, false)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            <FileCheck2 className="h-4 w-4" />
            {verifying ? 'Verifying…' : 'Verify bundle'}
          </button>
          {bundleJson.trim() && (
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleCheat()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-semibold text-amber-800 hover:bg-amber-100 disabled:opacity-50"
            >
              <AlertTriangle className="h-3.5 w-3.5" />
              Try to cheat (tamper manifest)
            </button>
          )}
        </div>

        {error && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-800">
            {error}
          </div>
        )}
      </div>

      {/* Results */}
      {result && (
        <div className="space-y-4">
          <div
            className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 text-sm font-semibold ${
              result.verdict === 'VERIFIED'
                ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                : 'border-rose-200 bg-rose-50 text-rose-800'
            }`}
          >
            <div className="flex items-center gap-2">
              {result.verdict === 'VERIFIED' ? (
                <ShieldCheck className="h-5 w-5 text-emerald-600" />
              ) : (
                <ShieldAlert className="h-5 w-5 text-rose-600" />
              )}
              <span>
                {tamperedMode ? 'Tampered bundle submitted — ' : 'Offline bundle verdict: '}
                {result.verdict}
              </span>
            </div>
            <StatusChip
              tone={result.verdict === 'VERIFIED' ? 'green' : 'red'}
              label={tamperedMode ? `TAMPER ${result.verdict}` : result.verdict}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {result.checks.map((c) => (
              <div key={c.id} className="rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-slate-900">{c.id}</span>
                  <StatusChip
                    tone={
                      c.status === 'pass'
                        ? 'green'
                        : c.status === 'warn'
                        ? 'amber'
                        : c.status === 'fail'
                        ? 'red'
                        : 'grey'
                    }
                    label={c.status.toUpperCase()}
                  />
                </div>
                <div className="mt-1 text-xs font-semibold text-slate-800">{c.name}</div>
                <div className="mt-0.5 text-[11px] leading-relaxed text-slate-500">{c.detail}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* CLI note */}
      <div className="rounded-xl border border-slate-200 bg-slate-950 p-4 text-xs text-slate-300">
        <div className="flex items-center gap-2 font-semibold text-white">
          <Terminal className="h-4 w-4 text-emerald-400" />
          Zero-server-trust standalone CLI
        </div>
        <pre className="mt-2 overflow-x-auto font-mono text-emerald-300">
          pqdx-verify verify bundle.json --trust-anchor trust-anchor.json --file original.pdf
        </pre>
      </div>
    </div>
  );
}
