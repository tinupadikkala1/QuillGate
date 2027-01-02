import { useEffect, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { Upload, ShieldCheck, Send, CheckCircle2, FileText, AlertCircle } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE, type ProfileItem } from '../api/client';
import { ApprovalsPanel, useDocApprovals } from '../components/ApprovalsPanel';
import { ProfileChip, StatusChip } from '../components/ui/Chip';
import { DOC_TYPES } from '../lib/documentTypes';

interface InstDirItem {
  id: string;
  slug: string;
  name: string;
  institution_type: string;
  usable_kem: boolean;
  usable_sig: boolean;
}

interface UploadedDoc {
  id: string;
  title: string;
  original_filename: string;
  size_bytes: number;
  sha256_hex: string;
  document_type: string;
}

interface PrepareRes {
  approval_required: boolean;
  document: UploadedDoc & { status: string };
  manifest_hash_hex: string;
  size_preview: { package_bytes: number; overhead_bytes: number };
}

interface SendRes {
  document_id: string;
  package_bytes: number;
  overhead_bytes: number;
  timings_ms: Record<string, number>;
}

export function NewDocumentPage() {
  const { user, accessToken, authFetch } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();

  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState('');
  const [docType, setDocType] = useState('circular');
  const [uploaded, setUploaded] = useState<UploadedDoc | null>(null);
  const [selectedRecs, setSelectedRecs] = useState<string[]>([]);
  const [profileId, setProfileId] = useState<number>(2);
  const [combiner, setCombiner] = useState<string>('PQDX2-KitchenSink');
  const [usePadme, setUsePadme] = useState<boolean>(false);
  const [prepared, setPrepared] = useState<PrepareRes | null>(null);
  const [sent, setSent] = useState<SendRes | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // ?resume=<id>: prepare an uploaded document again, e.g. after an officer rejected it
  const [searchParams] = useSearchParams();
  const resumeId = searchParams.get('resume');
  const resumeQuery = useQuery({
    queryKey: ['document', resumeId],
    queryFn: () => authFetch<UploadedDoc & { draft_available: boolean }>(`/documents/${resumeId}`),
    enabled: Boolean(user && resumeId),
  });
  useEffect(() => {
    const doc = resumeQuery.data;
    if (!doc || uploaded) return;
    if (doc.draft_available) {
      setUploaded(doc);
      setStep(2);
    } else {
      setErr('The uploaded file is no longer available. Upload it again.');
    }
  }, [resumeQuery.data, uploaded]);

  const needsApproval = Boolean(prepared?.approval_required);
  const approvals = useDocApprovals(needsApproval ? prepared?.document.id : undefined).data;
  // Prepared from this page, but since rejected or still short of signatures
  const rejected = needsApproval && approvals?.status === 'UPLOADED';
  const canSend = !needsApproval || approvals?.status === 'READY';

  const dirQuery = useQuery({
    queryKey: ['institutions', 'directory'],
    queryFn: () => authFetch<InstDirItem[]>('/institutions/directory'),
    enabled: Boolean(user),
  });

  const profilesQuery = useQuery({
    queryKey: ['policy', 'profiles'],
    queryFn: () => authFetch<ProfileItem[]>('/policy/profiles'),
    enabled: Boolean(user),
  });

  const uploadMutation = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error('Choose a file first.');
      const fd = new FormData();
      fd.append('file', file);
      fd.append('title', title);
      fd.append('document_type', docType);
      const res = await fetch(`${API_BASE}/documents`, {
        method: 'POST',
        headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
        body: fd,
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body?.error?.message ?? 'Upload failed.');
      return body as UploadedDoc;
    },
    onSuccess: (doc) => {
      setUploaded(doc);
      setErr(null);
      setStep(2);
    },
    onError: (e: Error) => setErr(e.message),
  });

  const prepareMutation = useMutation({
    mutationFn: () =>
      authFetch<PrepareRes>(`/documents/${uploaded!.id}/prepare`, {
        method: 'POST',
        body: JSON.stringify({
          recipient_institution_ids: selectedRecs,
          profile_id: profileId,
          combiner,
          padding_mode: usePadme ? 'padme' : 'none',
        }),
      }),
    onSuccess: (res) => {
      setPrepared(res);
      void qc.invalidateQueries({ queryKey: ['doc-approvals', res.document.id] });
      setErr(null);
      setStep(3);
    },
    onError: (e: Error) => setErr(e.message),
  });

  const sendMutation = useMutation({
    mutationFn: () =>
      authFetch<SendRes>(`/documents/${uploaded!.id}/send`, {
        method: 'POST',
      }),
    onSuccess: (res) => {
      setSent(res);
      setErr(null);
    },
    onError: (e: Error & { code?: string }) => {
      if (e.code === 'KEY_LOCKED') {
        setErr('Your signing key is locked. Open Keys & Directory to unlock it, then click Send again.');
      } else {
        setErr(e.message);
      }
    },
  });

  if (!user) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        <Upload className="mx-auto h-10 w-10 text-indigo-500" />
        <h2 className="mt-3 text-lg font-bold text-slate-900">Sign in to send documents</h2>
        <Link
          to="/login"
          className="mt-4 inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
        >
          Go to Sign In
        </Link>
      </div>
    );
  }

  function handleUpload(e: FormEvent) {
    e.preventDefault();
    uploadMutation.mutate();
  }

  function toggleRecipient(id: string) {
    setSelectedRecs((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">New Secure Document (C4–C5)</h1>
        <p className="mt-1 text-sm text-slate-600">
          Upload, choose recipients and a post-quantum profile, then encrypt, sign, and send.
        </p>
      </div>

      {/* Stepper */}
      <div className="flex items-center gap-3 rounded-xl border border-slate-200 bg-white p-3 shadow-sm">
        {[
          { n: 1, label: 'Upload & Fingerprint' },
          { n: 2, label: 'Recipients & Profile' },
          { n: 3, label: 'Review & Send' },
        ].map((s) => (
          <div
            key={s.n}
            className={`flex flex-1 items-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold ${
              step === s.n
                ? 'bg-indigo-50 text-indigo-700'
                : step > s.n
                ? 'text-emerald-700'
                : 'text-slate-400'
            }`}
          >
            <span
              className={`flex h-6 w-6 items-center justify-center rounded-full text-[11px] font-bold ${
                step === s.n
                  ? 'bg-indigo-600 text-white'
                  : step > s.n
                  ? 'bg-emerald-600 text-white'
                  : 'bg-slate-200 text-slate-600'
              }`}
            >
              {step > s.n ? '✓' : s.n}
            </span>
            <span className="truncate">{s.label}</span>
          </div>
        ))}
      </div>

      {err && (
        <div className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{err}</span>
        </div>
      )}

      {step === 1 && (
        <form onSubmit={handleUpload} className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="doc-title" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                Title
              </label>
              <input
                id="doc-title"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Annual Circular FY2026"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="doc-type" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                Document Type
              </label>
              <select
                id="doc-type"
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
          </div>

          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-300 bg-slate-50 px-6 py-10 text-center transition hover:border-indigo-400">
            <FileText className="h-8 w-8 text-indigo-500" />
            <span className="mt-2 text-sm font-semibold text-slate-800">
              {file ? `${file.name} (${file.size.toLocaleString()} B)` : 'Click to choose a file'}
            </span>
            <span className="mt-1 text-xs text-slate-500">PDF, TXT, PNG, JPG, JSON, or CSV</span>
            <input
              type="file"
              className="hidden"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </label>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={!file || !title || uploadMutation.isPending}
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              <Upload className="h-4 w-4" />
              {uploadMutation.isPending ? 'Uploading…' : 'Upload & Continue'}
            </button>
          </div>
        </form>
      )}

      {step === 2 && uploaded && (
        <div className="space-y-5 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="rounded-lg bg-slate-50 p-3 text-xs">
            <div className="font-semibold text-slate-800">{uploaded.title}</div>
            <div className="mt-1 font-mono text-slate-600">
              SHA-256: {uploaded.sha256_hex.slice(0, 24)}…{uploaded.sha256_hex.slice(-16)}
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-600">
              Select Recipients ({selectedRecs.length} selected)
            </div>
            <div className="mt-2 grid gap-2 sm:grid-cols-2">
              {dirQuery.data?.map((inst) => {
                const active = selectedRecs.includes(inst.id);
                return (
                  <button
                    key={inst.id}
                    type="button"
                    onClick={() => toggleRecipient(inst.id)}
                    className={`flex items-center justify-between rounded-lg border px-3.5 py-2.5 text-left text-sm transition ${
                      active
                        ? 'border-indigo-600 bg-indigo-50 text-indigo-900'
                        : 'border-slate-200 bg-white hover:bg-slate-50'
                    }`}
                  >
                    <div>
                      <div className="font-semibold">{inst.name}</div>
                      <div className="text-xs capitalize text-slate-500">{inst.institution_type}</div>
                    </div>
                    <StatusChip
                      tone={inst.usable_kem ? 'green' : 'amber'}
                      label={inst.usable_kem ? 'Keys Ready' : 'No KEM Keys'}
                    />
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-600">
              Cryptographic Profile
            </div>
            <div className="mt-2 grid gap-2 sm:grid-cols-3">
              {profilesQuery.data?.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  disabled={!p.enabled}
                  onClick={() => setProfileId(p.id)}
                  className={`rounded-lg border p-3 text-left transition ${
                    !p.enabled
                      ? 'cursor-not-allowed border-slate-200 bg-slate-100 opacity-60'
                      : profileId === p.id
                      ? 'border-indigo-600 bg-indigo-50'
                      : 'border-slate-200 bg-white hover:bg-slate-50'
                  }`}
                >
                  <ProfileChip name={p.name} />
                  <div className="mt-2 font-mono text-[11px] text-slate-600">{p.kem.join(' + ')}</div>
                  <div className="font-mono text-[11px] text-slate-600">{p.sig.join(' + ')}</div>
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-600">
              KEM Combiner (R1)
            </div>
            <select
              value={combiner}
              onChange={(e) => setCombiner(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 sm:w-96"
            >
              <option value="PQDX2-KitchenSink">PQDX2-KitchenSink — Default HKDF-SHA256 (all transcripts)</option>
              <option value="PQDX2-QSF">PQDX2-QSF — X-Wing style SHA3-256 (omits C2PRI ML-KEM ct)</option>
              <option value="PQDX2-DualPRF">PQDX2-DualPRF — Symmetric HMAC-SHA256 dual-PRF cascade</option>
            </select>
            <p className="mt-1 text-[11px] text-slate-500">
              <code>PQDX2-QSF</code> requires a 2-component hybrid profile with ML-KEM (e.g., HYBRID or CROSS_DUAL). Lab-only{' '}
              <code>LAB-NaiveXOR</code> is blocked from real sends.
            </p>
          </div>

          <label className="flex items-start gap-2.5 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={usePadme}
              onChange={(e) => setUsePadme(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-indigo-600"
            />
            <div>
              <div className="font-semibold text-slate-900">Enable Padmé Length-Hiding (R3)</div>
              <div className="mt-0.5 text-[11px] text-slate-600">
                Pads encrypted plaintext inside an authenticated <code>PDM1</code> frame (&le;12% overhead,{' '}
                <code>O(log log M)</code> size leakage) to resist file-length fingerprinting.
              </div>
            </div>
          </label>

          <div className="flex justify-between">
            <button
              type="button"
              onClick={() => setStep(1)}
              className="rounded-lg border border-slate-200 px-4 py-2 text-sm font-medium text-slate-700"
            >
              Back
            </button>
            <button
              type="button"
              disabled={selectedRecs.length === 0 || prepareMutation.isPending}
              onClick={() => prepareMutation.mutate()}
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" />
              {prepareMutation.isPending ? 'Preparing…' : 'Prepare Manifest'}
            </button>
          </div>
        </div>
      )}

      {step === 3 && prepared && !sent && (
        <div className="space-y-5 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <h2 className="text-base font-bold text-slate-900">
            {canSend ? 'Ready to Encrypt, Sign & Send' : rejected ? 'Sent Back by an Officer' : 'Waiting for Officer Approval'}
          </h2>
          <div className="grid gap-3 rounded-lg bg-slate-50 p-4 text-xs sm:grid-cols-2">
            <div>
              <span className="text-slate-500">Title:</span>{' '}
              <span className="font-semibold text-slate-900">{prepared.document.title}</span>
            </div>
            <div>
              <span className="text-slate-500">Recipients:</span>{' '}
              <span className="font-semibold text-slate-900">{selectedRecs.length}</span>
            </div>
            <div className="sm:col-span-2 font-mono text-slate-600">
              Manifest hash: {prepared.manifest_hash_hex.slice(0, 24)}…
            </div>
          </div>
          {needsApproval && <ApprovalsPanel docId={prepared.document.id} />}
          {rejected && (
            <p className="text-sm text-slate-700">
              Go back to prepare it again, or upload a corrected file as a new document.
            </p>
          )}
          {!canSend && !rejected && (
            <p className="text-sm text-slate-700">
              You can leave this page. Once enough officers have signed, send it from here or from{' '}
              <Link to={`/documents/${prepared.document.id}`} className="font-semibold text-indigo-700 hover:underline">
                the document’s page
              </Link>
              .
            </p>
          )}
          <div className="flex justify-between">
            <button
              type="button"
              onClick={() => setStep(2)}
              className="rounded-lg border border-slate-200 px-4 py-2 text-sm font-medium text-slate-700"
            >
              Back
            </button>
            <button
              type="button"
              disabled={!canSend || sendMutation.isPending}
              onClick={() => sendMutation.mutate()}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
            >
              <Send className="h-4 w-4" />
              {sendMutation.isPending ? 'Sending…' : 'Send Securely'}
            </button>
          </div>
        </div>
      )}

      {sent && (
        <div className="space-y-4 rounded-xl border border-emerald-200 bg-emerald-50 p-6 shadow-sm">
          <div className="flex items-center gap-2 text-emerald-800">
            <CheckCircle2 className="h-6 w-6" />
            <h2 className="text-lg font-bold">Document Sent Successfully</h2>
          </div>
          <div className="grid gap-2 text-xs text-emerald-900 sm:grid-cols-3">
            <div>Package size: {sent.package_bytes.toLocaleString()} B</div>
            <div>Overhead: {sent.overhead_bytes.toLocaleString()} B</div>
            <div>
              Sign: {sent.timings_ms.sign} ms · Encrypt: {sent.timings_ms.encrypt} ms
            </div>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => navigate(`/documents/${sent.document_id}`)}
              className="rounded-lg bg-emerald-700 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-800"
            >
              Open Document
            </button>
            <button
              type="button"
              onClick={() => navigate('/outbox')}
              className="rounded-lg border border-emerald-300 bg-white px-4 py-2 text-sm font-semibold text-emerald-800"
            >
              View Outbox
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
