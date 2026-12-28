import { Link } from 'react-router-dom';
import { ArrowRight, PlayCircle } from 'lucide-react';
import { StatusChip } from '../components/ui/Chip';

const SCENARIOS = [
  {
    step: 1,
    title: 'Explore Protection Modes & Mosca Risk',
    badge: 'E1 / A10',
    desc: 'Compare Classical, Hybrid, and Post-Quantum modes and test why a 30-year medical record blocks classical-only keys.',
    to: '/advanced/risk',
  },
  {
    step: 2,
    title: 'Send & Verify an Encrypted Document',
    badge: 'C4–C8',
    desc: 'Upload a file, prepare with policy checks, unlock signing keys, encrypt/send, accept, verify all 12 checks, and download.',
    to: '/documents/new',
  },
  {
    step: 3,
    title: 'Seal Audit Epochs & Prove an Event',
    badge: 'A9',
    desc: 'Seal hash-chained audit logs into Merkle epochs, generate AP-01..AP-05 proofs, and try the tamper button.',
    to: '/advanced/audit-seals',
  },
  {
    step: 4,
    title: 'Verify an Offline Evidence Bundle',
    badge: 'E3',
    desc: 'Export a pqdx-bundle/1 JSON from any sent document and verify OFF-01..OFF-12 against the public trust anchor.',
    to: '/verify',
  },
  {
    step: 5,
    title: 'Inspect Key Transparency Log Proofs',
    badge: 'A7',
    desc: 'Verify the Signed Tree Head, RFC 6962 inclusion proofs, and append-only consistency proofs.',
    to: '/advanced/transparency',
  },
  {
    step: 6,
    title: 'Run Benchmarks & Security Self-Tests',
    badge: 'C11 / C12',
    desc: 'Measure live KEM/signature timings and run all 12 deterministic negative & tamper tests.',
    to: '/advanced/security-tests',
  },
];

export function DemoCenterPage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Demo Center (D1)</h1>
          <p className="mt-1 text-sm text-slate-600">
            Guided walkthrough of QuillGate&apos;s end-to-end post-quantum workflows, cryptographic proofs, and tamper
            controls.
          </p>
        </div>
        <StatusChip tone="blue" label="6 Guided Scenarios" />
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {SCENARIOS.map((s) => (
          <Link
            key={s.step}
            to={s.to}
            className="group flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300 hover:shadow-md"
          >
            <div>
              <div className="flex items-center justify-between">
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-indigo-50 text-xs font-bold text-indigo-700">
                  {s.step}
                </span>
                <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-600">
                  {s.badge}
                </span>
              </div>
              <h2 className="mt-3 text-base font-bold text-slate-900">{s.title}</h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-600">{s.desc}</p>
            </div>
            <div className="mt-4 flex items-center gap-1.5 text-xs font-semibold text-indigo-600 group-hover:underline">
              <PlayCircle className="h-3.5 w-3.5" />
              Open scenario
              <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
