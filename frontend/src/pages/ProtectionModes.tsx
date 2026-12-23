import { useState } from 'react';
import { ShieldCheck, ShieldX, AlertTriangle } from 'lucide-react';
import { ProfileChip, StatusChip } from '../components/ui/Chip';

export function ProtectionModes() {
  const [classicalBroken, setClassicalBroken] = useState(false);
  const [latticeBroken, setLatticeBroken] = useState(false);

  const modes = [
    {
      name: 'CLASSICAL',
      subtitle: 'X25519 + ECDSA-P256',
      overhead: '~104 B',
      safe: !classicalBroken,
      desc: 'Fastest and smallest baseline. Vulnerable the moment a quantum computer breaks elliptic curves.',
    },
    {
      name: 'HYBRID',
      subtitle: 'X25519 + ML-KEM-768 / ECDSA + ML-DSA-65',
      overhead: '~4,501 B',
      safe: !(classicalBroken && latticeBroken),
      desc: 'Experimental transcript-bound combiner: an attacker must break BOTH classical and post-quantum math.',
    },
    {
      name: 'LATTICE',
      subtitle: 'ML-KEM-768 + ML-DSA-65',
      overhead: '~4,397 B',
      safe: !latticeBroken,
      desc: 'Default NIST post-quantum profile (FIPS 203 & 204). Immune to classical quantum-break attacks.',
    },
  ];

  const caption =
    classicalBroken && latticeBroken
      ? 'If both classical and lattice cryptography fail, only non-lattice emergency profiles (HQC / SLH-DSA) survive.'
      : classicalBroken
      ? 'Quantum computer breaks X25519 & ECDSA: Classical fails, while Hybrid and Lattice stay intact.'
      : latticeBroken
      ? 'A flaw is found in ML-KEM / ML-DSA: Lattice fails, while Hybrid and Classical stay intact.'
      : 'Both algorithm families are currently believed secure. Toggle a threat above to simulate failure.';

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Protection Modes — What-If Simulator (E1)</h1>
        <p className="mt-1 text-sm text-slate-600">
          See how hybrid cryptography defends against single-family breakthroughs.
        </p>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="text-sm font-semibold text-slate-900">Simulate a cryptographic break</div>
        <div className="mt-3 flex flex-wrap gap-4">
          <label className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-sm font-medium text-slate-800 hover:bg-slate-100">
            <input
              type="checkbox"
              checked={classicalBroken}
              onChange={(e) => setClassicalBroken(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-indigo-600"
            />
            A quantum computer breaks X25519 / ECDSA
          </label>
          <label className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-sm font-medium text-slate-800 hover:bg-slate-100">
            <input
              type="checkbox"
              checked={latticeBroken}
              onChange={(e) => setLatticeBroken(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-indigo-600"
            />
            A flaw is found in ML-KEM / ML-DSA
          </label>
        </div>
        <p className="mt-3 flex items-center gap-2 text-xs text-slate-600">
          <AlertTriangle className="h-3.5 w-3.5 text-amber-600 shrink-0" />
          {caption}
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        {modes.map((m) => (
          <div
            key={m.name}
            className={`rounded-xl border p-5 shadow-sm transition ${
              m.safe ? 'border-emerald-200 bg-white' : 'border-rose-300 bg-rose-50/40'
            }`}
          >
            <div className="flex items-center justify-between">
              <ProfileChip name={m.name} />
              <StatusChip tone={m.safe ? 'green' : 'red'} label={m.safe ? 'Secure' : 'Broken'} />
            </div>
            <div className="mt-3 font-mono text-xs text-slate-600">{m.subtitle}</div>
            <div className="mt-1 text-xs text-slate-500">Static crypto bytes: {m.overhead}</div>
            <p className="mt-3 text-sm leading-relaxed text-slate-700">{m.desc}</p>

            <div className="mt-4 space-y-2 border-t border-slate-200/80 pt-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Confidentiality</span>
                <span className={`inline-flex items-center gap-1 font-semibold ${m.safe ? 'text-emerald-700' : 'text-rose-700'}`}>
                  {m.safe ? <ShieldCheck className="h-3.5 w-3.5" /> : <ShieldX className="h-3.5 w-3.5" />}
                  {m.safe ? 'Protected' : 'Exposed'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Sender authenticity</span>
                <span className={`inline-flex items-center gap-1 font-semibold ${m.safe ? 'text-emerald-700' : 'text-rose-700'}`}>
                  {m.safe ? <ShieldCheck className="h-3.5 w-3.5" /> : <ShieldX className="h-3.5 w-3.5" />}
                  {m.safe ? 'Protected' : 'Forgeable'}
                </span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
