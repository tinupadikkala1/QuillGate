import { CheckCircle2, AlertTriangle, XCircle, Info, Shield, ShieldAlert, Layers, Cpu } from 'lucide-react';

export type StatusTone = 'green' | 'amber' | 'red' | 'blue' | 'grey';

const TONE_CLASSES: Record<StatusTone, string> = {
  green: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  amber: 'bg-amber-50 text-amber-800 border-amber-200',
  red: 'bg-rose-50 text-rose-700 border-rose-200',
  blue: 'bg-indigo-50 text-indigo-700 border-indigo-200',
  grey: 'bg-slate-100 text-slate-600 border-slate-200',
};

const TONE_ICON = {
  green: CheckCircle2,
  amber: AlertTriangle,
  red: XCircle,
  blue: Info,
  grey: Info,
};

export function StatusChip({ tone, label }: { tone: StatusTone; label: string }) {
  const Icon = TONE_ICON[tone];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${TONE_CLASSES[tone]}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{label}</span>
    </span>
  );
}

const PROFILE_META: Record<string, { cls: string; icon: typeof Shield }> = {
  CLASSICAL: { cls: 'bg-slate-100 text-slate-700 border-slate-300', icon: Shield },
  LATTICE: { cls: 'bg-blue-50 text-blue-700 border-blue-200', icon: Cpu },
  LATTICE_L1: { cls: 'bg-sky-50 text-sky-700 border-sky-200', icon: Cpu },
  LATTICE_L5: { cls: 'bg-indigo-50 text-indigo-700 border-indigo-200', icon: Cpu },
  HYBRID: { cls: 'bg-purple-50 text-purple-700 border-purple-200', icon: Layers },
  NONLATTICE: { cls: 'bg-orange-50 text-orange-700 border-orange-200', icon: ShieldAlert },
  CROSS_DUAL: { cls: 'bg-teal-50 text-teal-700 border-teal-200', icon: Layers },
};

export function ProfileChip({ name, title }: { name: string; title?: string }) {
  const meta = PROFILE_META[name] ?? { cls: 'bg-slate-100 text-slate-700 border-slate-200', icon: Shield };
  const Icon = meta.icon;
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold tracking-tight ${meta.cls}`}
    >
      <Icon className="h-3 w-3 shrink-0" />
      {name}
    </span>
  );
}
