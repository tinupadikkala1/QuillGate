import { useState, type FormEvent } from 'react';
import { AlertCircle, KeyRound } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';

/** Shown in place of every page while the account still has the password its creator chose (C2). */
export function ChangePasswordPage() {
  const { changePassword } = useAuth();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    if (next !== confirm) {
      setErr('The new passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      await changePassword(current, next);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : 'Could not change the password.');
      setBusy(false);
    }
  }

  const fields = [
    { id: 'pw-current', label: 'Current password', value: current, set: setCurrent, auto: 'current-password' },
    { id: 'pw-new', label: 'New password (12+ characters, a letter and a digit)', value: next, set: setNext, auto: 'new-password' },
    { id: 'pw-confirm', label: 'Repeat new password', value: confirm, set: setConfirm, auto: 'new-password' },
  ];

  return (
    <div className="mx-auto max-w-lg space-y-6 py-4">
      <div className="text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-indigo-600 text-white shadow-md">
          <KeyRound className="h-6 w-6" />
        </div>
        <h1 className="mt-4 text-2xl font-bold tracking-tight text-slate-900">Choose your own password</h1>
        <p className="mt-1 text-sm text-slate-600">
          Someone else set your current password. Change it to start using QuillGate.
        </p>
      </div>
      <form onSubmit={handleSubmit} className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
        {err && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2.5 text-sm text-rose-800"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{err}</span>
          </div>
        )}
        {fields.map((f) => (
          <div key={f.id}>
            <label htmlFor={f.id} className="block text-xs font-semibold text-slate-600">
              {f.label}
            </label>
            <input
              id={f.id}
              type="password"
              required
              autoComplete={f.auto}
              value={f.value}
              onChange={(e) => f.set(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
        ))}
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:opacity-60"
        >
          {busy ? 'Saving…' : 'Change password'}
        </button>
      </form>
    </div>
  );
}
