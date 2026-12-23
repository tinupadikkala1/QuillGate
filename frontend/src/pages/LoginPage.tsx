import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldCheck, Building2, LogIn, CheckCircle2, AlertCircle } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { API_BASE } from '../api/client';

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [tab, setTab] = useState<'login' | 'register'>('login');

  // Login state
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Registration state
  const [regName, setRegName] = useState('');
  const [regType, setRegType] = useState<'college' | 'university' | 'hospital' | 'government' | 'other'>('college');
  const [regContact, setRegContact] = useState('');
  const [regAdminName, setRegAdminName] = useState('');
  const [regAdminEmail, setRegAdminEmail] = useState('');
  const [regAdminPass, setRegAdminPass] = useState('');
  const [regSuccess, setRegSuccess] = useState<string | null>(null);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      await login(email, password);
      navigate('/');
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : 'Sign-in failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    setRegSuccess(null);
    setBusy(true);
    try {
      const res = await fetch(`${API_BASE}/auth/register-institution`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: regName,
          institution_type: regType,
          contact_email: regContact,
          admin_display_name: regAdminName,
          admin_email: regAdminEmail,
          admin_password: regAdminPass,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body?.error?.message ?? 'Registration failed.');
      setRegSuccess(`Registered "${regName}" (slug: ${body.slug}). Your institution is awaiting platform admin approval.`);
      setRegName('');
      setRegContact('');
      setRegAdminName('');
      setRegAdminEmail('');
      setRegAdminPass('');
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : 'Registration failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-lg space-y-6 py-4">
      <div className="text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-indigo-600 text-white shadow-md">
          <ShieldCheck className="h-7 w-7" />
        </div>
        <h1 className="mt-4 text-2xl font-bold tracking-tight text-slate-900">QuillGate Account</h1>
        <p className="mt-1 text-sm text-slate-600">Sign in to manage keys, institutions, and secure documents.</p>
      </div>

      <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="mb-5 flex rounded-lg border border-slate-200 bg-slate-50 p-1">
          <button
            type="button"
            onClick={() => {
              setTab('login');
              setErr(null);
            }}
            className={`flex flex-1 items-center justify-center gap-2 rounded-md py-2 text-sm font-semibold transition ${
              tab === 'login' ? 'bg-white text-indigo-700 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <LogIn className="h-4 w-4" />
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('register');
              setErr(null);
            }}
            className={`flex flex-1 items-center justify-center gap-2 rounded-md py-2 text-sm font-semibold transition ${
              tab === 'register' ? 'bg-white text-indigo-700 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Building2 className="h-4 w-4" />
            Register Institution
          </button>
        </div>

        {err && (
          <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2.5 text-sm text-rose-800">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{err}</span>
          </div>
        )}
        {regSuccess && (
          <div className="mb-4 flex items-start gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2.5 text-sm text-emerald-800">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{regSuccess}</span>
          </div>
        )}

        {tab === 'login' ? (
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label htmlFor="login-email" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                Email
              </label>
              <input
                id="login-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@pqdx.local"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="login-pw" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                Password
              </label>
              <input
                id="login-pw"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:opacity-60"
            >
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleRegister} className="space-y-3.5">
            <div>
              <label htmlFor="reg-name" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                Institution Name
              </label>
              <input
                id="reg-name"
                required
                minLength={3}
                value={regName}
                onChange={(e) => setRegName(e.target.value)}
                placeholder="Government College A"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="reg-type" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                  Type
                </label>
                <select
                  id="reg-type"
                  value={regType}
                  onChange={(e) => setRegType(e.target.value as typeof regType)}
                  className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  <option value="college">College</option>
                  <option value="university">University</option>
                  <option value="hospital">Hospital</option>
                  <option value="government">Government</option>
                  <option value="other">Other</option>
                </select>
              </div>
              <div>
                <label htmlFor="reg-contact" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                  Contact Email
                </label>
                <input
                  id="reg-contact"
                  type="email"
                  required
                  value={regContact}
                  onChange={(e) => setRegContact(e.target.value)}
                  placeholder="info@college-a.test"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
            </div>
            <div>
              <label htmlFor="reg-aname" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                Admin Full Name
              </label>
              <input
                id="reg-aname"
                required
                minLength={2}
                value={regAdminName}
                onChange={(e) => setRegAdminName(e.target.value)}
                placeholder="Dr. Ada Lovelace"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="reg-aemail" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                  Admin Email
                </label>
                <input
                  id="reg-aemail"
                  type="email"
                  required
                  value={regAdminEmail}
                  onChange={(e) => setRegAdminEmail(e.target.value)}
                  placeholder="admin@college-a.test"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label htmlFor="reg-apass" className="block text-xs font-semibold uppercase tracking-wide text-slate-600">
                  Password (12+ chars)
                </label>
                <input
                  id="reg-apass"
                  type="password"
                  required
                  minLength={12}
                  value={regAdminPass}
                  onChange={(e) => setRegAdminPass(e.target.value)}
                  placeholder="••••••••••••"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-700 disabled:opacity-60"
            >
              {busy ? 'Submitting…' : 'Submit Registration'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
