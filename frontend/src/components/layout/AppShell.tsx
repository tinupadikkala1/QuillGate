import { useState, type ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, NavLink } from 'react-router-dom';
import {
  LayoutDashboard,
  ShieldCheck,
  Sliders,
  Gauge,
  FlaskConical,
  KeyRound,
  Building2,
  Cloud,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  FileCheck2,
  BookOpen,
  LogIn,
  LogOut,
  Inbox,
  Send,
  FilePlus2,
  ScrollText,
  Server,
  GitBranch,
  Shield,
  BarChart3,
  Activity,
  Layers,
  PlayCircle,
  UserCog,
  Users,
} from 'lucide-react';
import { apiFetch } from '../../api/client';
import { useAuth } from '../../auth/AuthContext';
import { useMyApprovals } from '../OfficerInbox';
import { ChangePasswordPage } from '../../pages/ChangePasswordPage';

interface NavItem {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
  badge?: string;
}

const MAIN_NAV: NavItem[] = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/demo', label: 'Demo Center', icon: PlayCircle, badge: 'D1' },
  { to: '/documents/new', label: 'New Document', icon: FilePlus2, badge: 'C5' },
  { to: '/inbox', label: 'Inbox', icon: Inbox },
  { to: '/outbox', label: 'Outbox', icon: Send },
  { to: '/advanced/approvals', label: 'Approvals', icon: Users, badge: 'A3' },
  { to: '/keys', label: 'Keys & Directory', icon: KeyRound, badge: 'C3' },
  { to: '/audit', label: 'Audit Log', icon: ScrollText, badge: 'C9' },
  { to: '/advanced/audit-seals', label: 'Audit Seals', icon: Lock, badge: 'A9' },
  { to: '/advanced/transparency', label: 'Transparency Log', icon: GitBranch, badge: 'A7' },
  { to: '/admin/policy', label: 'Policy Center', icon: Shield, badge: 'A1' },
  { to: '/admin/institutions', label: 'Institutions', icon: Building2, badge: 'C1' },
  { to: '/admin/users', label: 'People', icon: UserCog, badge: 'C2' },
  { to: '/admin/cloud', label: 'Cloud Status', icon: Cloud, badge: 'E5' },
  { to: '/admin/system', label: 'System Info', icon: Server, badge: 'C10' },
  { to: '/advanced/benchmarks', label: 'Benchmarks', icon: Activity, badge: 'C11' },
  { to: '/advanced/security-tests', label: 'Security Tests', icon: ShieldCheck, badge: 'C12' },
  { to: '/advanced/studio', label: 'Advanced Studio', icon: Layers, badge: 'A2–A8' },
  { to: '/advanced/modes', label: 'Protection Modes', icon: Sliders, badge: 'E1' },
  { to: '/advanced/parameters', label: 'Parameter Lab', icon: BarChart3, badge: 'E2' },
  { to: '/advanced/risk', label: 'Risk & Mosca Lab', icon: Gauge, badge: 'A10' },
  { to: '/advanced/assurance', label: 'Assurance Lab', icon: FlaskConical, badge: 'A11' },
  { to: '/verify', label: 'Offline Verifier', icon: FileCheck2, badge: 'E3' },
  { to: '/glossary', label: 'Crypto Glossary', icon: BookOpen },
];

function PolicyBadge() {
  const { data } = useQuery({
    queryKey: ['policy', 'current'],
    queryFn: () =>
      apiFetch<{ version: number; default_profile_name: string; emergency_mode: boolean }>('/policy/current'),
  });
  if (!data) return null;
  const tone = data.emergency_mode
    ? 'border-rose-200 bg-rose-50 text-rose-700'
    : 'border-indigo-200 bg-indigo-50 text-indigo-700';
  return (
    <span className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold sm:inline-flex ${tone}`}>
      Policy v{data.version} · {data.default_profile_name}
      {data.emergency_mode && ' · Emergency'}
    </span>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const [collapsed, setCollapsed] = useState(false);
  const { user, logout, pwdChangeRequired } = useAuth();
  const waiting = useMyApprovals().data?.pending.length ?? 0;

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900">
      <aside
        className={`flex flex-col border-r border-slate-800 bg-slate-950 text-slate-200 transition-all duration-200 ${
          collapsed ? 'w-16' : 'w-64'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800 px-4">
          {!collapsed && (
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-sm">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div className="leading-tight">
                <div className="text-sm font-bold tracking-tight text-white">QuillGate</div>
                <div className="text-[11px] font-medium text-indigo-300">PQDX v1.1.0</div>
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
          {!collapsed && (
            <div className="px-2 pb-1.5 pt-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Platform Workbench
            </div>
          )}
          {MAIN_NAV.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                className={({ isActive }) =>
                  `flex items-center justify-between rounded-lg px-2.5 py-2 text-sm font-medium transition ${
                    isActive
                      ? 'bg-indigo-600 text-white shadow-sm'
                      : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                  }`
                }
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="h-4 w-4 shrink-0" />
                  {!collapsed && <span className="truncate">{item.label}</span>}
                </span>
                {!collapsed && item.to === '/advanced/approvals' && waiting > 0 ? (
                  <span className="rounded bg-amber-400 px-1.5 py-0.5 text-[10px] font-bold text-slate-950">
                    {waiting} waiting
                  </span>
                ) : !collapsed && item.badge && (
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-200">
                    {item.badge}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        {!collapsed && (
          <div className="m-3 rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs text-slate-400">
            <div className="flex items-center gap-1.5 font-semibold text-slate-200">
              <Lock className="h-3.5 w-3.5 text-emerald-400" />
              Research Prototype
            </div>
            <p className="mt-1 leading-relaxed">
              Post-quantum via <span className="font-mono text-slate-200">liboqs 0.16</span>. Not independently certified.
            </p>
          </div>
        )}
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-16 items-center justify-between border-b border-slate-200 bg-white px-6 shadow-sm">
          <div className="flex items-center gap-3">
            <span className="text-sm font-semibold text-slate-800">
              Crypto-Agile Post-Quantum Document Exchange
            </span>
            <PolicyBadge />
          </div>
          <div className="flex items-center gap-2.5">
            {user ? (
              <>
                <div className="hidden text-right sm:block">
                  <div className="text-xs font-semibold text-slate-800">{user.display_name}</div>
                  <div className="text-[11px] text-slate-500">
                    {user.institution.name} · <span className="font-mono">{user.role}</span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Sign out
                </button>
              </>
            ) : (
              <Link
                to="/login"
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700"
              >
                <LogIn className="h-3.5 w-3.5" />
                Sign in
              </Link>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-6">
          {user && pwdChangeRequired ? <ChangePasswordPage /> : children}
        </main>
      </div>
    </div>
  );
}
