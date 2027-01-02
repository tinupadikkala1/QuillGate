import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Pencil, UserPlus } from 'lucide-react';
import { useAuth, type AuthUser } from '../auth/AuthContext';
import { StatusChip } from '../components/ui/Chip';

type Role = Exclude<AuthUser['role'], 'platform_admin'>;

interface UserPage {
  items: AuthUser[];
  total: number;
  officer_roles: string[] | null;
}

interface Institution {
  id: string;
  slug: string;
  name: string;
  status: string;
}

const ROLES: Array<{ value: Role; label: string; help: string }> = [
  { value: 'staff', label: 'Staff', help: 'Sends and receives documents.' },
  { value: 'officer', label: 'Officer', help: 'Approves documents with a personal signature.' },
  { value: 'auditor', label: 'Auditor', help: 'Reads the records, but cannot send.' },
  { value: 'inst_admin', label: 'Administrator', help: 'Manages people and keys, and can also send.' },
];
const ROLE_LABEL: Record<AuthUser['role'], string> = {
  platform_admin: 'Platform administrator',
  ...(Object.fromEntries(ROLES.map((r) => [r.value, r.label])) as Record<Role, string>),
};

const FIELD = 'mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm';
const LABEL = 'block text-xs font-semibold text-slate-600';
const PRIMARY =
  'inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-60';
const SECONDARY =
  'inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-60';

/** A first password that is easy to read out: no look-alike characters, always a letter and a digit. */
function firstPassword(): string {
  const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
  for (;;) {
    const raw = [...crypto.getRandomValues(new Uint32Array(16))].map((n) => chars[n % chars.length]).join('');
    if (/\d/.test(raw) && /[a-z]/.test(raw)) return raw.match(/.{4}/g)!.join('-');
  }
}

function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
      {error instanceof Error ? error.message : 'The request failed.'}
    </p>
  );
}

function RoleFields({
  role,
  setRole,
  officerRole,
  setOfficerRole,
  officerRoles,
}: {
  role: Role;
  setRole: (r: Role) => void;
  officerRole: string;
  setOfficerRole: (r: string) => void;
  officerRoles: string[];
}) {
  return (
    <>
      <div>
        <label htmlFor="user-role" className={LABEL}>
          Role
        </label>
        <select id="user-role" value={role} onChange={(e) => setRole(e.target.value as Role)} className={FIELD}>
          {ROLES.map((r) => (
            <option key={r.value} value={r.value}>
              {r.label}
            </option>
          ))}
        </select>
        <p className="mt-1 text-xs text-slate-500">{ROLES.find((r) => r.value === role)?.help}</p>
      </div>
      {role === 'officer' && (
        <div>
          <label htmlFor="user-officer-role" className={LABEL}>
            Officer position
          </label>
          <select
            id="user-officer-role"
            required
            value={officerRole}
            onChange={(e) => setOfficerRole(e.target.value)}
            className={FIELD}
          >
            <option value="">Choose…</option>
            {officerRoles.map((r) => (
              <option key={r}>{r}</option>
            ))}
          </select>
        </div>
      )}
    </>
  );
}

export function UsersPage() {
  const { user, authFetch, hasPermission } = useAuth();
  const qc = useQueryClient();
  const allInstitutions = !!user && hasPermission('user.manage_all');
  const canManage = allInstitutions || (!!user && hasPermission('user.manage_own'));
  const approved = user?.institution_status === 'approved';

  const [instId, setInstId] = useState('');
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<AuthUser | null>(null);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>('staff');
  const [officerRole, setOfficerRole] = useState('');
  const [created, setCreated] = useState<{ email: string; password: string } | null>(null);

  const instQ = useQuery({
    queryKey: ['institutions'],
    queryFn: () => authFetch<{ items: Institution[] }>('/institutions?limit=100'),
    enabled: allInstitutions,
  });
  const institutions = (instQ.data?.items ?? []).filter((i) => i.slug !== 'platform' && i.status === 'approved');
  const target = allInstitutions ? instId || institutions[0]?.id || '' : (user?.institution.id ?? '');

  const usersQ = useQuery({
    queryKey: ['users', target],
    queryFn: () => authFetch<UserPage>(`/users?limit=100&institution_id=${target}`),
    enabled: canManage && approved && !!target,
  });

  const close = () => {
    setAdding(false);
    setEditing(null);
  };
  const refresh = () => void qc.invalidateQueries({ queryKey: ['users'] });
  const officer_role = role === 'officer' ? officerRole : undefined;

  const create = useMutation({
    mutationFn: () =>
      authFetch<AuthUser>('/users', {
        method: 'POST',
        body: JSON.stringify({ institution_id: target, email, display_name: name, password, role, officer_role }),
      }),
    onSuccess: () => {
      setCreated({ email, password });
      close();
      refresh();
    },
  });
  const save = useMutation({
    mutationFn: (v: { id: string; body: object }) =>
      authFetch<AuthUser>(`/users/${v.id}`, { method: 'PATCH', body: JSON.stringify(v.body) }),
    onSuccess: () => {
      close();
      refresh();
    },
  });

  if (!canManage || !approved) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-6 text-sm text-slate-700">
        {!user ? (
          <>
            <Link to="/login" className="font-semibold text-indigo-700 hover:underline">
              Sign in
            </Link>{' '}
            as an institution administrator to manage people.
          </>
        ) : canManage ? (
          'Your institution is waiting for approval. You can add people after the platform administrator approves it.'
        ) : (
          'Only administrators can manage people.'
        )}
      </div>
    );
  }

  const openAdd = () => {
    create.reset();
    setCreated(null);
    setEditing(null);
    setName('');
    setEmail('');
    setPassword(firstPassword());
    setRole('staff');
    setOfficerRole('');
    setAdding(true);
  };
  const openEdit = (u: AuthUser) => {
    save.reset();
    setAdding(false);
    setName(u.display_name);
    setRole(u.role as Role);
    setOfficerRole(u.officer_role ?? '');
    setEditing(u);
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (editing) save.mutate({ id: editing.id, body: { display_name: name, role, officer_role } });
    else create.mutate();
  };
  const setActive = (u: AuthUser, is_active: boolean) => {
    if (!is_active && !window.confirm(`Stop ${u.display_name} from signing in?`)) return;
    save.mutate({ id: u.id, body: { is_active } });
  };

  const busy = create.isPending || save.isPending;
  const officerRoles = usersQ.data?.officer_roles ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">People (C2)</h1>
          <p className="mt-1 text-sm text-slate-600">
            {allInstitutions ? 'Accounts of each approved institution.' : `Accounts of ${user.institution.name}.`}
          </p>
        </div>
        <button type="button" onClick={openAdd} disabled={!target} className={PRIMARY}>
          <UserPlus className="h-4 w-4" /> Add person
        </button>
      </div>

      {allInstitutions && (
        <div className="max-w-sm">
          <label htmlFor="user-inst" className={LABEL}>
            Institution
          </label>
          <select
            id="user-inst"
            value={target}
            onChange={(e) => {
              close();
              setCreated(null);
              setInstId(e.target.value);
            }}
            className={FIELD}
          >
            {institutions.map((i) => (
              <option key={i.id} value={i.id}>
                {i.name}
              </option>
            ))}
          </select>
        </div>
      )}

      {created && (
        <div role="status" className="rounded-xl border border-emerald-200 bg-emerald-50 p-5 text-sm text-emerald-900">
          <p className="font-semibold">Account created. Give these to the person privately; they are shown only now.</p>
          <dl className="mt-3 grid max-w-xl grid-cols-[8rem_1fr] gap-y-1 text-slate-900">
            <dt>Email</dt>
            <dd className="break-all font-mono">{created.email}</dd>
            <dt>First password</dt>
            <dd id="created-password" className="break-all font-mono">{created.password}</dd>
          </dl>
          <p className="mt-3">QuillGate asks them to choose their own password when they first sign in.</p>
        </div>
      )}

      {(adding || editing) && (
        <form onSubmit={submit} className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h2 className="text-base font-bold text-slate-900">
            {editing ? `Edit ${editing.display_name}` : 'Add a person'}
          </h2>
          <ErrorNote error={create.error} />
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label htmlFor="user-name" className={LABEL}>
                Full name
              </label>
              <input
                id="user-name"
                required
                minLength={2}
                maxLength={80}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className={FIELD}
              />
            </div>
            {!editing && (
              <>
                <div>
                  <label htmlFor="user-email" className={LABEL}>
                    Email (used to sign in)
                  </label>
                  <input
                    id="user-email"
                    type="email"
                    required
                    autoComplete="off"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className={FIELD}
                  />
                </div>
                <div>
                  <label htmlFor="user-password" className={LABEL}>
                    First password (12+ characters, a letter and a digit)
                  </label>
                  <input
                    id="user-password"
                    required
                    minLength={12}
                    maxLength={128}
                    autoComplete="off"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className={`${FIELD} font-mono`}
                  />
                </div>
              </>
            )}
            <RoleFields {...{ role, setRole, officerRole, setOfficerRole, officerRoles }} />
          </div>
          <div className="flex gap-2">
            <button type="submit" disabled={busy} className={PRIMARY}>
              {busy ? 'Saving…' : editing ? 'Save changes' : 'Create account'}
            </button>
            <button type="button" onClick={close} className={SECONDARY}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <ErrorNote error={save.error ?? usersQ.error ?? instQ.error} />

      <section className="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">
            <tr>
              <th className="px-5 py-3">Person</th>
              <th className="px-5 py-3">Role</th>
              <th className="px-5 py-3">Last sign-in</th>
              <th className="px-5 py-3">Status</th>
              <th className="px-5 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {usersQ.isLoading && (
              <tr>
                <td colSpan={5} className="px-5 py-4 text-slate-500">
                  Loading…
                </td>
              </tr>
            )}
            {usersQ.data?.items.map((u) => (
              <tr key={u.id}>
                <td className="px-5 py-3">
                  <div className="font-semibold text-slate-900">
                    {u.display_name}
                    {u.id === user.id && <span className="font-normal text-slate-500"> (you)</span>}
                  </div>
                  <div className="text-xs text-slate-500">{u.email}</div>
                </td>
                <td className="px-5 py-3 text-slate-700">
                  {ROLE_LABEL[u.role]}
                  {u.officer_role && ` · ${u.officer_role}`}
                </td>
                <td className="px-5 py-3 text-slate-600">
                  {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}
                </td>
                <td className="px-5 py-3">
                  <StatusChip tone={u.is_active ? 'green' : 'grey'} label={u.is_active ? 'Active' : 'Deactivated'} />
                </td>
                <td className="px-5 py-3 text-right">
                  {u.id !== user.id && (
                    <div className="inline-flex gap-2">
                      <button type="button" onClick={() => openEdit(u)} disabled={busy} className={SECONDARY}>
                        <Pencil className="h-3.5 w-3.5" /> Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => setActive(u, !u.is_active)}
                        disabled={busy}
                        className={SECONDARY}
                      >
                        {u.is_active ? 'Deactivate' : 'Reactivate'}
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
