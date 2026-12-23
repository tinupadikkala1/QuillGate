import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Inbox, Send, Plus } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { ProfileChip, StatusChip } from '../components/ui/Chip';

interface DocListItem {
  id: string;
  title: string;
  document_type: string;
  status: string;
  recipient_status: string | null;
  counterparty: { name: string } | null;
  profile: { id: number; name: string } | null;
  size_bytes: number;
  created_at: string;
  sent_at: string | null;
}

export function DocumentsPage({ box }: { box: 'inbox' | 'outbox' }) {
  const { user, authFetch } = useAuth();

  const query = useQuery({
    queryKey: ['documents', box],
    queryFn: () => authFetch<{ items: DocListItem[]; total: number }>(`/documents?box=${box}&limit=50`),
    enabled: Boolean(user),
  });

  if (!user) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
        {box === 'inbox' ? (
          <Inbox className="mx-auto h-10 w-10 text-indigo-500" />
        ) : (
          <Send className="mx-auto h-10 w-10 text-indigo-500" />
        )}
        <h2 className="mt-3 text-lg font-bold text-slate-900">Sign in to view your {box}</h2>
        <Link
          to="/login"
          className="mt-4 inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
        >
          Go to Sign In
        </Link>
      </div>
    );
  }

  const tone = (s: string) =>
    s === 'VERIFIED' || s === 'SENT'
      ? 'green'
      : s === 'REVOKED' || s === 'REJECTED' || s === 'VERIFICATION_FAILED'
      ? 'red'
      : s === 'DELIVERED' || s === 'READY'
      ? 'blue'
      : 'amber';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold capitalize tracking-tight text-slate-900">{box}</h1>
          <p className="mt-1 text-sm text-slate-600">
            {box === 'inbox' ? 'Documents delivered to your institution.' : 'Documents prepared or sent by your institution.'}
          </p>
        </div>
        {box === 'outbox' && (
          <Link
            to="/documents/new"
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
          >
            <Plus className="h-4 w-4" /> New Document
          </Link>
        )}
      </div>

      <section className="rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">
              <tr>
                <th className="px-5 py-3">Title</th>
                <th className="px-5 py-3">Type</th>
                {box === 'inbox' && <th className="px-5 py-3">Sender</th>}
                <th className="px-5 py-3">Profile</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3">Size</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {query.data?.items.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-sm text-slate-500">
                    {box === 'inbox' ? 'Nothing in your inbox yet.' : 'No documents sent yet. Start with New Document.'}
                  </td>
                </tr>
              )}
              {query.data?.items.map((d) => {
                const st = box === 'inbox' && d.recipient_status ? d.recipient_status : d.status;
                return (
                  <tr key={d.id} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3 font-semibold text-indigo-700">
                      <Link to={`/documents/${d.id}`} className="hover:underline">
                        {d.title}
                      </Link>
                    </td>
                    <td className="px-5 py-3 text-xs capitalize text-slate-600">
                      {d.document_type.replace(/_/g, ' ')}
                    </td>
                    {box === 'inbox' && (
                      <td className="px-5 py-3 text-slate-700">{d.counterparty?.name ?? '—'}</td>
                    )}
                    <td className="px-5 py-3">
                      {d.profile ? <ProfileChip name={d.profile.name} /> : <span className="text-xs text-slate-400">—</span>}
                    </td>
                    <td className="px-5 py-3">
                      <StatusChip tone={tone(st)} label={st} />
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-600">
                      {d.size_bytes.toLocaleString()} B
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
