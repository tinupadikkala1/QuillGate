import { Link } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { ApprovalRulesPanel } from '../components/ApprovalRulesPanel';
import { OfficerInbox } from '../components/OfficerInbox';

export function ApprovalsPage() {
  const { user, hasPermission } = useAuth();
  const isOfficer = hasPermission('approval.sign');

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Approvals (A3)</h1>
        <p className="mt-1 text-sm text-slate-600">
          {isOfficer
            ? 'Review each document and sign it, or send it back with a reason.'
            : 'Choose which documents need signatures from your officers before they can be sent.'}
        </p>
      </div>
      {!user ? (
        <div className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
          <h2 className="text-lg font-bold text-slate-900">Sign in to see approvals</h2>
          <Link
            to="/login"
            className="mt-4 inline-flex items-center rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
          >
            Go to Sign In
          </Link>
        </div>
      ) : isOfficer ? (
        <OfficerInbox />
      ) : (
        <ApprovalRulesPanel />
      )}
    </div>
  );
}
