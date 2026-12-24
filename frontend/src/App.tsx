import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './auth/AuthContext';
import { AppShell } from './components/layout/AppShell';
import { Dashboard } from './pages/Dashboard';
import { LoginPage } from './pages/LoginPage';
import { KeysPage } from './pages/KeysPage';
import { InstitutionsPage } from './pages/InstitutionsPage';
import { NewDocumentPage } from './pages/NewDocumentPage';
import { DocumentsPage } from './pages/DocumentsPage';
import { DocumentDetailPage } from './pages/DocumentDetailPage';
import { ProtectionModes } from './pages/ProtectionModes';
import { RiskLab } from './pages/RiskLab';
import { AssuranceLab } from './pages/AssuranceLab';
import { AuditLogPage } from './pages/AuditLogPage';
import { AuditSealsPage } from './pages/AuditSealsPage';
import { SystemInfoPage } from './pages/SystemInfoPage';
import { GLOSSARY } from './lib/glossary';

const queryClient = new QueryClient();

function OfflineVerifierStub() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold tracking-tight text-slate-900">Offline Verifier (E3)</h1>
      <div className="rounded-xl border border-dashed border-slate-300 bg-white p-8 text-center">
        <p className="text-sm text-slate-700">
          Use the standalone CLI for fully offline checks with zero server trust:
        </p>
        <pre className="mt-3 inline-block rounded-lg bg-slate-950 px-4 py-2 font-mono text-xs text-emerald-300">
          pqdx-verify verify &lt;bundle.json&gt; --trust-anchor &lt;anchor.json&gt;
        </pre>
      </div>
    </div>
  );
}

function GlossaryPage() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Cryptography Glossary</h1>
        <p className="mt-1 text-sm text-slate-600">Plain-language definitions for every term in QuillGate / PQDX.</p>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        {Object.entries(GLOSSARY).map(([term, def]) => (
          <div key={term} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
            <div className="text-sm font-bold text-indigo-700">{term}</div>
            <p className="mt-1 text-xs leading-relaxed text-slate-600">{def}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <AppShell>
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/login" element={<LoginPage />} />
              <Route path="/documents/new" element={<NewDocumentPage />} />
              <Route path="/inbox" element={<DocumentsPage box="inbox" />} />
              <Route path="/outbox" element={<DocumentsPage box="outbox" />} />
              <Route path="/documents/:id" element={<DocumentDetailPage />} />
              <Route path="/keys" element={<KeysPage />} />
              <Route path="/audit" element={<AuditLogPage />} />
              <Route path="/advanced/audit-seals" element={<AuditSealsPage />} />
              <Route path="/admin/institutions" element={<InstitutionsPage />} />
              <Route path="/admin/system" element={<SystemInfoPage />} />
              <Route path="/advanced/modes" element={<ProtectionModes />} />
              <Route path="/advanced/risk" element={<RiskLab />} />
              <Route path="/advanced/assurance" element={<AssuranceLab />} />
              <Route path="/verify" element={<OfflineVerifierStub />} />
              <Route path="/glossary" element={<GlossaryPage />} />
            </Routes>
          </AppShell>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
