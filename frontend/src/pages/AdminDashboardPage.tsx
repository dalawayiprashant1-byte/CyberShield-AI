import React, { useEffect, useState } from 'react';
import { Check, LayoutDashboard, ShieldAlert, Users, X } from 'lucide-react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useApp } from '../context/AppContext';
import { formatLocaleDate } from '../i18n/translations';
import { apiRequest } from '../services/api';

interface AdminOverview {
  total_users: number;
  total_scans: number;
  threat_detections: number;
  pending_moderation_reports: number;
  risk_distribution: Record<string, number>;
  scan_type_distribution: Record<string, number>;
}

interface ModReport {
  id: string;
  report_type: string;
  category: string;
  target_value: string;
  description: string;
  status: string;
  report_count: number;
}

interface AdminUser {
  id: string;
  email: string;
  full_name: string;
  role: 'user' | 'moderator' | 'admin';
  is_active: boolean;
  is_verified: boolean;
}

interface AuditEntry {
  id: string;
  action: string;
  resource_type: string;
  ip_address: string;
  severity: string;
  created_at: string;
}

export const AdminDashboardPage: React.FC = () => {
  const { user, language, t, pushToast } = useApp();
  const [overview, setOverview] = useState<AdminOverview | null>(null);
  const [reports, setReports] = useState<ModReport[]>([]);
  const [usersList, setUsersList] = useState<AdminUser[]>([]);
  const [logs, setLogs] = useState<AuditEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadAdminData = async () => {
    setLoading(true);
    try {
      const [ov, reps, usrs, aud] = await Promise.all([
        apiRequest<AdminOverview>('/admin/overview'),
        apiRequest<ModReport[]>('/admin/moderation/reports'),
        apiRequest<AdminUser[]>('/admin/users'),
        apiRequest<AuditEntry[]>('/admin/audit-logs?limit=25'),
      ]);
      setOverview(ov);
      setReports(reps);
      setUsersList(usrs);
      setLogs(aud);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Admin access required.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (user?.role === 'admin') {
      void loadAdminData();
    }
  }, [user]);

  if (!user || user.role !== 'admin') {
    return (
      <div className="cyber-card mx-auto max-w-lg p-8 text-center">
        <ShieldAlert className="mx-auto h-10 w-10 text-red-400" aria-hidden="true" />
        <h1 className="mt-3 text-xl font-bold text-white">Administrator Access Required</h1>
        <p className="mt-2 text-sm text-slate-300">
          This section enforces strict server-side Role-Based Access Control (RBAC). Sign in with an authorized administrator account.
        </p>
      </div>
    );
  }

  if (loading && !overview) {
    return <div className="cyber-card p-8 text-center text-sm text-slate-300">{t.common.loading}</div>;
  }

  if (error) {
    return (
      <div role="alert" className="cyber-card border-red-500/40 p-6 text-sm text-red-200">
        {error}
      </div>
    );
  }

  const moderate = async (id: string, status: 'verified' | 'rejected') => {
    setBusyId(id);
    try {
      await apiRequest(`/admin/moderation/reports/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status, moderator_notes: `Reviewed by ${user.email}` }),
      });
      pushToast('success', `Report marked ${status}.`);
      await loadAdminData();
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Moderation update failed');
    } finally {
      setBusyId(null);
    }
  };

  const scanTypeChart = overview
    ? Object.entries(overview.scan_type_distribution).map(([name, count]) => ({ name, count }))
    : [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white sm:text-3xl">
          <LayoutDashboard className="h-6 w-6 text-cyan-300" aria-hidden="true" />
          {t.nav.admin}
        </h1>
        <p className="mt-1 text-sm text-slate-300">
          Platform telemetry, community moderation queue, user RBAC management, and security audit logs.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="cyber-card p-4">
          <div className="text-xs text-slate-300">Registered Users</div>
          <div className="mt-1 text-2xl font-bold text-white">{overview?.total_users ?? 0}</div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs text-slate-300">Total Scans</div>
          <div className="mt-1 text-2xl font-bold text-cyan-300">{overview?.total_scans ?? 0}</div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs text-slate-300">High/Critical Detections</div>
          <div className="mt-1 text-2xl font-bold text-red-400">{overview?.threat_detections ?? 0}</div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs text-slate-300">Pending Moderation</div>
          <div className="mt-1 text-2xl font-bold text-amber-300">
            {overview?.pending_moderation_reports ?? 0}
          </div>
        </div>
      </div>

      <div className="cyber-card p-5">
        <h2 className="text-base font-bold text-white">Scan Volume by Input Type</h2>
        <div className="mt-3 h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={scanTypeChart}>
              <XAxis dataKey="name" stroke="#cbd5e1" fontSize={11} />
              <YAxis stroke="#cbd5e1" fontSize={11} allowDecimals={false} />
              <Tooltip contentStyle={{ backgroundColor: '#0F172A', borderColor: '#334155' }} />
              <Bar dataKey="count" fill="#06b6d4" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="cyber-card p-5">
        <h2 className="text-base font-bold text-white">Community Moderation Queue</h2>
        <div className="mt-3 space-y-2.5">
          {reports.length === 0 ? (
            <div className="text-xs text-slate-300">No community reports in queue.</div>
          ) : (
            reports.map((rep) => (
              <div
                key={rep.id}
                className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div>
                  <div className="text-xs font-bold text-cyan-200">
                    [{rep.report_type}] {rep.target_value} • {rep.status.toUpperCase()} ({rep.report_count}x)
                  </div>
                  <div className="mt-1 text-xs text-slate-200">{rep.description}</div>
                </div>
                <div className="flex gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={busyId === rep.id}
                    onClick={() => void moderate(rep.id, 'verified')}
                    className="inline-flex items-center gap-1 rounded bg-emerald-700 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-600 disabled:opacity-50"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden="true" /> Verify
                  </button>
                  <button
                    type="button"
                    disabled={busyId === rep.id}
                    onClick={() => void moderate(rep.id, 'rejected')}
                    className="inline-flex items-center gap-1 rounded bg-red-700 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-red-600 disabled:opacity-50"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" /> Reject
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="cyber-card p-5">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <Users className="h-4 w-4 text-cyan-300" aria-hidden="true" /> User Management
          </h2>
          <div className="mt-3 space-y-2 max-h-72 overflow-y-auto">
            {usersList.map((u) => (
              <div
                key={u.id}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 text-xs"
              >
                <div>
                  <div className="font-semibold text-white">{u.full_name}</div>
                  <div className="text-slate-300">{u.email}</div>
                </div>
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono uppercase text-cyan-200">
                  {u.role}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="cyber-card p-5">
          <h2 className="text-base font-bold text-white">Security Audit Logs</h2>
          <div className="mt-3 space-y-2 max-h-72 overflow-y-auto font-mono text-xs">
            {logs.map((l) => (
              <div
                key={l.id}
                className="flex items-center justify-between rounded border border-slate-800 bg-slate-900/60 px-2.5 py-2"
              >
                <span className="text-slate-100">{l.action}</span>
                <span className="text-slate-400">
                  {l.ip_address} • {formatLocaleDate(l.created_at, language)}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
