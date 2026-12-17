import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Bell,
  BookOpen,
  ExternalLink,
  History,
  PhoneCall,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ScannerWorkspace } from '../components/ScannerWorkspace';
import { useApp } from '../context/AppContext';
import { formatLocaleDate } from '../i18n/translations';
import { apiRequest } from '../services/api';
import type { ScanResult, ThreatAlert } from '../types/api';

interface PlatformStats {
  total_scans: number;
  high_risk_detected: number;
  active_official_alerts: number;
  verified_directory_entries: number;
  community_reports_submitted: number;
  scans_by_risk: Record<string, number>;
}

const POPULAR_SCAM_CATEGORIES = [
  { id: 'digital_arrest', title: 'Digital Arrest Scams' },
  { id: 'upi_qr', title: 'UPI & QR Code Fraud' },
  { id: 'banking_kyc', title: 'Banking & KYC Phishing' },
  { id: 'malware_apk', title: 'WhatsApp APK Malware' },
  { id: 'fake_job', title: 'Fake Job & Task Scams' },
  { id: 'investment_scam', title: 'Investment & Loan Apps' },
];

export const HomePage: React.FC = () => {
  const { t, language, lastScan } = useApp();
  const [stats, setStats] = useState<PlatformStats | null>(null);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [recentScans, setRecentScans] = useState<ScanResult[]>([]);

  useEffect(() => {
    void (async () => {
      try {
        const [st, al] = await Promise.all([
          apiRequest<PlatformStats>('/dashboard/stats'),
          apiRequest<{ items: ThreatAlert[] }>('/alerts'),
        ]);
        setStats(st);
        setAlerts(al.items.slice(0, 3));
      } catch {
        // non-blocking
      }
      try {
        const hist = await apiRequest<{ items: ScanResult[] }>('/history?limit=4');
        setRecentScans(hist.items);
      } catch {
        // guest with zero history yet
      }
    })();
  }, [lastScan]);

  // Accessible high-contrast colors on dark #0F172A card (>= 3:1 WCAG 1.4.11)
  const riskChartData = stats
    ? [
        { name: 'Low', count: stats.scans_by_risk.LOW_RISK || 0, color: '#10b981' },
        { name: 'Caution', count: stats.scans_by_risk.CAUTION || 0, color: '#84cc16' },
        { name: 'Medium', count: stats.scans_by_risk.MEDIUM_RISK || 0, color: '#f59e0b' },
        { name: 'High', count: stats.scans_by_risk.HIGH_RISK || 0, color: '#ef4444' },
        { name: 'Critical', count: stats.scans_by_risk.CRITICAL_RISK || 0, color: '#f43f5e' },
      ]
    : [];

  return (
    <div className="space-y-8">
      {/* Hero + Emergency Shortcuts */}
      <section className="relative overflow-hidden rounded-2xl border border-cyan-500/20 bg-gradient-to-br from-[#0D162B] via-[#091020] to-[#070B14] p-6 sm:p-8">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-3xl">
            <span className="inline-flex items-center gap-2 rounded-full border border-cyan-400/30 bg-cyan-500/10 px-3 py-1 text-xs font-bold tracking-wider text-cyan-200">
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              {t.tagline}
            </span>
            <h1 className="mt-4 text-3xl font-extrabold tracking-tight text-white sm:text-4xl lg:text-5xl">
              {t.heroTitle}
            </h1>
            <p className="mt-3 max-w-2xl text-sm text-slate-200 sm:text-base">
              {t.heroSubtitle}
            </p>
          </div>

          <div className="flex flex-col gap-2.5 sm:flex-row lg:flex-col shrink-0">
            <a
              href="tel:1930"
              className="inline-flex items-center justify-center gap-2 rounded-xl border border-red-300/40 bg-red-700 px-4 py-3 text-sm font-bold text-white shadow-lg shadow-red-950/50 hover:bg-red-600 transition"
            >
              <PhoneCall className="h-4 w-4" aria-hidden="true" />
              {t.emergency.call1930}
            </a>
            <div className="flex gap-2">
              <a
                href="tel:112"
                className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl border border-amber-400/50 bg-amber-500/15 px-3 py-2 text-xs font-bold text-amber-200 hover:bg-amber-500/25"
              >
                {t.emergency.call112}
              </a>
              <a
                href="https://cybercrime.gov.in/"
                target="_blank"
                rel="noopener noreferrer"
                className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl border border-cyan-400/50 bg-cyan-500/15 px-3 py-2 text-xs font-bold text-cyan-200 hover:bg-cyan-500/25"
              >
                cybercrime.gov.in
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* Prominent Universal Scanner */}
      <section aria-label="Universal Threat Scanner">
        <ScannerWorkspace initialTab="url" compact />
      </section>

      {/* Live Statistics */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="cyber-card p-4">
          <div className="text-xs font-medium text-slate-300">{t.home.totalScans}</div>
          <div className="mt-1 text-2xl font-bold text-white">{stats?.total_scans ?? 0}</div>
          <div className="mt-1 text-xs text-cyan-300">Live platform count</div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs font-medium text-slate-300">{t.home.highRiskFlagged}</div>
          <div className="mt-1 text-2xl font-bold text-red-400">{stats?.high_risk_detected ?? 0}</div>
          <div className="mt-1 text-xs text-slate-400">Score 61–100 detections</div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs font-medium text-slate-300">{t.home.officialAdvisories}</div>
          <div className="mt-1 text-2xl font-bold text-amber-300">
            {stats?.active_official_alerts ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-400">I4C, RBI, CERT-In, DoT</div>
        </div>
        <div className="cyber-card p-4">
          <div className="text-xs font-medium text-slate-300">{t.home.verifiedHelplines}</div>
          <div className="mt-1 text-2xl font-bold text-emerald-300">
            {stats?.verified_directory_entries ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-400">Official directory records</div>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-3">
        {/* Latest Official Scam Alerts */}
        <section className="cyber-card p-5 lg:col-span-2">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-base font-bold text-white">
              <Bell className="h-4 w-4 text-amber-300" aria-hidden="true" />
              {t.home.latestAlerts}
            </h2>
            <Link to="/live-alerts" className="text-xs font-semibold text-cyan-300 hover:underline">
              {t.home.viewAllAlerts}
            </Link>
          </div>
          <div className="mt-4 space-y-3">
            {alerts.map((alert) => (
              <div
                key={alert.id}
                className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-white">{alert.title}</span>
                  <span
                    className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${
                      alert.severity === 'critical'
                        ? 'bg-red-500/20 text-red-200'
                        : 'bg-amber-500/20 text-amber-200'
                    }`}
                  >
                    {alert.severity}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-200">{alert.summary}</p>
                <div className="mt-2 flex items-center justify-between text-xs text-slate-400">
                  <span>Source: {alert.source_name}</span>
                  <a
                    href={alert.source_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-cyan-300 hover:underline"
                  >
                    Official Advisory <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </a>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Risk Distribution Analytics */}
        <section className="cyber-card p-5">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <TrendingUp className="h-4 w-4 text-cyan-300" aria-hidden="true" />
            {t.home.riskDist}
          </h2>
          <div className="mt-4 h-56 w-full">
            {stats && stats.total_scans > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={riskChartData}>
                  <XAxis dataKey="name" stroke="#cbd5e1" fontSize={11} />
                  <YAxis stroke="#cbd5e1" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0F172A',
                      borderColor: '#334155',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {riskChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-700 text-center text-xs text-slate-300 px-4">
                Run your first scan above to visualize risk breakdown analytics.
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Recent Scans + Popular Scam Categories */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="cyber-card p-5">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-base font-bold text-white">
              <History className="h-4 w-4 text-cyan-300" aria-hidden="true" />
              {t.home.recentHistory}
            </h2>
            <Link to="/history" className="text-xs font-semibold text-cyan-300 hover:underline">
              {t.home.manageHistory}
            </Link>
          </div>
          {recentScans.length === 0 ? (
            <div className="mt-4 rounded-xl border border-dashed border-slate-700 p-5 text-center text-xs text-slate-300">
              {t.home.noRecentHistory}
            </div>
          ) : (
            <div className="mt-4 space-y-2.5">
              {recentScans.map((scan) => (
                <Link
                  key={scan.scan_ref}
                  to={`/history?ref=${encodeURIComponent(scan.scan_ref)}`}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 p-3 hover:border-cyan-500/40 transition"
                >
                  <div className="min-w-0 pr-3">
                    <div className="truncate text-sm font-medium text-white">{scan.title}</div>
                    <div className="truncate text-xs text-slate-400">
                      {scan.scan_ref} • {formatLocaleDate(scan.created_at, language)}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 rounded-full px-2.5 py-0.5 text-xs font-bold ${
                      scan.risk_score >= 61
                        ? 'bg-red-500/20 text-red-200'
                        : scan.risk_score >= 41
                        ? 'bg-amber-500/20 text-amber-200'
                        : 'bg-emerald-500/20 text-emerald-200'
                    }`}
                  >
                    {scan.risk_score}/100
                  </span>
                </Link>
              ))}
            </div>
          )}
        </section>

        <section className="cyber-card p-5">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-base font-bold text-white">
              <BookOpen className="h-4 w-4 text-cyan-300" aria-hidden="true" />
              {t.home.popularScams}
            </h2>
            <Link to="/academy" className="text-xs font-semibold text-cyan-300 hover:underline">
              {t.home.allGuides}
            </Link>
          </div>
          <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
            {POPULAR_SCAM_CATEGORIES.map((cat) => (
              <Link
                key={cat.id}
                to={`/academy?topic=${encodeURIComponent(cat.id)}`}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 p-3 hover:border-cyan-500/40 transition"
              >
                <span className="text-xs font-semibold text-slate-100">{cat.title}</span>
                <ArrowRight className="h-3.5 w-3.5 text-cyan-300" aria-hidden="true" />
              </Link>
            ))}
          </div>
          <div className="mt-4 rounded-lg border border-amber-500/40 bg-amber-950/35 p-3 text-xs text-amber-100">
            <strong className="flex items-center gap-1.5">
              <ShieldAlert className="h-4 w-4 text-amber-300" aria-hidden="true" />
              {t.home.goldenRuleTitle}
            </strong>
            <span className="mt-1 block">{t.home.goldenRuleText}</span>
          </div>
        </section>
      </div>
    </div>
  );
};
