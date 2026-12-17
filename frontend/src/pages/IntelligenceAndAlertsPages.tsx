import React, { useEffect, useState } from 'react';
import {
  Activity,
  Bell,
  CheckCircle2,
  ExternalLink,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { CyberChatAssistant } from '../components/CyberChatAssistant';
import { useApp } from '../context/AppContext';
import { formatLocaleDate } from '../i18n/translations';
import { apiRequest } from '../services/api';
import type { ThreatAlert } from '../types/api';

interface IntegrationEntry {
  name: string;
  provider?: string;
  configured: boolean;
  mode: string;
  required_env: string[];
}

export const AIIntelligencePage: React.FC = () => {
  const { t, lastScan } = useApp();
  const [integrations, setIntegrations] = useState<Record<string, IntegrationEntry>>({});
  const [privacyNote, setPrivacyNote] = useState('');
  const [loadErr, setLoadErr] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const res = await apiRequest<{
          integrations: Record<string, IntegrationEntry>;
          privacy_notice: string;
        }>('/scans/integrations');
        setIntegrations(res.integrations);
        setPrivacyNote(res.privacy_notice);
      } catch (err) {
        setLoadErr(err instanceof Error ? err.message : 'Unable to fetch engine status.');
      }
    })();
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.aiIntel}</h1>
        <p className="mt-1 text-sm text-slate-300">
          Transparent multi-engine detection status, configured API readiness, and explainable 0–100 risk scoring.
        </p>
      </div>

      {/* Honest Integration Matrix */}
      <section className="cyber-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <Activity className="h-5 w-5 text-cyan-300" aria-hidden="true" />
            Configured vs Optional External Engines
          </h2>
          <span className="text-xs text-slate-300">{privacyNote}</span>
        </div>
        {loadErr ? (
          <div role="alert" className="mt-4 rounded-lg border border-red-500/40 bg-red-950/40 p-3 text-xs text-red-200">
            {loadErr}
          </div>
        ) : (
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            {Object.entries(integrations).map(([key, item]) => (
              <div
                key={key}
                className="rounded-xl border border-slate-800 bg-slate-900/70 p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-white">{item.name}</span>
                  {item.configured ? (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2.5 py-0.5 text-xs font-semibold text-emerald-200">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Ready
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded-full bg-slate-800 px-2.5 py-0.5 text-xs font-semibold text-slate-200">
                      <XCircle className="h-3.5 w-3.5 text-amber-300" aria-hidden="true" /> Not configured
                    </span>
                  )}
                </div>
                <div className="mt-2 font-mono text-xs text-slate-400">
                  Config: {item.required_env.join(', ')}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Explainable Risk Scoring Methodology */}
      <section className="cyber-card p-5 sm:p-6">
        <h2 className="flex items-center gap-2 text-base font-bold text-white">
          <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
          Explainable Risk Scoring Methodology (0–100)
        </h2>
        <div className="mt-3 grid gap-3 sm:grid-cols-5 text-xs">
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-3">
            <div className="font-bold text-emerald-300">0–20: LOW RISK</div>
            <p className="mt-1 text-slate-200">No major threats matched; still verify independently.</p>
          </div>
          <div className="rounded-lg border border-lime-500/40 bg-lime-950/30 p-3">
            <div className="font-bold text-lime-300">21–40: CAUTION</div>
            <p className="mt-1 text-slate-200">Minor or unverified anomalies detected.</p>
          </div>
          <div className="rounded-lg border border-amber-500/40 bg-amber-950/40 p-3">
            <div className="font-bold text-amber-300">41–60: MEDIUM RISK</div>
            <p className="mt-1 text-slate-200">Be careful; do not enter credentials or pay.</p>
          </div>
          <div className="rounded-lg border border-red-500/50 bg-red-950/50 p-3">
            <div className="font-bold text-red-300">61–80: HIGH RISK</div>
            <p className="mt-1 text-slate-200">Dangerous pattern match. Do not click or share OTP.</p>
          </div>
          <div className="rounded-lg border border-rose-400/60 bg-rose-950/70 p-3">
            <div className="font-bold text-rose-200">81–100: CRITICAL</div>
            <p className="mt-1 text-slate-100">Severe multi-engine threat confirmation.</p>
          </div>
        </div>
      </section>

      {/* ChatGPT-Style Cybersecurity Assistant */}
      <CyberChatAssistant
        scanRef={lastScan?.saved_by_user ? lastScan.scan_ref : null}
        title="CyberShield AI Conversational Assistant"
        subtitle={
          lastScan
            ? `Grounded in latest scan ${lastScan.scan_ref} (${lastScan.risk_score}/100) — ask anything or start a new chat.`
            : t.result.assistantDesc
        }
      />
    </div>
  );
};

export const LiveAlertsPage: React.FC = () => {
  const { t, language } = useApp();
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = async () => {
    setLoading(true);
    setError(null);
    try {
      const qs = severityFilter ? `?severity=${encodeURIComponent(severityFilter)}` : '';
      const res = await apiRequest<{ items: ThreatAlert[]; last_updated: string | null }>(
        `/alerts${qs}`
      );
      setAlerts(res.items);
      setLastUpdated(res.last_updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load alerts.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAlerts();
  }, [severityFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.liveAlerts}</h1>
          <p className="mt-1 text-sm text-slate-300">
            Verified advisories from I4C, CERT-In, RBI Sachet, NPCI, and DoT Sanchar Saathi.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="cyber-input w-44"
            aria-label="Filter alerts by severity"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>
        </div>
      </div>

      {lastUpdated && (
        <div className="text-xs text-slate-300">
          Last advisory sync: {formatLocaleDate(lastUpdated, language)}
        </div>
      )}

      {error ? (
        <div role="alert" className="cyber-card border-red-500/40 p-6 text-center text-sm text-red-200">
          <p>{error}</p>
          <button type="button" onClick={() => void loadAlerts()} className="btn-secondary mt-3 text-xs">
            {t.common.retry}
          </button>
        </div>
      ) : loading ? (
        <div className="cyber-card p-8 text-center text-sm text-slate-300">{t.common.loading}</div>
      ) : (
        <div className="grid gap-4">
          {alerts.map((a) => (
            <article key={a.id} className="cyber-card p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Bell className="h-4 w-4 text-amber-300" aria-hidden="true" />
                  <h2 className="text-base font-bold text-white">{a.title}</h2>
                </div>
                <div className="flex items-center gap-2">
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-xs font-medium text-slate-200">
                    {a.category.replace(/_/g, ' ')}
                  </span>
                  <span
                    className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${
                      a.severity === 'critical'
                        ? 'bg-red-500/20 text-red-200'
                        : a.severity === 'high'
                        ? 'bg-amber-500/20 text-amber-200'
                        : 'bg-cyan-500/20 text-cyan-200'
                    }`}
                  >
                    {a.severity}
                  </span>
                </div>
              </div>
              <p className="mt-2 text-sm text-slate-200">{a.summary}</p>
              <div className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-950/35 p-3 text-xs text-emerald-100">
                <strong>Safety Recommendation:</strong> {a.safety_recommendation}
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300">
                <span>
                  Source: <strong className="text-white">{a.source_name}</strong> • Published{' '}
                  {formatLocaleDate(a.published_at, language, true)}
                </span>
                <a
                  href={a.source_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-semibold text-cyan-300 hover:underline"
                >
                  Open Original Source <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                </a>
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
};
