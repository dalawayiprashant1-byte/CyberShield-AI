import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  Info,
  PhoneCall,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { formatLocaleDate } from '../i18n/translations';
import { downloadPdfReport } from '../services/api';
import type { ScanResult } from '../types/api';
import { CyberChatAssistant } from './CyberChatAssistant';

interface RiskResultPanelProps {
  result: ScanResult;
}

const RISK_STYLES: Record<
  ScanResult['risk_category'],
  {
    banner: string;
    ring: string;
    badge: string;
    scoreColor: string;
  }
> = {
  LOW_RISK: {
    banner: 'border-emerald-500/50 bg-emerald-950/50 text-emerald-100',
    ring: 'border-emerald-400 text-emerald-300',
    badge: 'bg-emerald-500/20 text-emerald-200 border-emerald-500/40',
    scoreColor: 'text-emerald-300',
  },
  CAUTION: {
    banner: 'border-lime-500/50 bg-lime-950/40 text-lime-100',
    ring: 'border-lime-400 text-lime-300',
    badge: 'bg-lime-500/20 text-lime-200 border-lime-500/40',
    scoreColor: 'text-lime-300',
  },
  MEDIUM_RISK: {
    banner: 'border-amber-500/60 bg-amber-950/50 text-amber-100',
    ring: 'border-amber-400 text-amber-300',
    badge: 'bg-amber-500/20 text-amber-200 border-amber-500/40',
    scoreColor: 'text-amber-300',
  },
  HIGH_RISK: {
    banner: 'border-red-500/80 bg-red-950/75 text-red-50',
    ring: 'border-red-400 text-red-300',
    badge: 'bg-red-500/30 text-red-100 border-red-400/50',
    scoreColor: 'text-red-300',
  },
  CRITICAL_RISK: {
    banner: 'border-rose-400 bg-rose-950/85 text-white shadow-lg shadow-red-950/60',
    ring: 'border-rose-400 text-rose-300',
    badge: 'bg-rose-600/40 text-rose-100 border-rose-300/60',
    scoreColor: 'text-rose-300',
  },
};

export const RiskResultPanel: React.FC<RiskResultPanelProps> = ({ result }) => {
  const { language, t, pushToast } = useApp();
  const [downloadingPdf, setDownloadingPdf] = useState(false);

  const style = RISK_STYLES[result.risk_category] || RISK_STYLES.MEDIUM_RISK;
  const isHighOrCritical =
    result.risk_category === 'HIGH_RISK' || result.risk_category === 'CRITICAL_RISK';
  const summaryText =
    language === 'kn' ? result.summary_kn : language === 'hi' ? result.summary_hi : result.summary_en;
  const rec = result.recommendations[language] || result.recommendations.en;

  const handleDownloadPdf = async () => {
    if (!result.saved_by_user) {
      pushToast('warning', t.result.pdfRequiresHistory);
      return;
    }
    setDownloadingPdf(true);
    try {
      await downloadPdfReport(result.scan_ref);
      pushToast('success', `Downloaded CyberShield-Report-${result.scan_ref}.pdf`);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'PDF download failed');
    } finally {
      setDownloadingPdf(false);
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className="space-y-6"
    >
      {/* High-Visibility Alert Decision Banner */}
      <div className={`rounded-xl border-2 p-5 sm:p-6 ${style.banner}`} role="region" aria-live="polite">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-4">
            <div className="mt-0.5 shrink-0">
              {isHighOrCritical ? (
                <AlertOctagon className="h-10 w-10 text-red-300" aria-hidden="true" />
              ) : result.risk_category === 'MEDIUM_RISK' ? (
                <AlertTriangle className="h-10 w-10 text-amber-300" aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-10 w-10 text-emerald-300" aria-hidden="true" />
              )}
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className={`rounded-full border px-2.5 py-0.5 text-xs font-bold tracking-wide ${style.badge}`}>
                  {result.risk_label}
                </span>
                <span className="rounded-full border border-slate-500/60 bg-slate-900/70 px-2.5 py-0.5 font-mono text-xs text-slate-200">
                  Ref: {result.scan_ref}
                </span>
                <span className="rounded-full border border-slate-500/60 bg-slate-900/70 px-2.5 py-0.5 text-xs text-slate-200">
                  Confidence: {result.confidence_level}
                </span>
              </div>

              <h3 className="mt-2 text-lg font-bold sm:text-xl">
                {isHighOrCritical
                  ? t.risk.highTitle
                  : result.risk_category === 'MEDIUM_RISK'
                  ? t.risk.mediumTitle
                  : result.risk_category === 'CAUTION'
                  ? t.risk.cautionTitle
                  : t.risk.lowTitle}
              </h3>

              <p className="mt-1.5 text-sm text-slate-100">{summaryText}</p>

              {isHighOrCritical ? (
                <ul className="mt-3 grid gap-1.5 sm:grid-cols-2">
                  {t.risk.highBullets.map((item) => (
                    <li
                      key={item}
                      className="flex items-center gap-2 rounded-md bg-red-900/70 border border-red-400/30 px-2.5 py-1.5 text-xs font-bold tracking-wide text-white"
                    >
                      <XCircle className="h-4 w-4 shrink-0 text-red-200" aria-hidden="true" />
                      {item}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 text-xs text-slate-200">
                  {result.risk_category === 'MEDIUM_RISK'
                    ? t.risk.mediumDesc
                    : result.risk_category === 'CAUTION'
                    ? t.risk.cautionDesc
                    : t.risk.lowDesc}
                </p>
              )}
            </div>
          </div>

          <div className="flex shrink-0 flex-col gap-2 self-start lg:self-center">
            <div className="flex items-center gap-5">
              <div className={`flex h-24 w-24 flex-col items-center justify-center rounded-full border-4 bg-slate-950/80 ${style.ring}`}>
                <span className={`text-3xl font-extrabold leading-none ${style.scoreColor}`}>
                  {result.risk_score}
                </span>
                <span className="mt-1 text-xs font-semibold text-slate-300">
                  / 100
                </span>
              </div>
              <div className="flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() => void handleDownloadPdf()}
                  disabled={downloadingPdf || !result.saved_by_user}
                  className="btn-secondary text-xs"
                  title={!result.saved_by_user ? t.result.pdfRequiresHistory : undefined}
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  {downloadingPdf ? '...' : t.common.downloadPdf}
                </button>
                <a href="tel:1930" className="btn-danger text-xs">
                  <PhoneCall className="h-4 w-4" aria-hidden="true" />
                  {t.emergency.short1930}
                </a>
              </div>
            </div>
            {!result.saved_by_user && (
              <p className="max-w-[230px] text-xs text-amber-200">{t.result.pdfRequiresHistory}</p>
            )}
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/15 pt-3 text-xs text-slate-200">
          <span>
            <strong>Category:</strong> {result.scam_category.replace(/_/g, ' ')} •{' '}
            <strong>Scanned:</strong> {formatLocaleDate(result.created_at, language)}
          </span>
          <span>{result.uncertainty_notice}</span>
        </div>
      </div>

      {/* Warning Signals + Safety Checks */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="cyber-card p-5">
          <h4 className="flex items-center gap-2 text-base font-semibold text-white">
            <ShieldAlert className="h-5 w-5 text-cyan-300" aria-hidden="true" />
            {t.result.indicatorsTitle} ({result.indicators.length})
          </h4>
          {result.indicators.length === 0 ? (
            <div className="mt-4 rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-sm text-slate-200">
              {t.result.noIndicators}
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              {result.indicators.map((ind) => (
                <div
                  key={ind.id}
                  className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-white">{ind.title}</span>
                    <span
                      className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${
                        ind.severity === 'critical' || ind.severity === 'high'
                          ? 'bg-red-500/20 text-red-200'
                          : ind.severity === 'medium'
                          ? 'bg-amber-500/20 text-amber-200'
                          : 'bg-cyan-500/20 text-cyan-200'
                      }`}
                    >
                      {ind.severity}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-200">{ind.description}</p>
                  <div className="mt-2 flex flex-wrap gap-3 text-xs text-slate-400">
                    <span>Engine: {ind.engine}</span>
                    <span>Confidence: {Math.round(ind.confidence * 100)}%</span>
                    <span>Evidence: {ind.evidence}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="cyber-card p-5">
          <h4 className="flex items-center gap-2 text-base font-semibold text-white">
            <Cpu className="h-5 w-5 text-cyan-300" aria-hidden="true" />
            {t.result.enginesTitle}
          </h4>
          <p className="mt-1 text-xs text-slate-300">{t.result.enginesSub}</p>
          <div className="mt-4 space-y-2.5">
            {result.engines.map((eng) => (
              <div
                key={eng.engine_id}
                className="rounded-lg border border-slate-800 bg-slate-900/60 p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium text-slate-100">{eng.engine_name}</span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase ${
                      eng.status === 'completed'
                        ? 'bg-emerald-500/20 text-emerald-200'
                        : eng.status === 'unavailable'
                        ? 'bg-slate-700/80 text-slate-200'
                        : 'bg-amber-500/20 text-amber-200'
                    }`}
                  >
                    {eng.status}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-200">{eng.raw_summary}</p>
                <div className="mt-1 text-xs text-slate-400">Source: {eng.source}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Personalized 6-Part Solution Engine */}
      <div className="cyber-card p-5 sm:p-6">
        <h4 className="flex items-center gap-2 text-base font-semibold text-white">
          <CheckCircle2 className="h-5 w-5 text-emerald-400" aria-hidden="true" />
          {t.result.solutionTitle}
        </h4>
        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <h5 className="text-xs font-bold uppercase tracking-wider text-cyan-300">
              {t.result.step1}
            </h5>
            <p className="mt-1.5 text-sm text-slate-100">{rec.what_happened}</p>
            <h5 className="mt-4 text-xs font-bold uppercase tracking-wider text-cyan-300">
              {t.result.step2}
            </h5>
            <p className="mt-1.5 text-sm text-slate-100">{rec.why_suspicious}</p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <h5 className="text-xs font-bold uppercase tracking-wider text-red-300">
              {t.result.step3}
            </h5>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-sm text-slate-100">
              {rec.what_to_avoid.map((a) => (
                <li key={a}>{a}</li>
              ))}
            </ul>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <h5 className="text-xs font-bold uppercase tracking-wider text-emerald-300">
              {t.result.step4}
            </h5>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-sm text-slate-100">
              {rec.immediate_actions.map((a) => (
                <li key={a}>{a}</li>
              ))}
            </ul>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
            <h5 className="text-xs font-bold uppercase tracking-wider text-amber-300">
              {t.result.step5and6}
            </h5>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-sm text-slate-100">
              {rec.whom_to_contact.map((c) => (
                <li key={c}>{c}</li>
              ))}
              {rec.where_to_report.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      {/* ChatGPT-Style AI Response Assistant */}
      <CyberChatAssistant
        scanRef={result.saved_by_user ? result.scan_ref : null}
        title={t.result.assistantTitle}
        subtitle={t.result.assistantDesc}
        initialSuggestions={t.result.quickQuestions}
        compact
      />

      <div className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" aria-hidden="true" />
        <span>{t.risk.notGuaranteed}</span>
      </div>
    </motion.div>
  );
};
