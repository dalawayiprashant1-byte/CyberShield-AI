import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Download, Eye, FileDown, History, Search, Trash2 } from 'lucide-react';
import { ConfirmModal } from '../components/ConfirmModal';
import { RiskResultPanel } from '../components/RiskResultPanel';
import { useApp } from '../context/AppContext';
import { formatLocaleDate } from '../i18n/translations';
import { apiRequest, downloadPdfReport } from '../services/api';
import type { ScanResult } from '../types/api';

export const HistoryPage: React.FC = () => {
  const { t, language, pushToast } = useApp();
  const [searchParams] = useSearchParams();
  const deepRef = searchParams.get('ref');

  const [items, setItems] = useState<ScanResult[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [q, setQ] = useState('');
  const [scanType, setScanType] = useState('');
  const [riskCat, setRiskCat] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [selectedScan, setSelectedScan] = useState<ScanResult | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<string | 'ALL' | null>(null);
  const [downloadingRef, setDownloadingRef] = useState<string | null>(null);

  const loadHistory = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (scanType) params.set('scan_type', scanType);
      if (riskCat) params.set('risk_category', riskCat);
      if (dateFrom) params.set('date_from', new Date(dateFrom).toISOString());
      if (dateTo) params.set('date_to', new Date(dateTo + 'T23:59:59Z').toISOString());
      const res = await apiRequest<{ total: number; items: ScanResult[] }>(
        `/history?${params.toString()}`
      );
      setItems(res.items);
      setTotal(res.total);
    } catch {
      setItems([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadHistory();
  }, [scanType, riskCat]);

  useEffect(() => {
    if (!deepRef) return;
    void apiRequest<ScanResult>(`/history/${encodeURIComponent(deepRef)}`)
      .then((rec) => setSelectedScan(rec))
      .catch(() => {});
  }, [deepRef]);

  const handleDownloadPdf = async (scanRef: string) => {
    setDownloadingRef(scanRef);
    try {
      await downloadPdfReport(scanRef);
      pushToast('success', `Downloaded report CyberShield-Report-${scanRef}.pdf`);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'PDF download failed');
    } finally {
      setDownloadingRef(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    try {
      if (deleteTarget === 'ALL') {
        await apiRequest('/history', { method: 'DELETE' });
        setSelectedScan(null);
        pushToast('success', 'All scan history and associated files permanently deleted.');
      } else {
        await apiRequest(`/history/${encodeURIComponent(deleteTarget)}`, { method: 'DELETE' });
        if (selectedScan?.scan_ref === deleteTarget) setSelectedScan(null);
        pushToast('success', `Scan ${deleteTarget} permanently deleted.`);
      }
      await loadHistory();
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setDeleteTarget(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.history}</h1>
          <p className="mt-1 text-sm text-slate-300">
            Search, filter, inspect, export PDF reports, or permanently delete saved scans ({total} total).
          </p>
        </div>
        {items.length > 0 && (
          <button
            type="button"
            onClick={() => setDeleteTarget('ALL')}
            className="btn-danger text-xs"
          >
            <Trash2 className="h-4 w-4" aria-hidden="true" />
            {t.common.clearAll}
          </button>
        )}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void loadHistory();
        }}
        className="cyber-card grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-6"
      >
        <div className="relative lg:col-span-2">
          <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-400" aria-hidden="true" />
          <input
            type="text"
            aria-label="Search scan history by reference, domain, or title"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search reference, domain, or title..."
            className="cyber-input pl-9"
          />
        </div>
        <select
          value={scanType}
          onChange={(e) => setScanType(e.target.value)}
          className="cyber-input"
          aria-label="Filter by scan type"
        >
          <option value="">All Types</option>
          <option value="url">URL</option>
          <option value="pdf">PDF</option>
          <option value="image">Image</option>
          <option value="video">Video</option>
          <option value="phone">Phone</option>
          <option value="message">Message</option>
          <option value="qr">QR</option>
          <option value="upi">UPI</option>
        </select>
        <select
          value={riskCat}
          onChange={(e) => setRiskCat(e.target.value)}
          className="cyber-input"
          aria-label="Filter by risk category"
        >
          <option value="">All Risks</option>
          <option value="LOW_RISK">Low Risk (0–20)</option>
          <option value="CAUTION">Caution (21–40)</option>
          <option value="MEDIUM_RISK">Medium (41–60)</option>
          <option value="HIGH_RISK">High (61–80)</option>
          <option value="CRITICAL_RISK">Critical (81–100)</option>
        </select>
        <input
          type="date"
          value={dateFrom}
          onChange={(e) => setDateFrom(e.target.value)}
          className="cyber-input"
          aria-label="From date"
        />
        <div className="flex gap-2">
          <input
            type="date"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            className="cyber-input flex-1"
            aria-label="To date"
          />
          <button type="submit" className="btn-primary px-3">
            Filter
          </button>
        </div>
      </form>

      {loading ? (
        <div className="cyber-card p-8 text-center text-sm text-slate-300">{t.common.loading}</div>
      ) : items.length === 0 ? (
        <div className="cyber-card p-10 text-center">
          <History className="mx-auto h-10 w-10 text-slate-400" aria-hidden="true" />
          <p className="mt-3 text-sm font-medium text-slate-200">No saved scans match your filter.</p>
          <p className="mt-1 text-xs text-slate-400">
            Guest scans are stored temporarily per browser session unless cleared. Sign in to retain scans across devices.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div
              key={item.scan_ref}
              className="cyber-card flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-200">
                    {item.scan_type.toUpperCase()}
                  </span>
                  <span className="font-mono text-xs text-slate-300">{item.scan_ref}</span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                      item.risk_score >= 61
                        ? 'bg-red-500/20 text-red-200'
                        : item.risk_score >= 41
                        ? 'bg-amber-500/20 text-amber-200'
                        : 'bg-emerald-500/20 text-emerald-200'
                    }`}
                  >
                    {item.risk_score}/100 • {item.risk_category.replace(/_/g, ' ')}
                  </span>
                </div>
                <div className="mt-1 truncate text-sm font-bold text-white">{item.title}</div>
                <div className="truncate text-xs text-slate-400">
                  {item.input_summary} • {formatLocaleDate(item.created_at, language)}
                </div>
              </div>

              <div className="flex shrink-0 flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedScan(selectedScan?.scan_ref === item.scan_ref ? null : item)}
                  className="btn-secondary text-xs py-1.5 px-3"
                >
                  <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                  {selectedScan?.scan_ref === item.scan_ref ? 'Hide' : 'Details'}
                </button>
                <button
                  type="button"
                  disabled={downloadingRef === item.scan_ref}
                  onClick={() => void handleDownloadPdf(item.scan_ref)}
                  className="btn-secondary text-xs py-1.5 px-3"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  {downloadingRef === item.scan_ref ? '...' : 'PDF'}
                </button>
                <button
                  type="button"
                  onClick={() => setDeleteTarget(item.scan_ref)}
                  className="btn-danger text-xs py-1.5 px-3"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  {t.common.delete}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {selectedScan && (
        <div className="pt-2">
          <RiskResultPanel result={selectedScan} />
        </div>
      )}

      <ConfirmModal
        open={deleteTarget !== null}
        title={deleteTarget === 'ALL' ? 'Clear Entire Scan History?' : `Delete Scan ${deleteTarget}?`}
        description={t.common.confirmDelete}
        confirmLabel="Permanently Delete"
        cancelLabel={t.common.cancel}
        onConfirm={() => void confirmDelete()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
};

export const ReportsPage: React.FC = () => {
  const { t, pushToast } = useApp();
  const [items, setItems] = useState<ScanResult[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    void (async () => {
      try {
        const res = await apiRequest<{ items: ScanResult[] }>('/history?limit=40');
        setItems(res.items);
      } catch {
        setItems([]);
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.reports}</h1>
        <p className="mt-1 text-sm text-slate-300">
          Generate professional PDF assessment reports suitable for personal records, bank disputes, or cybercrime reporting.
        </p>
      </div>

      <div className="cyber-card border-cyan-500/30 p-4 text-xs text-slate-200">
        Every PDF report includes the scan reference ID, risk score (0–100), risk category, detected warning signs,
        checks completed, recommended immediate actions, and automated assessment disclaimers.
      </div>

      {loading ? (
        <div className="cyber-card p-8 text-center text-sm text-slate-300">{t.common.loading}</div>
      ) : items.length === 0 ? (
        <div className="cyber-card p-10 text-center">
          <FileDown className="mx-auto h-10 w-10 text-slate-400" aria-hidden="true" />
          <p className="mt-3 text-sm text-slate-200">
            No saved scans available for PDF export yet. Run a scan with history saving enabled first.
          </p>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {items.map((scan) => (
            <div key={scan.scan_ref} className="cyber-card flex items-center justify-between gap-3 p-4">
              <div className="min-w-0">
                <div className="font-mono text-xs text-cyan-300">{scan.scan_ref}</div>
                <div className="truncate text-sm font-bold text-white">{scan.title}</div>
                <div className="text-xs text-slate-300">
                  Risk {scan.risk_score}/100 ({scan.risk_category.replace(/_/g, ' ')})
                </div>
              </div>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await downloadPdfReport(scan.scan_ref);
                    pushToast('success', `Downloaded PDF report for ${scan.scan_ref}`);
                  } catch (err) {
                    pushToast('error', err instanceof Error ? err.message : 'PDF download failed');
                  }
                }}
                className="btn-primary shrink-0 text-xs"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                {t.common.downloadPdf}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
