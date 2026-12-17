import React, { useEffect, useId, useRef, useState } from 'react';
import {
  AlertCircle,
  CreditCard,
  FileText,
  Image as ImageIcon,
  Link2,
  Loader2,
  MessageSquareWarning,
  Phone,
  QrCode,
  RefreshCw,
  Shield,
  UploadCloud,
  Video,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { apiRequest } from '../services/api';
import type { ScanResult, ScanType } from '../types/api';
import { RiskResultPanel } from './RiskResultPanel';

interface ScannerWorkspaceProps {
  initialTab?: ScanType;
  lockTab?: boolean;
  compact?: boolean;
}

const TAB_META: { id: ScanType; icon: React.FC<{ className?: string }> }[] = [
  { id: 'url', icon: Link2 },
  { id: 'pdf', icon: FileText },
  { id: 'image', icon: ImageIcon },
  { id: 'video', icon: Video },
  { id: 'phone', icon: Phone },
  { id: 'message', icon: MessageSquareWarning },
  { id: 'qr', icon: QrCode },
  { id: 'upi', icon: CreditCard },
];

export const ScannerWorkspace: React.FC<ScannerWorkspaceProps> = ({
  initialTab = 'url',
  lockTab = false,
  compact = false,
}) => {
  const { t, user, setLastScan, pushToast } = useApp();
  const uid = useId();
  const [activeTab, setActiveTab] = useState<ScanType>(initialTab);
  const [urlInput, setUrlInput] = useState('');
  const [phoneInput, setPhoneInput] = useState('');
  const [messageInput, setMessageInput] = useState('');
  const [messageChannel, setMessageChannel] = useState<'sms' | 'whatsapp' | 'email' | 'telegram' | 'other'>('whatsapp');
  const [senderInput, setSenderInput] = useState('');
  const [upiInput, setUpiInput] = useState('');
  const [upiType, setUpiType] = useState<'unknown' | 'pay' | 'collect' | 'qr'>('unknown');
  const [upiAmount, setUpiAmount] = useState('');
  const [upiNote, setUpiNote] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [extraCaption, setExtraCaption] = useState('');
  const [allowExternal, setAllowExternal] = useState<boolean>(user?.allow_external_intel ?? false);
  const [saveHistory, setSaveHistory] = useState<boolean>(user?.save_scan_history ?? true);
  const [dragging, setDragging] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [progressText, setProgressText] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const isFileMode = activeTab === 'pdf' || activeTab === 'image' || activeTab === 'video' || activeTab === 'qr';

  // Keep user consent defaults synced when signing in or updating profile
  useEffect(() => {
    if (user) {
      setAllowExternal(user.allow_external_intel);
      setSaveHistory(user.save_scan_history);
    }
  }, [user]);

  const validateFileBeforeUpload = (file: File, mode: ScanType): string | null => {
    const maxMb = mode === 'video' ? 40 : 20;
    if (file.size > maxMb * 1024 * 1024) {
      return `File exceeds maximum allowed size (${maxMb} MB).`;
    }
    const lower = file.name.toLowerCase();
    if (mode === 'pdf' && !lower.endsWith('.pdf')) {
      return 'Only .pdf documents are accepted in PDF Scanner.';
    }
    if ((mode === 'image' || mode === 'qr') && !/\.(png|jpe?g|gif|webp|bmp)$/.test(lower)) {
      return 'Only PNG, JPG, JPEG, GIF, WEBP, or BMP images are accepted.';
    }
    if (mode === 'video' && !/\.(mp4|mov|webm|avi)$/.test(lower)) {
      return 'Only MP4, MOV, WebM, or AVI video formats are supported.';
    }
    return null;
  };

  const handleFilePick = (file: File | null) => {
    setErrorMsg(null);
    if (!file) {
      setSelectedFile(null);
      return;
    }
    const err = validateFileBeforeUpload(file, activeTab);
    if (err) {
      setErrorMsg(err);
      setSelectedFile(null);
      return;
    }
    setSelectedFile(file);
  };

  const runScan = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setErrorMsg(null);
    setScanning(true);
    setProgressText(t.scanning);

    try {
      let data: ScanResult;
      if (activeTab === 'url') {
        if (!urlInput.trim()) throw new Error(t.scanner.errEmptyUrl);
        data = await apiRequest<ScanResult>('/scans/url', {
          method: 'POST',
          body: JSON.stringify({
            url: urlInput.trim(),
            allow_external_lookup: allowExternal,
            save_to_history: saveHistory,
          }),
        });
      } else if (activeTab === 'phone') {
        if (!phoneInput.trim()) throw new Error(t.scanner.errEmptyPhone);
        data = await apiRequest<ScanResult>('/scans/phone', {
          method: 'POST',
          body: JSON.stringify({
            phone_number: phoneInput.trim(),
            country_hint: 'IN',
            save_to_history: saveHistory,
          }),
        });
      } else if (activeTab === 'upi') {
        if (!upiInput.trim()) throw new Error(t.scanner.errEmptyUpi);
        data = await apiRequest<ScanResult>('/scans/upi', {
          method: 'POST',
          body: JSON.stringify({
            upi_id: upiInput.trim(),
            request_type: upiType,
            amount_inr: upiAmount ? Number(upiAmount) : null,
            note: upiNote.trim() || null,
            save_to_history: saveHistory,
          }),
        });
      } else if (activeTab === 'message') {
        if (!messageInput.trim()) throw new Error(t.scanner.errEmptyMessage);
        data = await apiRequest<ScanResult>('/scans/message', {
          method: 'POST',
          body: JSON.stringify({
            content: messageInput.trim(),
            channel: messageChannel,
            sender: senderInput.trim() || null,
            allow_external_lookup: allowExternal,
            save_to_history: saveHistory,
          }),
        });
      } else {
        if (!selectedFile) throw new Error(t.scanner.errEmptyFile);
        const form = new FormData();
        form.append('file', selectedFile);
        form.append('allow_external_lookup', String(allowExternal));
        form.append('save_to_history', String(saveHistory));
        if (activeTab === 'image' && extraCaption.trim()) {
          form.append('caption', extraCaption.trim());
        }
        if (activeTab === 'video' && extraCaption.trim()) {
          form.append('transcript_hint', extraCaption.trim());
        }
        data = await apiRequest<ScanResult>(`/scans/${activeTab}`, {
          method: 'POST',
          body: form,
        });
      }

      setResult(data);
      setLastScan(data);
      pushToast(
        data.risk_score >= 61 ? 'warning' : 'success',
        `${data.scan_ref}: ${data.risk_score}/100`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scan failed.';
      setErrorMsg(msg);
      pushToast('error', msg);
    } finally {
      setScanning(false);
      setProgressText('');
    }
  };

  const handleTabArrowKey = (e: React.KeyboardEvent, idx: number) => {
    if (e.key === 'ArrowRight') {
      const next = TAB_META[(idx + 1) % TAB_META.length];
      setActiveTab(next.id);
    } else if (e.key === 'ArrowLeft') {
      const prev = TAB_META[(idx - 1 + TAB_META.length) % TAB_META.length];
      setActiveTab(prev.id);
    }
  };

  return (
    <div className="space-y-6">
      <div className="cyber-card p-5 sm:p-6">
        {!lockTab && (
          <div
            className="mb-5 grid grid-cols-2 gap-1.5 sm:flex sm:flex-wrap sm:gap-2"
            role="tablist"
            aria-label="Scan input type"
          >
            {TAB_META.map((tab, idx) => {
              const Icon = tab.icon;
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  id={`${uid}-tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  aria-controls={`${uid}-panel`}
                  onKeyDown={(e) => handleTabArrowKey(e, idx)}
                  onClick={() => {
                    setActiveTab(tab.id);
                    setSelectedFile(null);
                    setErrorMsg(null);
                  }}
                  className={`inline-flex items-center justify-center gap-2 rounded-lg border px-3 py-2 text-xs font-semibold transition sm:text-sm ${
                    active
                      ? 'border-cyan-400 bg-cyan-500/15 text-cyan-200 shadow-sm shadow-cyan-500/20'
                      : 'border-slate-700/80 bg-slate-900/70 text-slate-300 hover:border-slate-500 hover:text-white'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{t.tabs[tab.id]}</span>
                </button>
              );
            })}
          </div>
        )}

        <form
          id={`${uid}-panel`}
          role={!lockTab ? 'tabpanel' : undefined}
          aria-labelledby={!lockTab ? `${uid}-tab-${activeTab}` : undefined}
          onSubmit={runScan}
          className="space-y-4"
        >
          {activeTab === 'url' && (
            <div>
              <label htmlFor={`${uid}-url`} className="mb-1.5 block text-sm font-medium text-slate-200">
                {t.scanner.urlLabel}
              </label>
              <input
                id={`${uid}-url`}
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder={t.scanner.urlPlaceholder}
                className="cyber-input font-mono"
              />
              <p className="mt-1.5 text-xs text-slate-400">{t.scanner.urlHelp}</p>
            </div>
          )}

          {activeTab === 'phone' && (
            <div>
              <label htmlFor={`${uid}-phone`} className="mb-1.5 block text-sm font-medium text-slate-200">
                {t.scanner.phoneLabel}
              </label>
              <input
                id={`${uid}-phone`}
                type="text"
                value={phoneInput}
                onChange={(e) => setPhoneInput(e.target.value)}
                placeholder={t.scanner.phonePlaceholder}
                className="cyber-input font-mono"
              />
              <p className="mt-1.5 text-xs text-slate-400">{t.scanner.phoneHelp}</p>
            </div>
          )}

          {activeTab === 'upi' && (
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label htmlFor={`${uid}-upi`} className="mb-1.5 block text-sm font-medium text-slate-200">
                  {t.scanner.upiLabel}
                </label>
                <input
                  id={`${uid}-upi`}
                  type="text"
                  value={upiInput}
                  onChange={(e) => setUpiInput(e.target.value)}
                  placeholder={t.scanner.upiPlaceholder}
                  className="cyber-input font-mono"
                />
              </div>
              <div>
                <label htmlFor={`${uid}-upi-type`} className="mb-1.5 block text-xs font-medium text-slate-300">
                  {t.scanner.upiTypeLabel}
                </label>
                <select
                  id={`${uid}-upi-type`}
                  value={upiType}
                  onChange={(e) => setUpiType(e.target.value as typeof upiType)}
                  className="cyber-input"
                >
                  <option value="unknown">Not Sure</option>
                  <option value="collect">Collect Request (Asked me to approve/enter PIN)</option>
                  <option value="pay">Direct Pay</option>
                  <option value="qr">Scanned QR Payment</option>
                </select>
              </div>
              <div>
                <label htmlFor={`${uid}-upi-amt`} className="mb-1.5 block text-xs font-medium text-slate-300">
                  {t.scanner.upiAmountLabel}
                </label>
                <input
                  id={`${uid}-upi-amt`}
                  type="number"
                  min={0}
                  value={upiAmount}
                  onChange={(e) => setUpiAmount(e.target.value)}
                  placeholder="e.g. 5000"
                  className="cyber-input"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor={`${uid}-upi-note`} className="mb-1.5 block text-xs font-medium text-slate-300">
                  {t.scanner.upiNoteLabel}
                </label>
                <input
                  id={`${uid}-upi-note`}
                  type="text"
                  value={upiNote}
                  onChange={(e) => setUpiNote(e.target.value)}
                  placeholder="e.g. Refund for order / cashback / KYC verification"
                  className="cyber-input"
                />
              </div>
            </div>
          )}

          {activeTab === 'message' && (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor={`${uid}-channel`} className="mb-1 block text-xs font-medium text-slate-300">
                    {t.scanner.messageChannelLabel}
                  </label>
                  <select
                    id={`${uid}-channel`}
                    value={messageChannel}
                    onChange={(e) => setMessageChannel(e.target.value as typeof messageChannel)}
                    className="cyber-input"
                  >
                    <option value="whatsapp">WhatsApp</option>
                    <option value="sms">SMS</option>
                    <option value="email">Email</option>
                    <option value="telegram">Telegram</option>
                    <option value="other">Other</option>
                  </select>
                </div>
                <div>
                  <label htmlFor={`${uid}-sender`} className="mb-1 block text-xs font-medium text-slate-300">
                    {t.scanner.messageSenderLabel}
                  </label>
                  <input
                    id={`${uid}-sender`}
                    type="text"
                    value={senderInput}
                    onChange={(e) => setSenderInput(e.target.value)}
                    placeholder="e.g. bank-support@gmail.com"
                    className="cyber-input"
                  />
                </div>
              </div>
              <div>
                <label htmlFor={`${uid}-msg`} className="mb-1 block text-sm font-medium text-slate-200">
                  {t.scanner.messageContentLabel}
                </label>
                <textarea
                  id={`${uid}-msg`}
                  rows={compact ? 3 : 5}
                  value={messageInput}
                  onChange={(e) => setMessageInput(e.target.value)}
                  placeholder={t.scanner.messagePlaceholder}
                  className="cyber-input"
                />
              </div>
            </div>
          )}

          {isFileMode && (
            <div className="space-y-3">
              <div
                role="button"
                tabIndex={0}
                aria-label={`${t.scanner.dropzoneAria} (${t.tabs[activeTab]})`}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragging(false);
                  const f = e.dataTransfer.files?.[0] || null;
                  handleFilePick(f);
                }}
                onClick={() => fileInputRef.current?.click()}
                className={`cursor-pointer rounded-xl border-2 border-dashed p-6 text-center transition focus:outline-none focus:ring-2 focus:ring-cyan-400 ${
                  dragging
                    ? 'border-cyan-400 bg-cyan-500/10'
                    : 'border-slate-700 bg-slate-900/50 hover:border-cyan-500/60'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  className="sr-only"
                  tabIndex={-1}
                  aria-hidden="true"
                  accept={
                    activeTab === 'pdf'
                      ? '.pdf,application/pdf'
                      : activeTab === 'video'
                      ? 'video/mp4,video/webm,video/quicktime,.mp4,.mov,.webm,.avi'
                      : 'image/png,image/jpeg,image/webp,image/gif,image/bmp,.png,.jpg,.jpeg,.webp'
                  }
                  onChange={(e) => handleFilePick(e.target.files?.[0] || null)}
                />
                <UploadCloud className="mx-auto h-9 w-9 text-cyan-300" aria-hidden="true" />
                <p className="mt-2 text-sm font-medium text-slate-200">
                  {selectedFile
                    ? `${t.scanner.dropzoneSelected}: ${selectedFile.name} (${(
                        selectedFile.size / 1024
                      ).toFixed(1)} KB)`
                    : t.scanner.dropzoneSelect}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  {activeTab === 'video'
                    ? 'Max 40 MB (MP4, MOV, WebM, AVI). Never played or executed.'
                    : activeTab === 'pdf'
                    ? 'Max 20 MB (.pdf). Inspects links, hidden scripts & structure without opening.'
                    : 'Max 20 MB (PNG, JPG, WEBP, GIF). Decodes QR codes & checks scam patterns.'}
                </p>
                <span className="btn-secondary mt-3 text-xs">{t.scanner.chooseFileBtn}</span>
              </div>

              {(activeTab === 'image' || activeTab === 'video') && (
                <div>
                  <label htmlFor={`${uid}-caption`} className="mb-1 block text-xs font-medium text-slate-300">
                    {activeTab === 'video'
                      ? 'What was said in the video? (optional)'
                      : 'Visible text from the screenshot (optional)'}
                  </label>
                  <textarea
                    id={`${uid}-caption`}
                    rows={2}
                    value={extraCaption}
                    onChange={(e) => setExtraCaption(e.target.value)}
                    placeholder={
                      activeTab === 'video'
                        ? 'Paste what the caller or video asked you to do...'
                        : 'Type or paste visible text from the screenshot to aid analysis...'
                    }
                    className="cyber-input"
                  />
                </div>
              )}
            </div>
          )}

          <div className="flex flex-col gap-2 rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs text-slate-300 sm:flex-row sm:items-center sm:justify-between">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={allowExternal}
                onChange={(e) => setAllowExternal(e.target.checked)}
                className="rounded border-slate-600 bg-slate-800 text-cyan-500 focus:ring-cyan-400"
              />
              <span>{t.common.externalConsentLabel}</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={saveHistory}
                onChange={(e) => setSaveHistory(e.target.checked)}
                className="rounded border-slate-600 bg-slate-800 text-cyan-500 focus:ring-cyan-400"
              />
              <span>{t.common.saveHistoryLabel}</span>
            </label>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="flex items-center justify-between gap-3 rounded-lg border border-red-500/60 bg-red-950/60 p-3 text-sm text-red-100"
            >
              <div className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-red-300" aria-hidden="true" />
                <span>{errorMsg}</span>
              </div>
              <button
                type="button"
                onClick={() => void runScan()}
                className="inline-flex items-center gap-1 rounded bg-red-500/30 px-2.5 py-1 text-xs font-semibold hover:bg-red-500/40"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                {t.common.retry}
              </button>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <span className="flex items-center gap-1.5 text-xs text-slate-300">
              <Shield className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              {t.scanner.safetyGuarantee}
            </span>
            <button type="submit" disabled={scanning} className="btn-primary min-w-[150px]">
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  {t.scanning}
                </>
              ) : (
                t.scanNow
              )}
            </button>
          </div>

          {scanning && progressText && (
            <div
              aria-live="polite"
              className="rounded-lg border border-cyan-500/30 bg-cyan-950/30 px-3.5 py-2 text-xs text-cyan-200"
            >
              {progressText}
            </div>
          )}
        </form>
      </div>

      {result && <RiskResultPanel result={result} />}
    </div>
  );
};
