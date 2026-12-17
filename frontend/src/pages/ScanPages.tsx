import React from 'react';
import { ScannerWorkspace } from '../components/ScannerWorkspace';
import { useApp } from '../context/AppContext';
import type { ScanType } from '../types/api';

interface DedicatedScannerPageProps {
  mode?: ScanType;
  navKey:
    | 'urlScanner'
    | 'pdfScanner'
    | 'imageScanner'
    | 'videoScanner'
    | 'phoneChecker'
    | 'messageAnalyzer'
    | 'qrScanner'
    | 'upiAssistant';
  subtitle: string;
  safetyBullets: string[];
}

export const UniversalScanCenterPage: React.FC = () => {
  const { t } = useApp();
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.scanCenter}</h1>
        <p className="mt-1 text-sm text-slate-300">
          Inspect suspicious links, PDFs, images, videos, phone numbers, messages, QR codes, and UPI IDs safely in one place.
        </p>
      </div>
      <ScannerWorkspace initialTab="url" />
    </div>
  );
};

export const DedicatedScannerPage: React.FC<DedicatedScannerPageProps> = ({
  mode = 'url',
  navKey,
  subtitle,
  safetyBullets,
}) => {
  const { t } = useApp();
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav[navKey]}</h1>
        <p className="mt-1 text-sm text-slate-300">{subtitle}</p>
      </div>
      <div className="grid gap-3 sm:grid-cols-3">
        {safetyBullets.map((b) => (
          <div
            key={b}
            className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3 text-xs text-slate-200"
          >
            {b}
          </div>
        ))}
      </div>
      <ScannerWorkspace key={mode} initialTab={mode} lockTab />
    </div>
  );
};
