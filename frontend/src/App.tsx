import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppProvider } from './context/AppContext';
import { DashboardLayout } from './layouts/DashboardLayout';
import { AboutPage, ContactFeedbackPage } from './pages/AboutAndContactPages';
import { AdminDashboardPage } from './pages/AdminDashboardPage';
import { HistoryPage, ReportsPage } from './pages/HistoryAndReportsPages';
import { HomePage } from './pages/HomePage';
import { AIIntelligencePage, LiveAlertsPage } from './pages/IntelligenceAndAlertsPages';
import { ProfileAndAuthPage } from './pages/ProfileAndAuthPage';
import {
  AcademyPage,
  CommunityReportingPage,
  DirectoryPage,
  EmergencyPage,
} from './pages/PublicSafetyPages';
import { DedicatedScannerPage, UniversalScanCenterPage } from './pages/ScanPages';

export const App: React.FC = () => (
  <AppProvider>
    <BrowserRouter>
      <Routes>
        <Route element={<DashboardLayout />}>
          <Route path="/" element={<HomePage />} />
          <Route path="/scan" element={<UniversalScanCenterPage />} />
          <Route
            path="/scan/url"
            element={
              <DedicatedScannerPage
                mode="url"
                navKey="urlScanner"
                subtitle="Check website links, shortened links, and lookalike banking sites safely without opening them in your browser."
                safetyBullets={[
                  'Blocks private and internal network addresses automatically.',
                  'Detects lookalike spelling tricks, misleading links, and risky app downloads.',
                  'Optional Google Safe Browsing & VirusTotal check when you opt in.',
                ]}
              />
            }
          />
          <Route
            path="/scan/pdf"
            element={
              <DedicatedScannerPage
                mode="pdf"
                navKey="pdfScanner"
                subtitle="Inspect suspicious PDF files for hidden links, auto-run scripts, and dangerous attachments safely."
                safetyBullets={[
                  'PDF files are analyzed statically without opening or running scripts.',
                  'Checks hidden script actions, auto-open commands, and attached files.',
                  'Inspects embedded web links and document text for banking or arrest scams.',
                ]}
              />
            }
          />
          <Route
            path="/scan/image"
            element={
              <DedicatedScannerPage
                mode="image"
                navKey="imageScanner"
                subtitle="Check suspicious screenshots, fake payment receipts, scam ads, and embedded QR codes."
                safetyBullets={[
                  'Reads QR codes hidden inside screenshots automatically.',
                  'Extracts visible text when local OCR is enabled, or accepts typed notes.',
                  'Your private screenshots are never uploaded to public malware databases.',
                ]}
              />
            }
          />
          <Route
            path="/scan/video"
            element={
              <DedicatedScannerPage
                mode="video"
                navKey="videoScanner"
                subtitle="Check video clips for QR codes inside frames, spoken scam instructions, and impersonation tactics."
                safetyBullets={[
                  'Checks sampled video frames locally for hidden QR codes and links.',
                  'Reviews spoken transcript text for Digital Arrest or urgent transfer pressure.',
                  'Note: Automated checks highlight warning signs only and cannot prove authenticity.',
                ]}
              />
            }
          />
          <Route
            path="/scan/phone"
            element={
              <DedicatedScannerPage
                mode="phone"
                navKey="phoneChecker"
                subtitle="Check phone number format, region/carrier info, verified official bank/police helplines, and moderated scam reports."
                safetyBullets={[
                  'Never labels a person a criminal based solely on unverified reports.',
                  'Never claims to identify the private owner without an authorized verified source.',
                  'Cross-checks official RBI, Cyber Police, and Bank helplines.',
                ]}
              />
            }
          />
          <Route
            path="/scan/message"
            element={
              <DedicatedScannerPage
                mode="message"
                navKey="messageAnalyzer"
                subtitle="Inspect WhatsApp, SMS, email, and Telegram messages for phishing links, urgency tricks, and KYC/job/arrest scams."
                safetyBullets={[
                  'Finds hidden web links, UPI IDs, and mismatched sender addresses.',
                  'Combines built-in safety rules with optional AI scam classification.',
                  'Gives immediate step-by-step advice in English, ಕನ್ನಡ, and हिन्दी.',
                ]}
              />
            }
          />
          <Route
            path="/scan/qr"
            element={
              <DedicatedScannerPage
                mode="qr"
                navKey="qrScanner"
                subtitle="Safely inspect QR code images to reveal hidden website links or UPI payment requests BEFORE scanning with your payment app."
                safetyBullets={[
                  'Reads QR contents safely without opening links or paying money.',
                  'Automatically checks decoded website links and UPI IDs for fraud.',
                  'Reminder: Scanning a UPI QR sends money OUT — never in.',
                ]}
              />
            }
          />
          <Route
            path="/scan/upi"
            element={
              <DedicatedScannerPage
                mode="upi"
                navKey="upiAssistant"
                subtitle="Check UPI ID format, recognized bank/app handles, and payment request risks before entering your UPI PIN."
                safetyBullets={[
                  'Flags suspicious refund, cashback, or fake customer-support handles.',
                  'Clearly warns before approving any UPI Collect Request.',
                  'Never asks for or stores your UPI PIN or banking password.',
                ]}
              />
            }
          />
          <Route path="/ai-intelligence" element={<AIIntelligencePage />} />
          <Route path="/live-alerts" element={<LiveAlertsPage />} />
          <Route path="/academy" element={<AcademyPage />} />
          <Route path="/emergency" element={<EmergencyPage />} />
          <Route path="/directory" element={<DirectoryPage />} />
          <Route path="/community" element={<CommunityReportingPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/profile" element={<ProfileAndAuthPage />} />
          <Route path="/admin" element={<AdminDashboardPage />} />
          <Route path="/about" element={<AboutPage />} />
          <Route path="/contact" element={<ContactFeedbackPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  </AppProvider>
);

export default App;
