import React, { useId, useState } from 'react';
import { Download, Info, Lock, MessageSquare, ShieldCheck } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { apiRequest } from '../services/api';

export const AboutPage: React.FC = () => {
  const { t } = useApp();
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.about}</h1>
          <p className="mt-1 text-sm text-slate-300">
            {t.tagline} — Built to empower everyday citizens, families, students, and senior citizens against online fraud.
          </p>
        </div>
        <a
          href="/api/v1/guide.pdf"
          download="CyberShield-AI-Complete-Guide.pdf"
          className="btn-primary text-xs"
        >
          <Download className="h-4 w-4" aria-hidden="true" />
          Download Website Guide (PDF)
        </a>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <section className="cyber-card p-5 sm:p-6 space-y-3">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <ShieldCheck className="h-5 w-5 text-cyan-300" aria-hidden="true" />
            Responsible Use & Technical Boundaries
          </h2>
          <p className="text-sm text-slate-200">
            CyberShield AI combines structural link/file checks, QR decoding, and optional threat intelligence APIs
            to calculate an explainable 0–100 risk score before you click, pay, or share sensitive details.
          </p>
          <ul className="list-disc space-y-1.5 pl-5 text-xs text-slate-200">
            <li>Automated risk scores are safety assessments — never a 100% guarantee of safety or legal proof.</li>
            <li>Unverified community scam reports are explicitly marked as unverified and never accuse individuals of crime.</li>
            <li>Automated audio/video checks highlight warning indicators only and cannot conclusively prove media authenticity.</li>
          </ul>
        </section>

        <section className="cyber-card p-5 sm:p-6 space-y-3">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <Lock className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            Privacy Policy & Data Handling
          </h2>
          <ul className="list-disc space-y-1.5 pl-5 text-xs text-slate-200">
            <li>Private uploaded files (PDFs, images, videos) are NEVER uploaded to public malware databases.</li>
            <li>Optional external URL/AI lookups run only when configured AND enabled by your consent.</li>
            <li>CyberShield AI never stores or asks for banking passwords, ATM/UPI PINs, CVVs, or OTPs.</li>
            <li>Deleting a scan record permanently wipes both the history entry and any stored file.</li>
          </ul>
        </section>
      </div>

      <section className="cyber-card p-5 sm:p-6 space-y-2 text-xs text-slate-200">
        <h2 className="flex items-center gap-2 text-sm font-bold text-white">
          <Info className="h-4 w-4 text-cyan-300" aria-hidden="true" /> Terms of Service Notice
        </h2>
        <p>
          By using CyberShield AI, you agree to submit only content you are authorized to inspect for personal or defensive
          safety evaluation. Do not use this platform to harass individuals, submit knowingly false community reports, or probe
          private internal networks.
        </p>
      </section>
    </div>
  );
};

export const ContactFeedbackPage: React.FC = () => {
  const { user, t, pushToast } = useApp();
  const uid = useId();
  const [name, setName] = useState(user?.full_name || '');
  const [email, setEmail] = useState(user?.email || '');
  const [topic, setTopic] = useState<'feedback' | 'false_positive' | 'false_negative' | 'bug' | 'partnership'>('feedback');
  const [scanRef, setScanRef] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [submittedId, setSubmittedId] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiRequest<{ id: string; message: string }>('/feedback', {
        method: 'POST',
        body: JSON.stringify({
          name,
          email: email.trim() || null,
          topic,
          scan_ref: scanRef.trim() || null,
          message,
        }),
      });
      setSubmittedId(res.id);
      setMessage('');
      pushToast('success', res.message);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Submission failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.contact}</h1>
        <p className="mt-1 text-sm text-slate-300">
          Tell us if a safe site was flagged by mistake, report a missed scam, or share language feedback.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="cyber-card p-6 space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor={`${uid}-name`} className="mb-1 block text-xs text-slate-200">
              Your Name
            </label>
            <input
              id={`${uid}-name`}
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="cyber-input"
            />
          </div>
          <div>
            <label htmlFor={`${uid}-email`} className="mb-1 block text-xs text-slate-200">
              Email (optional)
            </label>
            <input
              id={`${uid}-email`}
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="cyber-input"
            />
          </div>
          <div>
            <label htmlFor={`${uid}-topic`} className="mb-1 block text-xs text-slate-200">
              Topic
            </label>
            <select
              id={`${uid}-topic`}
              value={topic}
              onChange={(e) => setTopic(e.target.value as typeof topic)}
              className="cyber-input"
            >
              <option value="feedback">General Feedback</option>
              <option value="false_positive">Safe Item Marked Risky (Incorrect Warning)</option>
              <option value="false_negative">Missed Scam (Should Have Warned)</option>
              <option value="bug">Technical Issue / Bug</option>
              <option value="partnership">Public Safety Partnership</option>
            </select>
          </div>
          <div>
            <label htmlFor={`${uid}-ref`} className="mb-1 block text-xs text-slate-200">
              Scan Reference ID (optional)
            </label>
            <input
              id={`${uid}-ref`}
              type="text"
              value={scanRef}
              onChange={(e) => setScanRef(e.target.value)}
              placeholder="e.g. CS-A1B2C3D4"
              className="cyber-input font-mono"
            />
          </div>
        </div>
        <div>
          <label htmlFor={`${uid}-msg`} className="mb-1 block text-xs text-slate-200">
            Message
          </label>
          <textarea
            id={`${uid}-msg`}
            required
            minLength={10}
            rows={4}
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder="Share details safely without including sensitive banking secrets..."
            className="cyber-input"
          />
        </div>
        <button type="submit" disabled={busy} className="btn-primary">
          <MessageSquare className="h-4 w-4" aria-hidden="true" />
          {busy ? 'Sending...' : 'Submit Feedback'}
        </button>
        {submittedId && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-3 text-xs text-emerald-200">
            Feedback logged with reference ID: <span className="font-mono">{submittedId}</span>
          </div>
        )}
      </form>
    </div>
  );
};
