import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import App from '../App';

vi.stubGlobal(
  'fetch',
  vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.includes('/dashboard/stats')) {
      return new Response(
        JSON.stringify({
          total_scans: 2,
          high_risk_detected: 1,
          active_official_alerts: 6,
          verified_directory_entries: 16,
          community_reports_submitted: 0,
          scans_by_risk: { LOW_RISK: 1, HIGH_RISK: 1 },
        }),
        { status: 200 }
      );
    }
    if (url.includes('/alerts')) {
      return new Response(JSON.stringify({ items: [], last_updated: null }), { status: 200 });
    }
    if (url.includes('/scans/assistant/ask') && init?.method === 'POST') {
      const parsed = JSON.parse(String(init.body || '{}')) as { question?: string };
      const q = (parsed.question || '').toLowerCase();
      const answer = q === 'hi'
        ? "Hello! I'm CyberShield AI. How can I help you today?"
        : q.includes('need help')
        ? 'Of course — what type of help do you need?'
        : 'Please describe the scam or paste the link in the Scan Center.';
      return new Response(
        JSON.stringify({
          answer,
          language: 'en',
          mode: 'local_deterministic_fallback',
          provider: 'local_grounded_assistant',
          safety_reminder: 'Never share OTP or PIN.',
          suggested_replies: ['UPI or bank fraud'],
        }),
        { status: 200 }
      );
    }
    if (url.includes('/scans/url') && init?.method === 'POST') {
      return new Response(
        JSON.stringify({
          id: 'scan-1',
          scan_ref: 'CS-TEST9999',
          scan_type: 'url',
          title: 'URL Scan: sbi-kyc-alert.top',
          input_summary: 'http://sbi-kyc-alert.top/login',
          risk_score: 86,
          risk_category: 'CRITICAL_RISK',
          risk_color: 'dark_red',
          risk_label: 'CRITICAL RISK — SEVERE THREAT',
          confidence_level: 'High',
          scam_category: 'banking_fraud',
          summary_en: 'Possible SBI brand impersonation on high-abuse domain.',
          summary_kn: 'ಅನುಮಾನಾಸ್ಪದ ಬ್ಯಾಂಕಿಂಗ್ ವಂಚನೆ ಲಿಂಕ್.',
          summary_hi: 'संदिग्ध बैंकिंग धोखाधड़ी लिंक।',
          indicators: [
            {
              id: 'ind-1',
              dedup_key: 'brand_impersonation:sbi',
              correlation_group: 'brand_impersonation',
              title: 'Possible SBI Brand Impersonation',
              description: 'Unofficial domain references SBI.',
              severity: 'critical',
              weight: 82,
              confidence: 0.9,
              source_reliability: 0.9,
              freshness_factor: 1.0,
              engine: 'URL Structural & Reputation Analyzer',
              evidence: 'host=sbi-kyc-alert.top',
            },
          ],
          engines: [
            {
              engine_id: 'url_structural',
              engine_name: 'URL Structural & Reputation Analyzer',
              status: 'completed',
              source: 'Local URL Inspector',
              checked_at: new Date().toISOString(),
              confidence: 0.9,
              findings_count: 1,
              raw_summary: 'Inspected URL.',
            },
          ],
          sources_checked: ['URL Structural & Reputation Analyzer'],
          sources_unavailable: [],
          recommendations: {
            en: {
              what_happened: 'Impersonation attempt detected.',
              why_suspicious: 'Lookalike banking link.',
              what_to_avoid: ['Do not enter OTP.'],
              immediate_actions: ['Verify on official bank site.'],
              whom_to_contact: ['1930'],
              where_to_report: ['https://cybercrime.gov.in/'],
            },
            kn: {
              what_happened: 'ನಕಲಿ ಬ್ಯಾಂಕ್ ಲಿಂಕ್.',
              why_suspicious: 'ಅನುಮಾನಾಸ್ಪದ ಡೊಮೇನ್.',
              what_to_avoid: ['OTP ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.'],
              immediate_actions: ['ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್ ಪರಿಶೀಲಿಸಿ.'],
              whom_to_contact: ['1930'],
              where_to_report: ['https://cybercrime.gov.in/'],
            },
            hi: {
              what_happened: 'नकली बैंक लिंक.',
              why_suspicious: 'संदिग्ध डोमेन.',
              what_to_avoid: ['OTP साझा न करें.'],
              immediate_actions: ['आधिकारिक साइट जांचें.'],
              whom_to_contact: ['1930'],
              where_to_report: ['https://cybercrime.gov.in/'],
            },
          },
          ai_analysis: {
            provider: 'local_nlp_fallback',
            mode: 'local_deterministic_fallback',
            scam_category: 'banking_fraud',
            confidence: 0.85,
            manipulation_tactics: ['Urgency'],
            summary_en: 'Test',
            summary_kn: 'Test',
            summary_hi: 'Test',
          },
          uncertainty_notice: 'Automated risk assessment only.',
          disclaimer: 'Never a 100% guarantee of safety.',
          external_intel_used: false,
          saved_by_user: true,
          created_at: new Date().toISOString(),
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ total: 0, items: [] }), { status: 200 });
  })
);

describe('CyberShield AI Frontend', () => {
  it('renders main heading, subheading, and all primary navigation items', () => {
    render(<App />);
    expect(screen.getByText('Your Digital Safety Starts Here.')).toBeInTheDocument();
    expect(
      screen.getByText(
        /Detect scams, analyze suspicious links, verify digital content, and protect yourself before fraud happens\./i
      )
    ).toBeInTheDocument();
    expect(screen.getByText('All-in-One Scan Center')).toBeInTheDocument();
    expect(screen.getByText('URL Threat Scanner')).toBeInTheDocument();
    expect(screen.getByText('UPI Verification Assistant')).toBeInTheDocument();
    expect(screen.getByText('Emergency Assistance')).toBeInTheDocument();
    expect(screen.getByText('Community Scam Reporting')).toBeInTheDocument();
  });

  it('switches cleanly between English, Kannada, and Hindi', () => {
    render(<App />);
    const langSelect = screen.getByLabelText(/Language/i);
    fireEvent.change(langSelect, { target: { value: 'kn' } });
    expect(screen.getByText('ನಿಮ್ಮ ಡಿಜಿಟಲ್ ಸುರಕ್ಷತೆ ಇಲ್ಲಿಂದ ಪ್ರಾರಂಭವಾಗುತ್ತದೆ.')).toBeInTheDocument();

    fireEvent.change(langSelect, { target: { value: 'hi' } });
    expect(screen.getByText('आपकी डिजिटल सुरक्षा यहीं से शुरू होती है।')).toBeInTheDocument();

    fireEvent.change(langSelect, { target: { value: 'en' } });
    expect(screen.getByText('Your Digital Safety Starts Here.')).toBeInTheDocument();
  });

  it('submits a URL scan and displays high-visibility risk decision banner', async () => {
    render(<App />);
    const input = screen.getByPlaceholderText(/https:\/\/example\.com/i);
    fireEvent.change(input, { target: { value: 'http://sbi-kyc-alert.top/login' } });
    fireEvent.click(screen.getByRole('button', { name: /Scan Now/i }));

    await waitFor(() => {
      expect(screen.getByText(/DANGEROUS OR HIGH-RISK CONTENT DETECTED/i)).toBeInTheDocument();
      expect(screen.getByText('DO NOT CLICK ANY LINKS')).toBeInTheDocument();
      expect(screen.getByText('Possible SBI Brand Impersonation')).toBeInTheDocument();
    });
  });

  it('provides keyboard-accessible file upload dropzone on PDF Scanner', async () => {
    render(<App />);
    fireEvent.click(screen.getByText('PDF Scanner'));
    await waitFor(() => {
      const dropzone = screen.getByRole('button', { name: /Upload file for safety scanning/i });
      expect(dropzone).toHaveAttribute('tabindex', '0');
    });
  });

  it('supports ChatGPT-style multi-turn conversation in floating AI chat', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Open CyberShield AI Chat Assistant/i }));
    const chatInput = screen.getByPlaceholderText(/Message CyberShield AI/i);

    fireEvent.change(chatInput, { target: { value: 'hi' } });
    fireEvent.submit(chatInput.closest('form')!);
    await waitFor(() => {
      expect(screen.getByText(/Hello! I'm CyberShield AI\. How can I help you today\?/i)).toBeInTheDocument();
    });

    fireEvent.change(chatInput, { target: { value: 'need help' } });
    fireEvent.submit(chatInput.closest('form')!);
    await waitFor(() => {
      expect(screen.getByText(/what type of help do you need\?/i)).toBeInTheDocument();
    });
  });
});
