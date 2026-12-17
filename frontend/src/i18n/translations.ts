export type LanguageCode = 'en' | 'kn' | 'hi';

export function formatLocaleDate(
  iso: string,
  lang: LanguageCode,
  dateOnly = false
): string {
  const locale = lang === 'kn' ? 'kn-IN' : lang === 'hi' ? 'hi-IN' : 'en-IN';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return dateOnly ? d.toLocaleDateString(locale) : d.toLocaleString(locale);
}

export interface TranslationBundle {
  tagline: string;
  heroTitle: string;
  heroSubtitle: string;
  scanNow: string;
  scanning: string;
  nav: {
    home: string;
    scanCenter: string;
    urlScanner: string;
    pdfScanner: string;
    imageScanner: string;
    videoScanner: string;
    phoneChecker: string;
    messageAnalyzer: string;
    qrScanner: string;
    upiAssistant: string;
    aiIntel: string;
    liveAlerts: string;
    academy: string;
    emergency: string;
    directory: string;
    community: string;
    history: string;
    reports: string;
    profile: string;
    admin: string;
    about: string;
    contact: string;
  };
  groups: {
    core: string;
    scanners: string;
    safety: string;
    account: string;
    info: string;
  };
  tabs: {
    url: string;
    pdf: string;
    image: string;
    video: string;
    phone: string;
    message: string;
    qr: string;
    upi: string;
  };
  scanner: {
    urlLabel: string;
    urlPlaceholder: string;
    urlHelp: string;
    phoneLabel: string;
    phonePlaceholder: string;
    phoneHelp: string;
    upiLabel: string;
    upiPlaceholder: string;
    upiTypeLabel: string;
    upiAmountLabel: string;
    upiNoteLabel: string;
    messageChannelLabel: string;
    messageSenderLabel: string;
    messageContentLabel: string;
    messagePlaceholder: string;
    dropzoneSelect: string;
    dropzoneSelected: string;
    dropzoneAria: string;
    chooseFileBtn: string;
    safetyGuarantee: string;
    errEmptyUrl: string;
    errEmptyPhone: string;
    errEmptyUpi: string;
    errEmptyMessage: string;
    errEmptyFile: string;
  };
  result: {
    indicatorsTitle: string;
    noIndicators: string;
    enginesTitle: string;
    enginesSub: string;
    solutionTitle: string;
    step1: string;
    step2: string;
    step3: string;
    step4: string;
    step5and6: string;
    assistantTitle: string;
    assistantDesc: string;
    assistantPlaceholder: string;
    askBtn: string;
    thinking: string;
    quickQuestions: string[];
    pdfRequiresHistory: string;
    localModeLabel: string;
    liveModeLabel: string;
  };
  home: {
    totalScans: string;
    highRiskFlagged: string;
    officialAdvisories: string;
    verifiedHelplines: string;
    latestAlerts: string;
    viewAllAlerts: string;
    riskDist: string;
    recentHistory: string;
    manageHistory: string;
    noRecentHistory: string;
    popularScams: string;
    allGuides: string;
    goldenRuleTitle: string;
    goldenRuleText: string;
  };
  risk: {
    lowTitle: string;
    lowDesc: string;
    cautionTitle: string;
    cautionDesc: string;
    mediumTitle: string;
    mediumDesc: string;
    highTitle: string;
    highBullets: string[];
    notGuaranteed: string;
  };
  emergency: {
    title: string;
    call1930: string;
    call112: string;
    reportPortal: string;
    short1930: string;
  };
  common: {
    signIn: string;
    signOut: string;
    signedOutToast: string;
    guestMode: string;
    language: string;
    downloadPdf: string;
    delete: string;
    confirmDelete: string;
    clearAll: string;
    loading: string;
    retry: string;
    cancel: string;
    externalConsentLabel: string;
    saveHistoryLabel: string;
    privacyTerms: string;
  };
}

export const TRANSLATIONS: Record<LanguageCode, TranslationBundle> = {
  en: {
    tagline: 'STOP. SCAN. VERIFY. STAY SAFE.',
    heroTitle: 'Your Digital Safety Starts Here.',
    heroSubtitle:
      'Detect scams, analyze suspicious links, verify digital content, and protect yourself before fraud happens.',
    scanNow: 'Scan Now',
    scanning: 'Checking safely...',
    nav: {
      home: 'Home Dashboard',
      scanCenter: 'All-in-One Scan Center',
      urlScanner: 'URL Threat Scanner',
      pdfScanner: 'PDF Scanner',
      imageScanner: 'Image Scanner',
      videoScanner: 'Video Scanner',
      phoneChecker: 'Phone Number Checker',
      messageAnalyzer: 'Message & Email Analyzer',
      qrScanner: 'QR Code Scanner',
      upiAssistant: 'UPI Verification Assistant',
      aiIntel: 'AI Threat Intelligence',
      liveAlerts: 'Live Scam Alerts',
      academy: 'Awareness Academy',
      emergency: 'Emergency Assistance',
      directory: 'Bank & Police Directory',
      community: 'Community Scam Reporting',
      history: 'My Scan History',
      reports: 'Downloadable Reports',
      profile: 'Profile & Privacy',
      admin: 'Admin Dashboard',
      about: 'About Platform',
      contact: 'Contact & Feedback',
    },
    groups: {
      core: 'Command Center',
      scanners: 'Threat Scanners',
      safety: 'Public Safety & Learning',
      account: 'Records & Privacy',
      info: 'Platform & Support',
    },
    tabs: {
      url: 'URL',
      pdf: 'PDF',
      image: 'Image',
      video: 'Video',
      phone: 'Phone',
      message: 'Message',
      qr: 'QR Code',
      upi: 'UPI ID',
    },
    scanner: {
      urlLabel: 'Website Link (URL) or Shortened Link',
      urlPlaceholder: 'https://example.com or bit.ly/...',
      urlHelp: 'Checked safely without opening the website in your browser. Private/local network addresses are blocked.',
      phoneLabel: 'Suspicious Phone Number',
      phonePlaceholder: '+91 98XXXXXXXX or 080-22267868',
      phoneHelp: 'Checks number format, region/carrier info, verified helplines, and moderated scam reports.',
      upiLabel: 'UPI ID (Payment Address)',
      upiPlaceholder: 'username@okicici or merchant@ybl',
      upiTypeLabel: 'Payment Request Type',
      upiAmountLabel: 'Amount Requested (INR, optional)',
      upiNoteLabel: 'Reason / Payment Note Given (optional)',
      messageChannelLabel: 'Where did you receive it?',
      messageSenderLabel: 'Sender Phone / Email (optional)',
      messageContentLabel: 'Suspicious SMS, WhatsApp, or Email Text',
      messagePlaceholder: 'Paste the full suspicious message here...',
      dropzoneSelect: 'Drag & drop a file here, or press Enter / click to choose',
      dropzoneSelected: 'Selected file',
      dropzoneAria: 'Upload file for safety scanning',
      chooseFileBtn: 'Choose File',
      safetyGuarantee: 'Checked safely in isolation — links are never opened and files are never run.',
      errEmptyUrl: 'Please enter a website link to check.',
      errEmptyPhone: 'Please enter a phone number to check.',
      errEmptyUpi: 'Please enter a UPI ID to check.',
      errEmptyMessage: 'Please paste the suspicious message or email text.',
      errEmptyFile: 'Please select or drop a file first.',
    },
    result: {
      indicatorsTitle: 'Warning Signals Found',
      noIndicators: 'No major suspicious patterns matched in completed checks. Still verify independently.',
      enginesTitle: 'Safety Checks Performed',
      enginesSub: 'Shows exactly which checks finished and which optional services are not configured.',
      solutionTitle: 'Step-by-Step Protection Guide',
      step1: '1. What Happened?',
      step2: '2. Why Is It Suspicious?',
      step3: '3. What Should You Avoid?',
      step4: '4. Immediate Actions',
      step5and6: '5. Whom To Contact & 6. Where To Report',
      assistantTitle: 'Ask Safety Assistant About This Scan',
      assistantDesc: 'Ask simple follow-up questions in English, ಕನ್ನಡ, or हिन्दी. We never ask for your OTP, PIN, or passwords.',
      assistantPlaceholder: 'Ask: Should I contact my bank? What should I do right now?',
      askBtn: 'Ask',
      thinking: 'Thinking...',
      quickQuestions: [
        'Why is this suspicious?',
        'What type of scam is this?',
        'What should I do immediately?',
        'Should I contact my bank?',
        'Should I report this to the police?',
        'How can I protect my account?',
        'How can I avoid this scam next time?',
      ],
      pdfRequiresHistory: 'Enable "Save scan result to my history" before scanning to export a PDF report.',
      localModeLabel: 'Built-in Safety Rules',
      liveModeLabel: 'Live AI Model',
    },
    home: {
      totalScans: 'Total Platform Scans',
      highRiskFlagged: 'High / Critical Threats Found',
      officialAdvisories: 'Official Cyber Advisories',
      verifiedHelplines: 'Verified Helplines & Banks',
      latestAlerts: 'Latest Official Scam Alerts',
      viewAllAlerts: 'View All Alerts →',
      riskDist: 'Threat Score Breakdown',
      recentHistory: 'Recent Scan History',
      manageHistory: 'Manage History →',
      noRecentHistory: 'No saved scans in this session yet. Check any link, message, UPI ID, or file above.',
      popularScams: 'Popular Scam Guides & Tips',
      allGuides: 'All 18 Guides →',
      goldenRuleTitle: 'Golden Safety Rule:',
      goldenRuleText:
        'You NEVER need to enter your UPI PIN, scan a QR code, or share an OTP to receive money, refunds, or KYC updates.',
    },
    risk: {
      lowTitle: 'LOW RISK — NO SIGNIFICANT KNOWN THREATS DETECTED',
      lowDesc:
        'Proceed with normal precautions. Automated analysis is an assessment, never a 100% safety guarantee.',
      cautionTitle: 'CAUTION — MINOR OR UNVERIFIED SIGNALS DETECTED',
      cautionDesc:
        'Exercise caution and verify the sender or domain independently before trusting or transacting.',
      mediumTitle: 'BE CAREFUL — SUSPICIOUS ELEMENTS DETECTED',
      mediumDesc:
        'Do not enter passwords, OTPs, or make payments until you verify this through an official channel.',
      highTitle: 'DANGEROUS OR HIGH-RISK CONTENT DETECTED',
      highBullets: [
        'DO NOT CLICK ANY LINKS',
        'DO NOT DOWNLOAD OR OPEN FILES',
        'DO NOT SHARE OTP, PIN, OR PASSWORD',
        'DO NOT TRANSFER MONEY OR APPROVE UPI COLLECT REQUESTS',
      ],
      notGuaranteed:
        'Important: Automated scoring evaluates available signals only and is not a 100% safety guarantee or legal proof.',
    },
    emergency: {
      title: 'Immediate Cyber Fraud Help (India)',
      call1930: 'Call 1930 — Cyber Fraud Helpline',
      call112: 'Call 112 — Emergency Police',
      reportPortal: 'Report at cybercrime.gov.in',
      short1930: 'Call 1930',
    },
    common: {
      signIn: 'Sign In / Register',
      signOut: 'Sign Out',
      signedOutToast: 'Signed out securely.',
      guestMode: 'Guest Mode Active',
      language: 'Language',
      downloadPdf: 'Download PDF Report',
      delete: 'Delete',
      confirmDelete: 'Confirm permanent deletion? Any stored file will also be wiped.',
      clearAll: 'Clear All History',
      loading: 'Loading...',
      retry: 'Retry',
      cancel: 'Cancel',
      externalConsentLabel:
        'Allow optional external threat-intel / AI lookup (links & text only; files stay private locally)',
      saveHistoryLabel: 'Save scan result to my history',
      privacyTerms: 'Privacy Policy & Terms',
    },
  },
  kn: {
    tagline: 'ನಿಲ್ಲಿಸಿ. ಸ್ಕ್ಯಾನ್ ಮಾಡಿ. ಪರಿಶೀಲಿಸಿ. ಸುರಕ್ಷಿತವಾಗಿರಿ.',
    heroTitle: 'ನಿಮ್ಮ ಡಿಜಿಟಲ್ ಸುರಕ್ಷತೆ ಇಲ್ಲಿಂದ ಪ್ರಾರಂಭವಾಗುತ್ತದೆ.',
    heroSubtitle:
      'ವಂಚನೆಗಳನ್ನು ಪತ್ತೆಹಚ್ಚಿ, ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್‌ಗಳನ್ನು ಪರಿಶೀಲಿಸಿ, ಡಿಜಿಟಲ್ ವಿಷಯವನ್ನು ದೃಢೀಕರಿಸಿ ಮತ್ತು ಮೋಸವಾಗುವ ಮೊದಲೇ ನಿಮ್ಮನ್ನು ರಕ್ಷಿಸಿಕೊಳ್ಳಿ.',
    scanNow: 'ಈಗಲೇ ಸ್ಕ್ಯಾನ್ ಮಾಡಿ',
    scanning: 'ಸುರಕ್ಷಿತವಾಗಿ ಪರಿಶೀಲಿಸಲಾಗುತ್ತಿದೆ...',
    nav: {
      home: 'ಮುಖ್ಯ ಡ್ಯಾಶ್‌ಬೋರ್ಡ್',
      scanCenter: 'ಸರ್ವ-ವಿಧ ಸ್ಕ್ಯಾನ್ ಕೇಂದ್ರ',
      urlScanner: 'URL ಬೆದರಿಕೆ ಸ್ಕ್ಯಾನರ್',
      pdfScanner: 'PDF ಸ್ಕ್ಯಾನರ್',
      imageScanner: 'ಚಿತ್ರ (Image) ಸ್ಕ್ಯಾನರ್',
      videoScanner: 'ವೀಡಿಯೊ ಸ್ಕ್ಯಾನರ್',
      phoneChecker: 'ಫೋನ್ ಸಂಖ್ಯೆ ಪರಿಶೀಲಕ',
      messageAnalyzer: 'ಸಂದೇಶ ಮತ್ತು ಇಮೇಲ್ ವಿಶ್ಲೇಷಕ',
      qrScanner: 'QR ಕೋಡ್ ಸ್ಕ್ಯಾನರ್',
      upiAssistant: 'UPI ಪರಿಶೀಲನಾ ಸಹಾಯಕ',
      aiIntel: 'AI ಬೆದರಿಕೆ ಬುದ್ಧಿಮತ್ತೆ',
      liveAlerts: 'ತಾಜಾ ವಂಚನೆ ಎಚ್ಚರಿಕೆಗಳು',
      academy: 'ಸೈಬರ್ ಜಾಗೃತಿ ಅಕಾಡೆಮಿ',
      emergency: 'ತುರ್ತು ಸಹಾಯ ಕೇಂದ್ರ',
      directory: 'ಬ್ಯಾಂಕ್ ಮತ್ತು ಪೊಲೀಸ್ ಡೈರೆಕ್ಟರಿ',
      community: 'ಸಮುದಾಯ ವಂಚನೆ ವರದಿ',
      history: 'ನನ್ನ ಸ್ಕ್ಯಾನ್ ಇತಿಹಾಸ',
      reports: 'PDF ವರದಿಗಳು',
      profile: 'ಪ್ರೊಫೈಲ್ ಮತ್ತು ಗೌಪ್ಯತೆ',
      admin: 'ಆಡಳಿತ ಡ್ಯಾಶ್‌ಬೋರ್ಡ್',
      about: 'ವೇದಿಕೆಯ ಬಗ್ಗೆ',
      contact: 'ಸಂಪರ್ಕ ಮತ್ತು ಪ್ರತಿಕ್ರಿಯೆ',
    },
    groups: {
      core: 'ಮುಖ್ಯ ಕೇಂದ್ರ',
      scanners: 'ಬೆದರಿಕೆ ಸ್ಕ್ಯಾನರ್‌ಗಳು',
      safety: 'ಸಾರ್ವಜನಿಕ ಸುರಕ್ಷತೆ ಮತ್ತು ಕಲಿಕೆ',
      account: 'ದಾಖಲೆಗಳು ಮತ್ತು ಗೌಪ್ಯತೆ',
      info: 'ಮಾಹಿತಿ ಮತ್ತು ಬೆಂಬಲ',
    },
    tabs: {
      url: 'ಲಿಂಕ್ (URL)',
      pdf: 'PDF',
      image: 'ಚಿತ್ರ',
      video: 'ವೀಡಿಯೊ',
      phone: 'ಫೋನ್',
      message: 'ಸಂದೇಶ',
      qr: 'QR ಕೋಡ್',
      upi: 'UPI ID',
    },
    scanner: {
      urlLabel: 'ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್ (URL) ಅಥವಾ ಚಿಕ್ಕ ಲಿಂಕ್',
      urlPlaceholder: 'https://example.com ಅಥವಾ bit.ly/...',
      urlHelp: 'ನಿಮ್ಮ ಬ್ರೌಸರ್‌ನಲ್ಲಿ ಲಿಂಕ್ ತೆರೆಯದೆ ಸುರಕ್ಷಿತವಾಗಿ ಪರಿಶೀಲಿಸಲಾಗುತ್ತದೆ. ಖಾಸಗಿ ನೆಟ್‌ವರ್ಕ್ ವಿಳಾಸಗಳನ್ನು ನಿರ್ಬಂಧಿಸಲಾಗಿದೆ.',
      phoneLabel: 'ಅನುಮಾನಾಸ್ಪದ ಫೋನ್ ಸಂಖ್ಯೆ',
      phonePlaceholder: '+91 98XXXXXXXX ಅಥವಾ 080-22267868',
      phoneHelp: 'ಸಂಖ್ಯೆಯ ಸ್ವರೂಪ, ಪ್ರದೇಶ, ಅಧಿಕೃತ ಸಹಾಯವಾಣಿ ಮತ್ತು ವರದಿಗಳನ್ನು ಪರಿಶೀಲಿಸುತ್ತದೆ.',
      upiLabel: 'UPI ID (ಪಾವತಿ ವಿಳಾಸ)',
      upiPlaceholder: 'username@okicici ಅಥವಾ merchant@ybl',
      upiTypeLabel: 'ಪಾವತಿ ವಿನಂತಿಯ ವಿಧ',
      upiAmountLabel: 'ಕೇಳಿದ ಮೊತ್ತ (INR, ಐಚ್ಛಿಕ)',
      upiNoteLabel: 'ಕಳುಹಿಸಿದವರು ನೀಡಿದ ಕಾರಣ / ಟಿಪ್ಪಣಿ (ಐಚ್ಛಿಕ)',
      messageChannelLabel: 'ಈ ಸಂದೇಶ ಎಲ್ಲಿಂದ ಬಂದಿದೆ?',
      messageSenderLabel: 'ಕಳುಹಿಸಿದವರ ಸಂಖ್ಯೆ / ಇಮೇಲ್ (ಐಚ್ಛಿಕ)',
      messageContentLabel: 'ಅನುಮಾನಾಸ್ಪದ SMS, WhatsApp ಅಥವಾ ಇಮೇಲ್ ಪಠ್ಯ',
      messagePlaceholder: 'ಪೂರ್ಣ ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶವನ್ನು ಇಲ್ಲಿ ಅಂಟಿಸಿ...',
      dropzoneSelect: 'ಫೈಲ್ ಅನ್ನು ಇಲ್ಲಿ ಎಳೆಯಿರಿ, ಅಥವಾ ಆಯ್ಕೆ ಮಾಡಲು ಕ್ಲಿಕ್ / Enter ಒತ್ತಿರಿ',
      dropzoneSelected: 'ಆಯ್ಕೆ ಮಾಡಿದ ಫೈಲ್',
      dropzoneAria: 'ಸುರಕ್ಷತಾ ಪರಿಶೀಲನೆಗಾಗಿ ಫೈಲ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ',
      chooseFileBtn: 'ಫೈಲ್ ಆಯ್ಕೆಮಾಡಿ',
      safetyGuarantee: 'ಪ್ರತ್ಯೇಕ ಸುರಕ್ಷಿತ ಪರಿಸರದಲ್ಲಿ ಪರಿಶೀಲಿಸಲಾಗುತ್ತದೆ — ಲಿಂಕ್‌ಗಳನ್ನು ತೆರೆಯುವುದಿಲ್ಲ ಮತ್ತು ಫೈಲ್‌ಗಳನ್ನು ಚಲಾಯಿಸುವುದಿಲ್ಲ.',
      errEmptyUrl: 'ದಯವಿಟ್ಟು ಪರಿಶೀಲಿಸಲು ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್ ನಮೂದಿಸಿ.',
      errEmptyPhone: 'ದಯವಿಟ್ಟು ಪರಿಶೀಲಿಸಲು ಫೋನ್ ಸಂಖ್ಯೆ ನಮೂದಿಸಿ.',
      errEmptyUpi: 'ದಯವಿಟ್ಟು ಪರಿಶೀಲಿಸಲು UPI ID ನಮೂದಿಸಿ.',
      errEmptyMessage: 'ದಯವಿಟ್ಟು ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶ ಅಥವಾ ಇಮೇಲ್ ಪಠ್ಯವನ್ನು ಅಂಟಿಸಿ.',
      errEmptyFile: 'ದಯವಿಟ್ಟು ಮೊದಲು ಫೈಲ್ ಆಯ್ಕೆಮಾಡಿ.',
    },
    result: {
      indicatorsTitle: 'ಪತ್ತೆಯಾದ ಎಚ್ಚರಿಕೆ ಸೂಚನೆಗಳು',
      noIndicators: 'ಪೂರ್ಣಗೊಂಡ ಪರಿಶೀಲನೆಗಳಲ್ಲಿ ಪ್ರಮುಖ ವಂಚನೆ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ ಸ್ವತಂತ್ರವಾಗಿ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.',
      enginesTitle: 'ನಡೆಸಿದ ಸುರಕ್ಷತಾ ಪರಿಶೀಲನೆಗಳು',
      enginesSub: 'ಯಾವ ಪರಿಶೀಲನೆಗಳು ಪೂರ್ಣಗೊಂಡಿವೆ ಮತ್ತು ಯಾವ ಬಾಹ್ಯ ಸೇವೆಗಳು ಕಾನ್ಫಿಗರ್ ಆಗಿಲ್ಲ ಎಂಬುದನ್ನು ತೋರಿಸುತ್ತದೆ.',
      solutionTitle: 'ವೈಯಕ್ತಿಕ ಸುರಕ್ಷತೆ ಮತ್ತು ಕ್ರಮ ಮಾರ್ಗದರ್ಶಿ',
      step1: '1. ಏನಾಗಿದೆ?',
      step2: '2. ಇದು ಏಕೆ ಅನುಮಾನಾಸ್ಪದವಾಗಿದೆ?',
      step3: '3. ನೀವು ಏನನ್ನು ತಪ್ಪಿಸಬೇಕು?',
      step4: '4. ತಕ್ಷಣದ ಕ್ರಮಗಳು',
      step5and6: '5. ಯಾರನ್ನು ಸಂಪರ್ಕಿಸಬೇಕು ಮತ್ತು 6. ಎಲ್ಲಿ ದೂರು ನೀಡಬೇಕು',
      assistantTitle: 'ಈ ಸ್ಕ್ಯಾನ್ ಕುರಿತು ಸುರಕ್ಷತಾ ಸಹಾಯಕರನ್ನು ಕೇಳಿ',
      assistantDesc: 'ಕನ್ನಡ, English ಅಥವಾ हिन्दी ನಲ್ಲಿ ಪ್ರಶ್ನೆ ಕೇಳಿ. ನಾವು ಎಂದಿಗೂ OTP, PIN ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಕೇಳುವುದಿಲ್ಲ.',
      assistantPlaceholder: 'ಕೇಳಿ: ನಾನು ಬ್ಯಾಂಕ್ ಅನ್ನು ಸಂಪರ್ಕಿಸಬೇಕೇ? ಈಗ ನಾನು ಏನು ಮಾಡಬೇಕು?',
      askBtn: 'ಕೇಳಿ',
      thinking: 'ಯೋಚಿಸಲಾಗುತ್ತಿದೆ...',
      quickQuestions: [
        'ಇದು ಏಕೆ ಅನುಮಾನಾಸ್ಪದವಾಗಿದೆ?',
        'ಇದು ಯಾವ ರೀತಿಯ ವಂಚನೆ?',
        'ನಾನು ತಕ್ಷಣ ಏನು ಮಾಡಬೇಕು?',
        'ನಾನು ಬ್ಯಾಂಕ್ ಅನ್ನು ಸಂಪರ್ಕಿಸಬೇಕೇ?',
        'ಪೊಲೀಸರಿಗೆ ದೂರು ನೀಡಬೇಕೇ?',
        'ನನ್ನ ಖಾತೆಯನ್ನು ಹೇಗೆ ರಕ್ಷಿಸಲಿ?',
        'ಮುಂದೆ ಇಂತಹ ವಂಚನೆಯಿಂದ ತಪ್ಪಿಸಿಕೊಳ್ಳುವುದು ಹೇಗೆ?',
      ],
      pdfRequiresHistory: 'PDF ವರದಿ ಪಡೆಯಲು ಸ್ಕ್ಯಾನ್ ಮಾಡುವ ಮೊದಲು "ಸ್ಕ್ಯಾನ್ ಫಲಿತಾಂಶ ಉಳಿಸಿ" ಆಯ್ಕೆ ಸಕ್ರಿಯಗೊಳಿಸಿ.',
      localModeLabel: 'ಸ್ಥಳೀಯ ಸುರಕ್ಷತಾ ನಿಯಮಗಳು',
      liveModeLabel: 'ಲೈವ್ AI ಮಾದರಿ',
    },
    home: {
      totalScans: 'ಒಟ್ಟು ಪ್ಲಾಟ್‌ಫಾರ್ಮ್ ಸ್ಕ್ಯಾನ್‌ಗಳು',
      highRiskFlagged: 'ಹೆಚ್ಚಿನ / ಗಂಭೀರ ಅಪಾಯಗಳು',
      officialAdvisories: 'ಅಧಿಕೃತ ಸೈಬರ್ ಎಚ್ಚರಿಕೆಗಳು',
      verifiedHelplines: 'ಪರಿಶೀಲಿತ ಸಹಾಯವಾಣಿಗಳು ಮತ್ತು ಬ್ಯಾಂಕುಗಳು',
      latestAlerts: 'ತಾಜಾ ಅಧಿಕೃತ ವಂಚನೆ ಎಚ್ಚರಿಕೆಗಳು',
      viewAllAlerts: 'ಎಲ್ಲಾ ಎಚ್ಚರಿಕೆಗಳು →',
      riskDist: 'ಅಪಾಯದ ಮಟ್ಟದ ವಿವರ',
      recentHistory: 'ಇತ್ತೀಚಿನ ಸ್ಕ್ಯಾನ್ ಇತಿಹಾಸ',
      manageHistory: 'ಇತಿಹಾಸ ನಿರ್ವಹಿಸಿ →',
      noRecentHistory: 'ಈ ಸೆಷನ್‌ನಲ್ಲಿ ಇನ್ನೂ ಉಳಿಸಿದ ಸ್ಕ್ಯಾನ್‌ಗಳಿಲ್ಲ. ಮೇಲೆ ಲಿಂಕ್, ಸಂದೇಶ ಅಥವಾ ಫೈಲ್ ಪರಿಶೀಲಿಸಿ.',
      popularScams: 'ಜನಪ್ರಿಯ ವಂಚನೆ ಮಾರ್ಗದರ್ಶಿಗಳು',
      allGuides: 'ಎಲ್ಲಾ 18 ಮಾರ್ಗದರ್ಶಿಗಳು →',
      goldenRuleTitle: 'ಪ್ರಮುಖ ಸುರಕ್ಷತಾ ನಿಯಮ:',
      goldenRuleText:
        'ಹಣ ಪಡೆಯಲು, ರೀಫಂಡ್ ಪಡೆಯಲು ಅಥವಾ KYC ನವೀಕರಿಸಲು ನೀವು ಎಂದಿಗೂ UPI PIN ನಮೂದಿಸಬೇಕಾಗಿಲ್ಲ ಅಥವಾ OTP ಹಂಚಿಕೊಳ್ಳಬೇಕಾಗಿಲ್ಲ.',
    },
    risk: {
      lowTitle: 'ಕಡಿಮೆ ಅಪಾಯ — ಗಂಭೀರ ತಿಳಿದಿರುವ ಬೆದರಿಕೆಗಳು ಪತ್ತೆಯಾಗಿಲ್ಲ',
      lowDesc:
        'ಸಾಮಾನ್ಯ ಎಚ್ಚರಿಕೆಯೊಂದಿಗೆ ಮುಂದುವರಿಯಿರಿ. ಸ್ವಯಂಚಾಲಿತ ಪರಿಶೀಲನೆ ಎಂದಿಗೂ 100% ಸುರಕ್ಷತೆಯ ಖಾತರಿಯಲ್ಲ.',
      cautionTitle: 'ಎಚ್ಚರಿಕೆ — ಸಣ್ಣ ಅಥವಾ ಅಪರಿಶೀಲಿತ ಸೂಚನೆಗಳು ಪತ್ತೆಯಾಗಿವೆ',
      cautionDesc:
        'ನಂಬುವ ಅಥವಾ ಹಣ ವರ್ಗಾಯಿಸುವ ಮೊದಲು ಕಳುಹಿಸಿದವರನ್ನು ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.',
      mediumTitle: 'ಜಾಗರೂಕರಾಗಿರಿ — ಅನುಮಾನಾಸ್ಪದ ಅಂಶಗಳು ಪತ್ತೆಯಾಗಿವೆ',
      mediumDesc:
        'ಅಧಿಕೃತ ಮೂಲದಿಂದ ಖಚಿತಪಡಿಸಿಕೊಳ್ಳುವವರೆಗೆ ಪಾಸ್‌ವರ್ಡ್, OTP ನಮೂದಿಸಬೇಡಿ ಅಥವಾ ಹಣ ಪಾವತಿಸಬೇಡಿ.',
      highTitle: 'ಅಪಾಯಕಾರಿ ಅಥವಾ ಹೆಚ್ಚಿನ ರಿಸ್ಕ್ ವಿಷಯ ಪತ್ತೆಯಾಗಿದೆ',
      highBullets: [
        'ಯಾವುದೇ ಲಿಂಕ್‌ಗಳನ್ನು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ',
        'ಫೈಲ್‌ಗಳನ್ನು ಡೌನ್‌ಲೋಡ್ ಅಥವಾ ತೆರೆಯಬೇಡಿ',
        'OTP, PIN ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ',
        'ಹಣ ವರ್ಗಾಯಿಸಬೇಡಿ ಅಥವಾ UPI Collect ಅನುಮೋದಿಸಬೇಡಿ',
      ],
      notGuaranteed:
        'ಮುಖ್ಯ ಸೂಚನೆ: ಸ್ವಯಂಚಾಲಿತ ಅಪಾಯದ ಸ್ಕೋರ್ ಲಭ್ಯವಿರುವ ಸೂಚನೆಗಳನ್ನು ಮಾತ್ರ ತೋರಿಸುತ್ತದೆ; ಇದು 100% ಸುರಕ್ಷತೆಯ ಖಾತರಿಯಲ್ಲ.',
    },
    emergency: {
      title: 'ತಕ್ಷಣದ ಸೈಬರ್ ವಂಚನೆ ಸಹಾಯ (ಭಾರತ)',
      call1930: '1930 ಗೆ ಕರೆ ಮಾಡಿ — ಸೈಬರ್ ವಂಚನೆ ಸಹಾಯವಾಣಿ',
      call112: '112 ಗೆ ಕರೆ ಮಾಡಿ — ತುರ್ತು ಪೊಲೀಸ್',
      reportPortal: 'cybercrime.gov.in ನಲ್ಲಿ ವರದಿ ಮಾಡಿ',
      short1930: '1930 ಕರೆ',
    },
    common: {
      signIn: 'ಲಾಗಿನ್ / ನೋಂದಣಿ',
      signOut: 'ಲಾಗ್ ಔಟ್',
      signedOutToast: 'ಸುರಕ್ಷಿತವಾಗಿ ಲಾಗ್ ಔಟ್ ಮಾಡಲಾಗಿದೆ.',
      guestMode: 'ಅತಿಥಿ ಮೋಡ್ ಸಕ್ರಿಯ',
      language: 'ಭಾಷೆ',
      downloadPdf: 'PDF ವರದಿ ಡೌನ್‌ಲೋಡ್ ಮಾಡಿ',
      delete: 'ಅಳಿಸಿ',
      confirmDelete: 'ಶಾಶ್ವತವಾಗಿ ಅಳಿಸುವುದನ್ನು ಖಚಿತಪಡಿಸುವಿರಾ? ಉಳಿಸಿದ ಫೈಲ್ ಕೂಡ ಅಳಿಸಲ್ಪಡುತ್ತದೆ.',
      clearAll: 'ಎಲ್ಲಾ ಇತಿಹಾಸ ಅಳಿಸಿ',
      loading: 'ಲೋಡ್ ಆಗುತ್ತಿದೆ...',
      retry: 'ಮರುಪ್ರಯತ್ನಿಸಿ',
      cancel: 'ರದ್ದುಮಾಡಿ',
      externalConsentLabel:
        'ಬಾಹ್ಯ ಬೆದರಿಕೆ ಡೇಟಾಬೇಸ್ / AI ಪರಿಶೀಲನೆಗೆ ಅನುಮತಿಸಿ (ಲಿಂಕ್/ಪಠ್ಯ ಮಾತ್ರ; ಫೈಲ್‌ಗಳು ಖಾಸಗಿಯಾಗಿ ಉಳಿಯುತ್ತವೆ)',
      saveHistoryLabel: 'ಸ್ಕ್ಯಾನ್ ಫಲಿತಾಂಶವನ್ನು ನನ್ನ ಇತಿಹಾಸದಲ್ಲಿ ಉಳಿಸಿ',
      privacyTerms: 'ಗೌಪ್ಯತಾ ನೀತಿ ಮತ್ತು ನಿಯಮಗಳು',
    },
  },
  hi: {
    tagline: 'रुकें। स्कैन करें। सत्यापित करें। सुरक्षित रहें।',
    heroTitle: 'आपकी डिजिटल सुरक्षा यहीं से शुरू होती है।',
    heroSubtitle:
      'धोखाधड़ी होने से पहले स्कैम पहचानें, संदिग्ध लिंक का विश्लेषण करें, डिजिटल सामग्री सत्यापित करें और स्वयं को सुरक्षित रखें।',
    scanNow: 'अभी स्कैन करें',
    scanning: 'सुरक्षित जांच चल रही है...',
    nav: {
      home: 'होम डैशबोर्ड',
      scanCenter: 'ऑल-इन-वन स्कैन सेंटर',
      urlScanner: 'URL खतरा स्कैनर',
      pdfScanner: 'PDF स्कैनर',
      imageScanner: 'इमेज स्कैनर',
      videoScanner: 'वीडियो स्कैनर',
      phoneChecker: 'फ़ोन नंबर चेकर',
      messageAnalyzer: 'संदेश और ईमेल विश्लेषक',
      qrScanner: 'QR कोड स्कैनर',
      upiAssistant: 'UPI सत्यापन सहायक',
      aiIntel: 'AI थ्रेट इंटेलिजेंस',
      liveAlerts: 'लाइव स्कैम अलर्ट',
      academy: 'जागरूकता अकादमी',
      emergency: 'आपातकालीन सहायता',
      directory: 'बैंक और पुलिस डायरेक्टरी',
      community: 'सामुदायिक स्कैम रिपोर्टिंग',
      history: 'मेरा स्कैन इतिहास',
      reports: 'डाउनलोड करने योग्य रिपोर्ट',
      profile: 'प्रोफ़ाइल और गोपनीयता',
      admin: 'एडमिन डैशबोर्ड',
      about: 'प्लेटफ़ॉर्म के बारे में',
      contact: 'संपर्क और फ़ीडबैक',
    },
    groups: {
      core: 'कमांड सेंटर',
      scanners: 'थ्रेट स्कैनर',
      safety: 'जन सुरक्षा और शिक्षा',
      account: 'रिकॉर्ड और गोपनीयता',
      info: 'प्लेटफ़ॉर्म और सहायता',
    },
    tabs: {
      url: 'लिंक (URL)',
      pdf: 'PDF',
      image: 'इमेज',
      video: 'वीडियो',
      phone: 'फ़ोन',
      message: 'संदेश',
      qr: 'QR कोड',
      upi: 'UPI ID',
    },
    scanner: {
      urlLabel: 'वेबसाइट लिंक (URL) या छोटा लिंक',
      urlPlaceholder: 'https://example.com या bit.ly/...',
      urlHelp: 'आपके ब्राउज़र में वेबसाइट खोले बिना सुरक्षित जांच। निजी/स्थानीय नेटवर्क पते ब्लॉक हैं।',
      phoneLabel: 'संदिग्ध फ़ोन नंबर',
      phonePlaceholder: '+91 98XXXXXXXX या 080-22267868',
      phoneHelp: 'नंबर प्रारूप, क्षेत्र/कैरियर जानकारी, आधिकारिक हेल्पलाइन और रिपोर्ट की जांच करता है।',
      upiLabel: 'UPI ID (भुगतान पता)',
      upiPlaceholder: 'username@okicici या merchant@ybl',
      upiTypeLabel: 'भुगतान अनुरोध प्रकार',
      upiAmountLabel: 'मांगी गई राशि (INR, वैकल्पिक)',
      upiNoteLabel: 'भेजने वाले द्वारा दिया गया कारण (वैकल्पिक)',
      messageChannelLabel: 'यह संदेश कहाँ मिला?',
      messageSenderLabel: 'भेजने वाले का नंबर / ईमेल (वैकल्पिक)',
      messageContentLabel: 'संदिग्ध SMS, WhatsApp या ईमेल सामग्री',
      messagePlaceholder: 'पूरा संदिग्ध संदेश यहाँ पेस्ट करें...',
      dropzoneSelect: 'फ़ाइल यहाँ खींचकर छोड़ें, या चुनने के लिए क्लिक / Enter दबाएं',
      dropzoneSelected: 'चयनित फ़ाइल',
      dropzoneAria: 'सुरक्षा जांच के लिए फ़ाइल अपलोड करें',
      chooseFileBtn: 'फ़ाइल चुनें',
      safetyGuarantee: 'पूर्णतः अलग सुरक्षित वातावरण में जांच — लिंक खोले नहीं जाते और फ़ाइलें चलाई नहीं जातीं।',
      errEmptyUrl: 'कृपया जांचने के लिए एक वेबसाइट लिंक दर्ज करें।',
      errEmptyPhone: 'कृपया जांचने के लिए फ़ोन नंबर दर्ज करें।',
      errEmptyUpi: 'कृपया जांचने के लिए UPI ID दर्ज करें।',
      errEmptyMessage: 'कृपया संदिग्ध संदेश या ईमेल पेस्ट करें।',
      errEmptyFile: 'कृपया पहले एक फ़ाइल चुनें।',
    },
    result: {
      indicatorsTitle: 'पाए गए चेतावनी संकेत',
      noIndicators: 'पूर्ण जांचों में कोई बड़ा संदिग्ध पैटर्न नहीं मिला। फिर भी स्वतंत्र रूप से पुष्टि करें।',
      enginesTitle: 'की गई सुरक्षा जांचें',
      enginesSub: 'यह दर्शाता है कि कौन-सी जांच पूरी हुई और कौन-सी वैकल्पिक सेवाएं कॉन्फ़िगर नहीं हैं।',
      solutionTitle: 'कदम-दर-कदम सुरक्षा मार्गदर्शन',
      step1: '1. क्या हुआ?',
      step2: '2. यह संदिग्ध क्यों है?',
      step3: '3. आपको क्या नहीं करना चाहिए?',
      step4: '4. तत्काल कदम',
      step5and6: '5. किससे संपर्क करें और 6. कहाँ रिपोर्ट करें',
      assistantTitle: 'इस स्कैन के बारे में सुरक्षा सहायक से पूछें',
      assistantDesc: 'हिन्दी, English या ಕನ್ನಡ में सवाल पूछें। हम कभी भी आपका OTP, PIN या पासवर्ड नहीं मांगते।',
      assistantPlaceholder: 'पूछें: क्या मुझे बैंक से संपर्क करना चाहिए? अभी मुझे क्या करना चाहिए?',
      askBtn: 'पूछें',
      thinking: 'विश्लेषण जारी है...',
      quickQuestions: [
        'यह संदिग्ध क्यों है?',
        'यह किस प्रकार का स्कैम है?',
        'मुझे तुरंत क्या करना चाहिए?',
        'क्या मुझे अपने बैंक को कॉल करना चाहिए?',
        'क्या पुलिस में रिपोर्ट करूं?',
        'मैं अपना खाता कैसे सुरक्षित रखूं?',
        'अगली बार इस स्कैम से कैसे बचें?',
      ],
      pdfRequiresHistory: 'PDF रिपोर्ट डाउनलोड करने के लिए स्कैन से पहले "स्कैन परिणाम सहेजें" सक्षम करें।',
      localModeLabel: 'स्थानीय सुरक्षा नियम',
      liveModeLabel: 'लाइव AI मॉडल',
    },
    home: {
      totalScans: 'कुल प्लेटफ़ॉर्म स्कैन',
      highRiskFlagged: 'उच्च / गंभीर खतरे मिले',
      officialAdvisories: 'आधिकारिक साइबर चेतावनियाँ',
      verifiedHelplines: 'सत्यापित हेल्पलाइन और बैंक',
      latestAlerts: 'ताज़ा आधिकारिक स्कैम अलर्ट',
      viewAllAlerts: 'सभी अलर्ट देखें →',
      riskDist: 'जोखिम स्कोर विवरण',
      recentHistory: 'हाल का स्कैन इतिहास',
      manageHistory: 'इतिहास प्रबंधित करें →',
      noRecentHistory: 'इस सत्र में अभी कोई सहेजा गया स्कैन नहीं है। ऊपर लिंक, संदेश या फ़ाइल जांचें।',
      popularScams: 'लोकप्रिय स्कैम गाइड और सुझाव',
      allGuides: 'सभी 18 गाइड →',
      goldenRuleTitle: 'सुरक्षा का सुनहरा नियम:',
      goldenRuleText:
        'पैसे, रिफंड या KYC अपडेट प्राप्त करने के लिए आपको कभी भी UPI PIN दर्ज करने, QR कोड स्कैन करने या OTP साझा करने की ज़रूरत नहीं होती।',
    },
    risk: {
      lowTitle: 'कम जोखिम — कोई बड़ा ज्ञात खतरा नहीं मिला',
      lowDesc:
        'सामान्य सावधानी के साथ आगे बढ़ें। स्वचालित जांच एक मूल्यांकन है, 100% सुरक्षा की गारंटी नहीं।',
      cautionTitle: 'सावधानी — हल्के या असत्यापित संकेत मिले',
      cautionDesc:
        'विश्वास करने या भुगतान करने से पहले भेजने वाले या डोमेन की स्वतंत्र पुष्टि करें।',
      mediumTitle: 'सावधान रहें — संदिग्ध तत्व पाए गए',
      mediumDesc:
        'आधिकारिक चैनल से पुष्टि होने तक पासवर्ड, OTP दर्ज न करें और पैसे न भेजें।',
      highTitle: 'खतरनाक या उच्च जोखिम वाली सामग्री मिली',
      highBullets: [
        'किसी भी लिंक पर क्लिक न करें',
        'फ़ाइल डाउनलोड या ओपन न करें',
        'OTP, PIN या पासवर्ड साझा न करें',
        'पैसे ट्रांसफ़र न करें और न ही UPI Collect स्वीकार करें',
      ],
      notGuaranteed:
        'महत्वपूर्ण: स्वचालित स्कोर उपलब्ध संकेतों का आकलन है — यह सुरक्षा की पूर्ण गारंटी या कानूनी प्रमाण नहीं है।',
    },
    emergency: {
      title: 'तत्काल साइबर धोखाधड़ी सहायता (भारत)',
      call1930: '1930 पर कॉल करें — साइबर फ्रॉड हेल्पलाइन',
      call112: '112 पर कॉल करें — आपातकालीन पुलिस',
      reportPortal: 'cybercrime.gov.in पर रिपोर्ट करें',
      short1930: '1930 कॉल',
    },
    common: {
      signIn: 'साइन इन / पंजीकरण',
      signOut: 'साइन आउट',
      signedOutToast: 'सुरक्षित रूप से साइन आउट हो गया।',
      guestMode: 'गेस्ट मोड सक्रिय',
      language: 'भाषा',
      downloadPdf: 'PDF रिपोर्ट डाउनलोड करें',
      delete: 'हटाएं',
      confirmDelete: 'स्थायी रूप से हटाने की पुष्टि करें? जुड़ी हुई फ़ाइल भी मिट जाएगी।',
      clearAll: 'पूरा इतिहास साफ़ करें',
      loading: 'लोड हो रहा है...',
      retry: 'पुनः प्रयास करें',
      cancel: 'रद्द करें',
      externalConsentLabel:
        'वैकल्पिक बाहरी थ्रेट-इंटेल / AI जांच की अनुमति दें (केवल लिंक/टेक्स्ट; फ़ाइलें निजी रहती हैं)',
      saveHistoryLabel: 'स्कैन परिणाम मेरे इतिहास में सहेजें',
      privacyTerms: 'गोपनीयता नीति और शर्तें',
    },
  },
};
