from __future__ import annotations

import io
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import ROOT_DIR


def generate_platform_guide_pdf_bytes() -> bytes:
    """Build a 100% accurate, complete explanation and usage guide PDF for CyberShield AI."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="CyberShield AI — Complete Platform Explanation & How-To-Use Guide",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "GuideTitle",
        parent=styles["Heading1"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "GuideSub",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#0369a1"),
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "GuideH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=5,
    )
    h3_style = ParagraphStyle(
        "GuideH3",
        parent=styles["Heading3"],
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=8,
        spaceAfter=3,
    )
    body_style = ParagraphStyle(
        "GuideBody",
        parent=styles["Normal"],
        fontSize=9.3,
        leading=13.2,
        textColor=colors.HexColor("#1e293b"),
        spaceAfter=4,
    )
    code_style = ParagraphStyle(
        "GuideCode",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
        leftIndent=6,
        rightIndent=6,
        spaceBefore=3,
        spaceAfter=5,
    )

    def make_table(rows: list[list[str]], col_widths: list[float], header_bg: str = "#0f172a") -> Table:
        wrapped = [
            [
                Paragraph(f"<b>{cell}</b>" if r_idx == 0 else cell, body_style)
                for cell in row
            ]
            for r_idx, row in enumerate(rows)
        ]
        # Make header text white cleanly
        header_row = [
            Paragraph(
                f'<font color="#ffffff"><b>{cell}</b></font>',
                body_style,
            )
            for cell in rows[0]
        ]
        wrapped[0] = header_row
        t = Table(wrapped, colWidths=col_widths, repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        return t

    story = []

    # --- Cover / Header ---
    story.append(Paragraph("CyberShield AI — Complete Website Guide & User Manual", title_style))
    story.append(
        Paragraph(
            "<b>STOP. SCAN. VERIFY. STAY SAFE.</b> | AI-Powered Public Cybersecurity Awareness & Multi-Engine Threat Detection Platform",
            subtitle_style,
        )
    )
    story.append(
        Paragraph(
            "This document explains every implemented module, architecture component, security boundary, scanner capability, "
            "AI chat workflow, and step-by-step instruction to run and use the website on both PC and mobile devices. "
            "All technical specifications below reflect the exact implemented code in the repository.",
            body_style,
        )
    )

    # --- Section 1: Architecture ---
    story.append(Paragraph("1. System Architecture & Technology Stack", h2_style))
    arch_rows = [
        ["Layer", "Technologies Implemented", "Role & Key Files"],
        [
            "Frontend Web UI",
            "React 18, TypeScript, Vite 6, Tailwind CSS, Framer Motion, Lucide Icons, Recharts",
            "22 responsive pages, dark cybersecurity UI, English/Kannada/Hindi switcher, Chart analytics, ChatGPT-style AI chat (frontend/src/).",
        ],
        [
            "Backend API & Security",
            "Python 3.14, FastAPI, Pydantic v2, httpx, PyJWT, Argon2-cffi",
            "REST APIs (/api/v1/*), SSRF/private-IP blocking, rate limiting, security headers, unified SPA hosting (backend/app/).",
        ],
        [
            "Database & Migrations",
            "SQLAlchemy 2.x ORM, Alembic, SQLite (dev default) / PostgreSQL 16 (staging/prod)",
            "10 relational tables (users, sessions, tokens, scan_records, scan_jobs, community_reports, verified_contacts, threat_alerts, feedback_entries, audit_logs).",
        ],
        [
            "Document & Media Engines",
            "PyPDF, Pillow, OpenCV (cv2), Google libphonenumber, ReportLab",
            "PDF object/JS inspection, image anti-bomb check, QR decoding, video keyframe sampling, phone metadata, PDF report export.",
        ],
    ]
    story.append(make_table(arch_rows, [32 * mm, 64 * mm, 82 * mm]))

    # --- Section 2: How to Run & Access ---
    story.append(Paragraph("2. How to Run the Website (PC & Mobile)", h2_style))
    story.append(Paragraph("<b>A. Run Locally on PC in One Single Link (Recommended)</b>", h3_style))
    story.append(Paragraph("1. Open PowerShell or VS Code Terminal in the project root folder.", body_style))
    story.append(Paragraph(".\\start_website.ps1", code_style))
    story.append(
        Paragraph(
            "2. Open <b>http://127.0.0.1:8000</b> in your browser. FastAPI serves both the compiled React frontend and all "
            "/api/v1/* APIs from one port (Swagger API docs at http://127.0.0.1:8000/docs).",
            body_style,
        )
    )

    story.append(Paragraph("<b>B. Use on Your Mobile Phone (Two Methods)</b>", h3_style))
    story.append(
        Paragraph(
            "• <b>Method 1 — Public HTTPS Link (Works on Any Network, Wi-Fi or Mobile Data):</b> Keep Terminal 1 running "
            "(.\\start_website.ps1), then open Terminal 2 and run: <b>ssh -R 80:127.0.0.1:8000 nokey@localhost.run</b> "
            "(or install Cloudflare Tunnel via winget and run <b>cloudflared tunnel --url http://127.0.0.1:8000</b>). "
            "Open the printed https:// link on Chrome (Android) or Safari (iPhone). HTTPS enables all features including GPS police lookup.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "• <b>Method 2 — Same Wi-Fi / Mobile Hotspot (No Tunnel):</b> Run <b>.\\start_website.ps1 -Lan</b>, allow Python "
            "in Windows Firewall if prompted, and open the printed <b>http://192.168.x.x:8000</b> URL on your phone.",
            body_style,
        )
    )

    story.append(Paragraph("<b>C. Optional Two-Terminal Developer Mode</b>", h3_style))
    story.append(
        Paragraph(
            "Backend: .\\backend\\.venv\\Scripts\\python.exe -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000<br/>"
            "Frontend: npm --prefix frontend run dev (opens at http://localhost:5173 with /api proxy to port 8000).",
            code_style,
        )
    )

    story.append(PageBreak())

    # --- Section 3: All 22 Navigation Modules ---
    story.append(Paragraph("3. Complete Guide to All 22 Website Modules", h2_style))
    mod_rows = [
        ["#", "Module / Route", "What It Does & How Users Use It"],
        ["1", "Home Dashboard (/)", "Main heading, universal quick scanner, live DB threat stats, risk distribution chart, latest official alerts, recent scan history, and 1930/112 emergency shortcuts."],
        ["2", "All-in-One Scan Center (/scan)", "Unified workspace supporting all 8 input types (URL, PDF, Image, Video, Phone, Message, QR, UPI) with drag-and-drop and privacy consent toggles."],
        ["3", "URL Threat Scanner (/scan/url)", "Analyzes website links and shorteners for typosquatting, Punycode homographs, brand impersonation, APK lures, HTTP/query risks, and SSRF protection."],
        ["4", "PDF Scanner (/scan/pdf)", "Statically inspects PDFs (up to 20 MB) for %PDF- magic bytes, /JavaScript, /JS, /OpenAction, /Launch, /EmbeddedFile, annotation URIs, and phishing text."],
        ["5", "Image Scanner (/scan/image)", "Checks PNG/JPG/WEBP/GIF/BMP files (up to 20 MB) for magic bytes, decompression bombs, embedded QR codes, optional Tesseract OCR, and scam captions."],
        ["6", "Video Scanner (/scan/video)", "Inspects MP4/MOV/WebM/AVI containers (up to 40 MB), samples keyframes for QR codes, analyzes spoken transcript hints, and displays deepfake boundary warnings."],
        ["7", "Phone Number Checker (/scan/phone)", "Parses E.164 & regional metadata via libphonenumber, checks VoIP/foreign origin, matches official bank/police helplines (including 1930), and checks moderated reports."],
        ["8", "Message & Email Analyzer (/scan/message)", "Extracts URLs, UPI IDs, and phone numbers from SMS/WhatsApp/Email/Telegram text, flags free-webmail spoofing, and classifies scam tactics."],
        ["9", "QR Code Scanner (/scan/qr)", "Decodes QR codes safely before scanning with a payment app and automatically chains decoded URLs, UPI links, or phone numbers through scanners."],
        ["10", "UPI Verification Assistant (/scan/upi)", "Validates VPA format, checks major NPCI PSP handles (@okicici, @ybl, etc.), flags refund/support lure words, and warns on Collect Requests."],
        ["11", "AI Threat Intelligence (/ai-intelligence)", "Displays live readiness of external APIs, explains the 0-100 scoring bands, and hosts the ChatGPT-style conversational AI assistant."],
        ["12", "Live Scam Alerts (/live-alerts)", "Displays verified official advisories from I4C/MHA, CERT-In, RBI Sachet, NPCI, and DoT Sanchar Saathi with severity filtering."],
        ["13", "Awareness Academy (/academy)", "Interactive learning hub covering 18 common Indian & global cyber scams plus a graded 5-question safety readiness quiz."],
        ["14", "Emergency Assistance (/emergency)", "One-tap 1930 and 112 calling links, cybercrime.gov.in, CERT-In, RBI portals, GPS nearby police finder, and digital evidence checklist."],
        ["15", "Bank & Police Directory (/directory)", "Searchable directory of verified Indian banks, RBI, NPCI, DoT, and Cyber Crime Police contacts filtered by state, city, and institution type."],
        ["16", "Community Scam Reporting (/community)", "Allows anonymous or signed-in submission of suspicious URLs, phones, UPIs, messages, or ads with automatic privacy masking and unverified labels."],
        ["17", "My Scan History (/history)", "Search and filter scans by type, risk category, or date; inspect full details; export PDFs; permanently delete individual or all records (wiping files)."],
        ["18", "Downloadable Reports (/reports)", "Dedicated portal to download ReportLab-formatted PDF threat assessments for saved scans."],
        ["19", "Profile & Privacy (/profile)", "Account registration, login, email verification, password reset, active session revocation, language preference, and history/external-intel opt-ins."],
        ["20", "Admin Dashboard (/admin)", "Strictly RBAC-protected panel (admin role only) for platform stats, community report moderation, user role management, and security audit logs."],
        ["21", "About Platform (/about)", "Responsible-use boundaries, Privacy Policy, Terms of Service, and one-click download for this Complete Website Guide PDF."],
        ["22", "Contact & Feedback (/contact)", "Submit general feedback, bug reports, or false-positive/false-negative reviews tied to a Scan Reference ID."],
    ]
    story.append(make_table(mod_rows, [8 * mm, 52 * mm, 118 * mm]))

    story.append(PageBreak())

    # --- Section 4: Risk Engine & ChatGPT-Style AI ---
    story.append(Paragraph("4. Explainable Risk Scoring (0-100) & Conversational AI", h2_style))
    story.append(Paragraph("<b>How Risk Scores Are Calculated (Never Random)</b>", h3_style))
    story.append(
        Paragraph(
            "Every scan runs multiple independent engines. Each finding carries severity weight, confidence (0-1), source "
            "reliability, and data freshness. Identical findings are deduplicated by <i>dedup_key</i> and diminishing returns are "
            "applied inside correlated indicator groups so duplicate rules never artificially inflate a score. "
            "Every result displays checked engines, unavailable/skipped engines, and an explicit disclaimer that automated "
            "scoring is never a 100% safety guarantee.",
            body_style,
        )
    )
    risk_rows = [
        ["Score Range", "Category & Color", "Decision Banner Guidance"],
        ["0 - 20", "LOW RISK (Green)", "No significant known threats detected; proceed with normal caution and independent verification."],
        ["21 - 40", "CAUTION (Yellow-Green)", "Minor or unverified anomalies found; verify sender or website independently first."],
        ["41 - 60", "MEDIUM RISK (Orange)", "BE CAREFUL: Do not enter passwords, OTPs, or send payments without official verification."],
        ["61 - 80", "HIGH RISK (Red)", "DANGEROUS: Do not click links, download files, share OTP/PIN, or approve UPI collect requests."],
        ["81 - 100", "CRITICAL RISK (Dark Red)", "SEVERE THREAT: Strong multi-engine or high-severity threat detection. Block and report to 1930."],
    ]
    story.append(make_table(risk_rows, [26 * mm, 44 * mm, 108 * mm]))

    story.append(Paragraph("<b>ChatGPT-Style Conversational AI Assistant</b>", h3_style))
    story.append(
        Paragraph(
            "The AI assistant is available in three places: (1) the floating <b>Ask CyberShield AI</b> chat drawer on every page, "
            "(2) the <b>AI Threat Intelligence</b> page, and (3) directly inside any scan result panel (grounded in that scan's evidence). "
            "It supports multi-turn conversations in English, Kannada, and Hindi—for example: <i>User: Hi -> AI: Hello! How can I help? -> "
            "User: Need help -> AI: What type of help do you need? -> User: UPI / lost money -> AI: Immediate 1930 & bank steps</i>. "
            "It works out-of-the-box using built-in deterministic conversational logic and automatically upgrades to live Gemini or OpenAI "
            "structured responses when configured in .env. It will never ask for OTP, PIN, CVV, or banking passwords.",
            body_style,
        )
    )

    # --- Section 5: Security & Privacy Safeguards ---
    story.append(Paragraph("5. Built-in Security, Privacy & Configuration", h2_style))
    story.append(
        Paragraph(
            "• <b>SSRF & Network Isolation:</b> URL Scanner blocks localhost, loopback (127.0.0.1, 127.1, 0177.0.0.1, [::ffff:127.0.0.1], "
            "decimal 2130706433), private LANs (10.x, 172.16.x, 192.168.x), CGNAT (100.64/10), cloud metadata (169.254.169.254), "
            "non-HTTP schemes (file://, javascript:), and userinfo@ credentials. Active URL fetching defaults to off (ALLOW_ACTIVE_URL_FETCH=false).<br/>"
            "• <b>Safe Upload Handling:</b> Files are checked strictly by size and magic bytes before static inspection. PDFs and uploaded files "
            "are never executed, and private user files are never uploaded to VirusTotal (only optional SHA-256 hash lookups when consented).<br/>"
            "• <b>Authentication & RBAC:</b> Passwords use Argon2id hashing; sessions use JWT access tokens + rotated refresh tokens stored as "
            "SHA-256 hashes; 5 failed logins trigger a 15-minute lockout; password reset and admin deactivation revoke active sessions immediately.<br/>"
            "• <b>Admin Setup (.env):</b> To enable the Admin Dashboard, set <b>ADMIN_BOOTSTRAP_EMAIL</b> and <b>ADMIN_BOOTSTRAP_PASSWORD</b> in .env "
            "and restart the backend. Optional API keys (GEMINI_API_KEY, OPENAI_API_KEY, GOOGLE_SAFE_BROWSING_API_KEY, VIRUSTOTAL_API_KEY, "
            "CLAMAV_ENABLED, TESSERACT_CMD, SMTP_*) are also configured strictly in .env.",
            body_style,
        )
    )

    # --- Section 6: Verification ---
    story.append(Paragraph("6. Automated Verification & Release Status", h2_style))
    story.append(
        Paragraph(
            "<b>Current Release Status: READY FOR STAGING.</b> Automated checks verified in this workspace include: "
            "Backend Pytest suite (SSRF, URL/PDF/Image/Video/Phone/Message/QR/UPI scanners, auth/RBAC/IDOR, PDF reports, deduplicated scoring, "
            "and public safety endpoints), Frontend TypeScript + Vite production build, Frontend Vitest UI suite, Alembic database migration, "
            "and live unified Uvicorn server verification serving both the SPA and API on one port.",
            body_style,
        )
    )

    doc.build(story)
    return buf.getvalue()


def write_guide_pdf_to_docs() -> Path:
    out_path = ROOT_DIR / "documentation" / "CyberShield_AI_Website_Guide.pdf"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(generate_platform_guide_pdf_bytes())
    return out_path
