# CyberShield AI — Cybersecurity Awareness & Threat Detection Platform

> **STOP. SCAN. VERIFY. STAY SAFE.**

CyberShield AI is a full-stack public cybersecurity awareness and multi-engine threat detection platform designed to help everyday citizens, students, senior citizens, banking customers, and small businesses evaluate suspicious links, files, messages, QR codes, phone numbers, and UPI payment requests before fraud happens.

---

## Core Capabilities

- **8 Threat Scanners + Universal Scan Center:**
  - **URL Threat Scanner:** Lexical analysis, IDN/Punycode detection, brand impersonation & Levenshtein typosquatting checks, URL shortener flagging, APK lure checks, SSRF & private-IP/DNS-rebinding protection, optional pinned-IP redirect inspection, and optional Google Safe Browsing / VirusTotal lookups.
  - **PDF Scanner:** Static magic-byte validation, `/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/EmbeddedFile` inspection, extracted URI scanning, metadata analysis, optional ClamAV & VirusTotal SHA-256 checks. Never executes PDF scripts.
  - **Image & Screenshot Scanner:** Magic-byte & anti-decompression-bomb validation, EXIF/metadata check, OpenCV QR decoding, optional local Tesseract OCR, and scam text analysis.
  - **Video Scanner:** Container validation, sampled keyframe QR detection, transcript analysis, and explicit deepfake-boundary disclosures (never falsely claims conclusive authenticity).
  - **Phone Number Checker:** `libphonenumber` regional/carrier/VoIP validation, official Bank & Police Directory cross-check, and moderated community scam reports without defaming unverified numbers.
  - **Message & Email Analyzer:** Extracts embedded URLs, UPI handles, phone numbers, free-webmail spoofing, manipulation tactics, and AI/NLP scam classification across SMS, WhatsApp, email, and Telegram.
  - **QR Code Scanner:** Safely decodes QR images and chains URL / UPI / phone payloads into the appropriate analyzers before the user ever scans with a payment app or browser.
  - **UPI Verification Assistant:** Validates VPA structure, major NPCI PSP handles, deceptive refund/support keywords, and collects vs pay risk warnings.
- **Explainable Risk Scoring Engine (0–100):** Severity-weighted, confidence-adjusted, deduplicated scoring with correlation-group diminishing returns, explicit checked vs unavailable source reporting, and uncertainty disclosures.
- **AI Response Assistant:** Context-aware follow-up Q&A grounded strictly in each scan's verified evidence in **English**, **ಕನ್ನಡ (Kannada)**, and **हिन्दी (Hindi)**.
- **Public Safety Modules:**
  - **Emergency Assistance Center** (`1930`, `112`, `cybercrime.gov.in`, CERT-In, RBI, Digital Evidence Checklist)
  - **Verified Bank & Police Directory** (searchable by bank, institution type, state, city)
  - **Cybersecurity Awareness Academy** (18 scam guides + interactive quiz)
  - **Live Scam Alerts** (attributed I4C, CERT-In, RBI Sachet, NPCI, DoT Sanchar Saathi advisories)
  - **Community Scam Reporting** (anonymous option, privacy-masked public targets, duplicate grouping, unverified labels)
  - **Scan History & PDF Reports** (search, filter, ReportLab PDF export, permanent delete wiping files)
  - **Authentication & Admin Command Dashboard** (Argon2id hashing, JWT + refresh session revocation, RBAC)

---

## Project Structure

```text
Threat Detection/
├── backend/
│   ├── alembic/
│   ├── app/
│   │   ├── ai/                    # Configurable LLM client, NLP classifier, grounded assistant
│   │   ├── api/                   # Dependencies, RBAC, auth/scan/history/safety/admin routes
│   │   ├── core/                  # Config, database, Argon2id/JWT security, SSRF hardening
│   │   ├── models/                # SQLAlchemy ORM models
│   │   ├── risk_engine/           # Deduplicated 0-100 scorer & multilingual solutions
│   │   ├── scanners/              # URL, PDF, Image, Video, Phone, Message, QR, UPI scanners
│   │   ├── schemas/               # Pydantic request/response contracts
│   │   ├── services/              # PDF reports, seed data, academy content, file quarantine
│   │   └── threat_intelligence/   # Google Safe Browsing, VirusTotal, ClamAV, Advisories
│   ├── tests/                     # Automated pytest API & security test suite
│   ├── alembic.ini
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/            # ScannerWorkspace, RiskResultPanel, ConfirmModal
│   │   ├── context/               # Auth, language (en/kn/hi), toast state
│   │   ├── i18n/                  # English, Kannada, Hindi translations
│   │   ├── layouts/               # Responsive sidebar & mobile navigation layout
│   │   ├── pages/                 # All 22 platform pages
│   │   ├── services/              # API client with token refresh & PDF blob download
│   │   ├── styles/                # Tailwind dark cybersecurity theme
│   │   ├── test/                  # Vitest + Testing Library UI tests
│   │   └── types/                 # TypeScript API definitions
│   └── package.json
├── database/schema.sql
├── deployment/                    # Dockerfiles, Nginx config, docker-compose.yml
├── documentation/                 # API integration & deployment guides
├── .env.example
├── DEVELOPMENT_PROGRESS.md
└── FINAL_QUALITY_REPORT.md
```

---

## Running Locally (Visual Studio Code & Terminal)

### 1. Open in Visual Studio Code
Open the workspace folder `Threat Detection` in VS Code (`File -> Open Folder...`).

### 2. Configure Environment
```bash
copy .env.example .env
```
Edit `.env` only if you want to add optional external API keys (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`) or switch `DATABASE_URL` to PostgreSQL. Defaults run immediately using local SQLite (`backend/cybershield.db`) and local deterministic engines.

### 3. Run the Whole Website on ONE Link (Recommended)
From the project root:
```powershell
.\start_website.ps1
```
Then open **`http://127.0.0.1:8000`** (this serves both the React website and the FastAPI backend on one single port).

### 4. Or Run Development Mode in Two Terminals
**Backend (Terminal 1):**
```powershell
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```
API docs will be available at `http://127.0.0.1:8000/docs`.

**Frontend (Terminal 2):**
```powershell
npm --prefix frontend run dev
```
Open `http://localhost:5173` in your browser. Vite automatically proxies `/api/*` requests to `http://127.0.0.1:8000`.

### 5. Run Automated Tests
```powershell
# Backend API & Security Suite
.\backend\.venv\Scripts\python.exe -m pytest backend/tests -v

# Frontend Build & Unit Tests
npm --prefix frontend run build
npm --prefix frontend test
```

---

## Known Limitations & Integration Status
- External integrations (**Google Safe Browsing**, **VirusTotal**, **Gemini/OpenAI LLM**, **ClamAV**, **Whisper STT**, **SMTP**) require user-supplied credentials/daemons in `.env`; unconfigured engines explicitly report `unavailable` or `local_deterministic_fallback`.
- **NPCI / Sponsor Bank UPI Name Lookup** requires authorized banking merchant APIs (`unavailable` without sponsor-bank credentials; users should always verify the receiver name inside their UPI app).
- **Deepfake Detection:** Automated video analysis inspects frame QR codes and transcript cues only; no automated tool can conclusively prove media authenticity.
- See [documentation/API_INTEGRATIONS.md](documentation/API_INTEGRATIONS.md) and [FINAL_QUALITY_REPORT.md](FINAL_QUALITY_REPORT.md) for full details.
