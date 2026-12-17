# External API & Engine Configuration Guide

CyberShield AI never fabricates external intelligence or pretends an unconfigured API is operational. Every integration explicitly reports its runtime status at `GET /api/v1/scans/integrations` and inside every scan's `engines` array.

## 1. Configurable AI Classification & Assistant
Set `AI_PROVIDER` in `.env` (never in frontend files):

- `AI_PROVIDER=gemini`
  - `GEMINI_API_KEY=<your-google-ai-studio-key>`
  - `GEMINI_MODEL=gemini-2.5-flash`
- `AI_PROVIDER=openai`
  - `OPENAI_API_KEY=<your-openai-key>`
  - `OPENAI_MODEL=gpt-4o-mini`
- `AI_PROVIDER=openai_compatible`
  - `OPENAI_API_KEY=<your-key>`
  - `AI_API_BASE_URL=https://your-gateway/v1`
  - `OPENAI_MODEL=<model-id>`
- `AI_PROVIDER=none` (default): Uses deterministic rule-based linguistic & manipulation classifier locally.

## 2. Google Safe Browsing API v4
- Create an API key in Google Cloud Console with **Safe Browsing API** enabled.
- Set `GOOGLE_SAFE_BROWSING_API_KEY=<key>` in `.env`.
- Only queried when the user opts in (`allow_external_lookup=true`).

## 3. VirusTotal API v3
- Obtain a VirusTotal v3 API key.
- Set `VIRUSTOTAL_API_KEY=<key>` in `.env`.
- Used strictly for URL reputation and **SHA-256 file hash** lookups. **Private uploaded user files are NEVER uploaded to VirusTotal.**

## 4. ClamAV Antivirus Daemon
- Run `clamd` locally or enable the `antivirus` Docker Compose profile:
  - `docker compose --profile antivirus up -d`
- Set `CLAMAV_ENABLED=true`, `CLAMAV_HOST=clamav` (or `127.0.0.1`), `CLAMAV_PORT=3310`.

## 5. Tesseract OCR & Speech-to-Text
- **OCR**: Install Tesseract OCR (`tesseract` on PATH) or set `TESSERACT_CMD=C:\Program Files\Tesseract-OCR\tesseract.exe`.
- **Video Speech-to-Text**: Set `WHISPER_API_ENABLED=true` and `OPENAI_API_KEY=<key>`, or paste spoken transcript notes manually.

## 6. SMTP Verification & Password Reset Mailer
- Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`.
- In `development`/`test` environments when SMTP is unconfigured, verification/reset tokens are returned in `verification_token_preview` / `reset_token_preview`. In `production`, previews are suppressed.
