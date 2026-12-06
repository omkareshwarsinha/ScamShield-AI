# ScamShield AI — Digital Scam Intelligence Platform

ScamShield AI is a multi-layer scam detection platform that analyzes suspicious URLs, messages, emails, offers/ads, and screenshots. It combines deterministic rule-based detection, URL/domain intelligence, configurable threat-reputation lookups, and an explainable risk-scoring engine.

> **Safety note:** ScamShield provides risk signals and evidence. A "no known threat match" or low score does **not** guarantee something is safe. Never share passwords, OTPs, or payment credentials based on any automated result.

## What it does

- **URL intelligence:** structure validation, suspicious TLD/keyword checks, IP-host/punycode/deceptive-URL detection, lookalike-brand heuristics, redirect-parameter inspection, safe redirect probing (server), and reputation lookups.
- **Message intelligence:** urgency/threat/impersonation/credential/payment/prize pattern detection with highlighted evidence.
- **Email intelligence:** sender/domain mismatch checks, lookalike sender domain detection, body/link analysis, attachment-name risk flags (metadata only; files are never executed).
- **Offer/ad intelligence:** unrealistic claims, upfront-fee patterns, guaranteed-return scams, hard-to-reverse payment requests.
- **Screenshot intelligence:** in-browser OCR (Tesseract.js) extracts text for review, then runs the same analysis pipeline.
- **Explainable scoring:** transparent 0–100 risk score with severity-weighted findings, confidence, evidence, and recommended actions.
- **History & reporting:** persistent analysis history (SQLite on backend, browser storage in local mode), search/filter, report detail view, delete/clear.

## Architecture

```
INPUT
  ↓
Input Validation & Sanitization
  ↓
Content Extraction / OCR (screenshots)
  ↓
Rule-Based Detection
  ↓
URL & Domain Intelligence
  ↓
Threat Reputation Lookup (URLhaus + optional GSB/VirusTotal)
  ↓
Evidence Correlation
  ↓
Risk Scoring Engine
  ↓
Explainability Engine
  ↓
Final Security Report
```

## Project structure

```text
scamshield-ai/
  client/   # Vite + React + TypeScript frontend (GitHub Pages deployable)
  server/   # Node/Express API + SQLite (node:sqlite) + analysis engine
```

## Run locally (full stack)

Requires Node.js 22+ (uses built-in `node:sqlite`).

```bash
# 1) Backend
cd server
npm install
cp .env.example .env   # optional: add API keys
npm start              # http://localhost:8787

# 2) Frontend (dev)
cd ../client
npm install
npm run dev            # http://localhost:5173 (proxies /api to backend)
```

## Build frontend

```bash
cd client
npm install
npm run build
```

## Threat intelligence configuration

Configure in `server/.env`:

- `GOOGLE_SAFE_BROWSING_API_KEY` — Google Safe Browsing v4
- `VIRUSTOTAL_API_KEY` — VirusTotal v3

**URLhaus** is queried by the backend without an API key. If a source is not configured or a lookup fails, the UI reports it honestly (no simulated matches).

## Security controls

- Input validation/sanitization on API.
- Helmet + CORS + basic rate limiting.
- No API keys in frontend code.
- No password/OTP/payment credential storage.
- Screenshot OCR runs in-browser; uploaded files are not executed.
- Safe redirect probing with DNS/private-IP checks to reduce SSRF risk.
- Request timeouts and body size limits.

## Tests

```bash
cd server
npm test
```

## Deploy (GitHub Pages)

The frontend is static and deployable to GitHub Pages. In static mode it uses the real client-side rule engine and browser-local history; live threat-intel lookups require the backend.

## License

MIT (add your preferred license).
