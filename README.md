# ThreatLens — AI-Powered Email Threat Detection & Forensics

**ThreatLens** is an enterprise cybersecurity SOC workbench and digital forensics platform engineered for deep-dive email forensic inspection, deterministic threat scoring, MTA relay hop reconstruction, instant threat scanning, threat intelligence correlation, and cryptographic incident report generation.

---

## Architecture Overview

ThreatLens is designed with a decoupled architecture separating high-throughput forensic analysis from an interactive analyst user interface:

```
┌─────────────────────────────────────────────────────────────┐
│                 Analyst SOC Workbench (Flutter)             │
│  - Light Premium Glassmorphic Theme (#F4F6F8, Gold Accents) │
│  - Dashboard Metrics, fl_chart Visualizations & Timelines   │
│  - Deep Case Forensics, Hop Chains & Evidence Inspect Dialog│
│  - Instant Multi-Type Scanner & Threat Intel Matrix Lookup  │
└──────────────────────────────┬──────────────────────────────┘
                               │ REST / JSON (JWT Authenticated)
┌──────────────────────────────▼──────────────────────────────┐
│                  Forensic Engine (FastAPI)                   │
│  - Modular Email Parsers (RFC 822 MIME, Headers, URLs, QR)  │
│  - 8 Heuristic & Cryptographic Analyzers                     │
│  - Deterministic Threat Scoring & Dynamic Synthesis Engine  │
│  - Cryptographic Evidence Digest Generator (SHA-256)        │
└──────────────────────────────┬──────────────────────────────┘
                               │ Motor (Async Driver)
┌──────────────────────────────▼──────────────────────────────┐
│           Persistence Layer (MongoDB / In-Memory Mock)       │
│  - 8 Isolated Collections (Users, Cases, Evidence, Findings,│
│    Indicators, Threat Intel, Reports, Audit Logs)           │
│  - Zero-Config In-Memory Fallback for Testing & Offline Dev │
└─────────────────────────────────────────────────────────────┘
```

---

## Technology Stack

- **Frontend**: Flutter 3.44+ / Dart 3.12+ (Desktop Windows, Web, and Mobile responsive layout)
  - Theme: Light Premium Glassmorphism (`#F4F6F8` background, Deep Navy text `#0F172A`, Champagne/Gold accents `#B38F4D`)
  - State Management: `provider`
  - Charting & Visuals: `fl_chart`
  - Typography: `google_fonts` (Outfit / JetBrains Mono)
  - Security Tokens: `shared_preferences`
- **Backend**: Python 3.12+ with FastAPI
  - Data Validation: `pydantic` v2, `pydantic-settings`, strict RFC 5322 email validation
  - Cryptography & Auth: `python-jose` (HS256 JWT), `bcrypt`, salted HMAC-SHA256 OTP engine
  - Email Delivery: STARTTLS SMTP provider architecture with transparent dev console fallback
  - Database Driver: `motor`, `pymongo`, with `mongomock-motor` fallback
  - Testing: `pytest`, `pytest-asyncio`, `httpx`
- **Deployment & Containers**: Docker, Docker Compose, Uvicorn ASGI server

---

## Core Detection Pipeline & Analyzers

When an email (`.eml`, raw RFC 822, or header block) is ingested, ThreatLens initiates an eight-stage concurrent forensic pipeline:

1. **AuthenticationAnalyzer**:
   - Inspects SPF (`pass`, `neutral`, `softfail`, `fail`).
   - Validates DKIM cryptographic headers, canonicalization, and flags weak/deprecated keys (e.g. RSA-512).
   - Enforces DMARC policy alignment (`none`, `quarantine`, `reject`) against RFC 5322 `From` domains.
2. **HeaderAnalyzer**:
   - Reconstructs the complete Received hop chain with calculated transit delays between MTAs.
   - Flags relay inconsistencies, `Reply-To` mismatches, and envelope `Return-Path` redirections.
3. **DomainAnalyzer**:
   - Computes Levenshtein edit distance against top corporate brands (Microsoft, Google, Apple, PayPal, etc.).
   - Detects leetspeak substitutions (e.g., `micros0ft.com`) and homoglyphic IDN punycode attacks.
   - Identifies subdomain brand masquerading (e.g., `microsoft.com.auth-service.xyz`).
4. **UrlAnalyzer**:
   - Extracts URLs from HTML bodies and plaintext.
   - Flags raw IP host addresses (`http://198.51.100.44:8080/`), suspicious high-abuse TLDs (`.xyz`, `.top`), and userinfo authentication tricks.
   - Detects display-text-to-href mismatches.
5. **UrlRedirectAnalyzer**:
   - Identifies known URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`).
   - Flags open redirect parameters (`?redirect=`, `?dest=`, `?goto=`, `?url=`).
6. **AttachmentAnalyzer**:
   - Classifies attachment risk without executing binaries.
   - Identifies dangerous executable scripts (`.exe`, `.scr`, `.vbs`, `.ps1`, `.bat`).
   - Flags double extensions (e.g., `invoice.pdf.exe`) and macro-enabled Office files (`.docm`, `.xlsm`).
7. **QuishingAnalyzer (QR-Code Phishing)**:
   - Safely parses embedded images, CID inline attachments, and metadata for QR codes.
   - Decodes QR destination URLs and passes them to URL/Domain analyzers **without** making outbound web requests.
8. **ImpersonationAnalyzer**:
   - Detects executive title spoofing (CEO, CFO, Director) paired with public freemail addresses.
   - Flags Business Email Compromise (BEC) wire transfer coercion, urgent payment diversion, and secrecy pressure ("strictly confidential", "do not call").

---

## Threat Scoring Methodology

ThreatLens maintains strict mathematical independence between **Risk Score**, **Detection Confidence**, and **Classification**:

$$\text{Threat Score} = \min\left(100, \, \text{Primary Anchor} + \sum_{i=1}^{n} (\text{Impact}_i \times 0.30)\right)$$

- **Primary Anchor**: The highest single calculated impact ($\text{Base Weight} \times \text{Confidence}$) among active findings.
- **Diminishing Corroboration**: Secondary findings contribute 30% of their individual impact, preventing single duplicate anomalies from inflating scores artificially while allowing corroborating evidence to push cases into higher severity tiers.
- **5-Tier Severity Mapping**:
  - `0 – 20`: **SAFE**
  - `21 – 40`: **LOW**
  - `41 – 60`: **SUSPICIOUS**
  - `61 – 80`: **HIGH**
  - `81 – 100`: **CRITICAL**
- **Independent Detection Confidence**: Severity-weighted average of individual finding confidences, expressing certainty in the telemetry.
- **Deterministic Classification**: Categorized by root attack vector (`MALWARE`, `BEC`, `PHISHING`, `SPOOFING`, `SUSPICIOUS`, `LOW`, `SAFE`).

---

## Quick Start & Installation

### Prerequisites
- Python 3.12+
- Flutter 3.44+ (with Dart 3.12+)
- MongoDB 7.0+ (optional; engine automatically activates an in-memory mock if MongoDB is offline)

### 1. Configure and Start Backend
```powershell
cd backend
$env:PYTHONPATH="."
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
API Documentation will be live at `http://127.0.0.1:8000/docs`.

### 2. Launch Flutter SOC Workbench
```powershell
# For Web Server / Browser:
flutter run -d web-server --web-port=3000 --web-hostname=127.0.0.1
# or Desktop Windows:
flutter run -d windows
```

---

## Environment Variables

| Variable | Description | Default |
|---|---|---|
| `PROJECT_NAME` | Service banner string | `ThreatLens - AI-Powered Email Threat Detection...` |
| `API_V1_STR` | API route prefix | `/api` |
| `SECRET_KEY` | JWT signing secret key | *(change in production)* |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access token lifespan | `1440` (24 hours) |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Refresh token lifespan | `7` |
| `MONGODB_URL` | MongoDB connection URI | `mongodb://localhost:27017` |
| `MONGODB_DB_NAME` | MongoDB database identifier | `threatlens_db` |
| `CORS_ORIGINS` | Permitted cross-origin endpoints | `["http://localhost:3000", "http://127.0.0.1:3000", ...]` |
| `SMTP_HOST` | SMTP server host (leave empty for Dev Console) | `""` |
| `SMTP_PORT` | SMTP port | `587` |
| `SMTP_USERNAME` | SMTP username | `""` |
| `SMTP_PASSWORD` | SMTP password | `""` |
| `SMTP_FROM_EMAIL` | From address for OTP security codes | `security@threatlens.sec` |
| `SMTP_TLS` | Enable STARTTLS | `true` |
| `OTP_EXPIRY_SECONDS` | Lifetime of OTP security codes | `300` |
| `OTP_RESEND_COOLDOWN_SECONDS` | Minimum wait time before resend | `60` |
| `OTP_MAX_ATTEMPTS` | Maximum failed verification attempts before invalidation | `3` |

---

## Running Verification & QA Test Suites

### Backend Unit & Integration Tests (42 tests)
```powershell
$env:PYTHONPATH="backend"
python -m pytest backend\tests -v
```

### Flutter Widget & Design System Tests (20 tests)
```powershell
flutter test
```

### Static Analysis
```powershell
flutter analyze
```

---

## Docker Deployment

To launch ThreatLens with a dedicated MongoDB 7 container:
```bash
docker-compose up -d --build
```
This starts:
- MongoDB 7 on port `27017`
- ThreatLens FastAPI backend on port `8000`

---

## Security & Safety Safeguards

1. **Zero-Outbound Containment**: ThreatLens **never** performs automatic outbound HTTP requests to decoded QR URLs, IP addresses, or suspicious links. All URL and domain analyses are executed through passive, static heuristic algorithms.
2. **File & Macro Isolation**: Attachments (`.docm`, `.xlsm`, `.exe`, `.vbs`) are never executed, sandboxed, or launched. They are read strictly as passive binary streams to calculate cryptographic SHA-256 hashes and inspect MIME headers.
3. **Upload Thresholds**: Enforces a strict 25 MB maximum upload limit (`HTTP 413`) on email evidence files to protect against memory exhaustion attacks.
4. **Data Isolation**: Multi-tenant investigation scoping ensures analysts can only inspect cases associated with their authorized workspace.

---

## Known Limitations

1. **Encrypted Attachments**: Password-protected `.zip` or encrypted Office documents cannot be inspected without providing the decryption key.
2. **Live Domain WHOIS / Passive DNS**: Current Threat Intel matrix uses simulated scoring and passive heuristic rules rather than live paid commercial feeds (e.g. VirusTotal, DomainTools).
3. **Email Gateway Hooking**: ThreatLens operates as a forensic SOC workbench and analysis engine; inline MTA gateway proxying (Milter / Postfix hook) is planned for future enterprise releases.
