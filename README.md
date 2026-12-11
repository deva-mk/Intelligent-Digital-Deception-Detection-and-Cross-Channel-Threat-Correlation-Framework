# SCAMNEX — Intelligent Digital Deception Detection and Cross-Channel Threat Correlation Framework

An AI-powered cybersecurity platform that detects phishing URLs, fraudulent messages, and brand impersonation while correlating cross-channel threats to identify potential scam campaigns through explainable AI and threat intelligence.

## Architecture Overview

```mermaid
flowchart LR
  UI["React + Vite SOC UI\n(Web / Electron / Capacitor Android)"] -->|HTTPS REST + JWT| API["FastAPI Backend\n(Auth, RBAC, Rate Limit, Security Headers)"]
  API --> URL["URL Intelligence\n(Lexical + IDN + Entropy + Char-TFIDF LR)"]
  API --> MSG["Message & Tamil-English NLP\n(Word+Char TF-IDF LR + Tanglish Lexicon)"]
  API --> BRAND["Brand Impersonation\n(Homoglyph + Typosquatting + Subdomain Spoof)"]
  API --> TI["Threat Intelligence\n(URLhaus + PhishTank + TTL Cache)"]
  URL & MSG & BRAND & TI --> RISK["Explainable Risk Engine\n(0-100 Score, Threat Prob vs Confidence)"]
  RISK --> CORR["Cross-Channel Correlation\n(NetworkX Graph: Domains, URLs, IPs, Brands)"]
  RISK --> PDF["ReportLab PDF Evidence Generator"]
  CORR --> DB[("SQLite / SQLAlchemy ORM")]
  API --> DB
```

## Core Capabilities

- **URL Intelligence (`backend/app/services/analysis_engine.py`, `backend/app/ml/url_model.py`):** Safe static URL normalization, Punycode/IDN homograph detection, bare/obfuscated IP detection, Shannon entropy, risky TLD checks, shortener detection, character n-gram TF-IDF + Logistic Regression classification, and external feed cross-referencing. Submitted URLs are never visited or executed.
- **Phishing & Tamil-English Code-Mixed Detection (`backend/app/ml/text_model.py`):** Supports English, Tamil Unicode (`\u0b80-\u0bff`), Tamil-English code-mixed, and transliterated Tamil (Tanglish) messages while preserving original message text. Combines social-engineering pattern indicators (urgency, OTP/PIN/CVV solicitation, payment/reward lures, authority impersonation) with a `FeatureUnion` (word + character n-gram TF-IDF) + Logistic Regression model trained on `datasets/message_seed.csv`.
- **Brand Impersonation Detection:** Detects lookalike domains, leetspeak/Cyrillic homoglyphs (`0->o`, `1->l/i`, `3->e`), subdomain spoofing (e.g., `paypal.com.evil.tk`), and mismatched links against configurable trusted brand references (`GET/POST/PUT /api/brands`).
- **Cross-Channel Threat Correlation (`backend/app/services/correlation.py`):** Connects incidents across URLs, SMS, emails, domains, IP addresses, phones, and impersonated brands using documented shared IOCs and `SequenceMatcher` text similarity (`>= 0.76`). Visualized interactively in Cytoscape.js with node filtering, search, zoom/pan, and unified campaign inspection.
- **Explainable Risk Scoring:** Separates numeric `risk_score` (`0-100`, Low/Medium/High/Critical), `threat_probability` (likelihood of deception), and `model_confidence` (evidence completeness across ML, feeds, and modules), with structured `contributing_indicators` and explicit `uncertainty` notes.
- **Threat Intelligence Connectors (`backend/app/services/feed_connector.py`):** Live URLhaus and optional API-keyed PhishTank connectors with JSON schema validation, 5s timeouts, HTTP 429 rate-limit handling, and 15-minute TTL caching. Unavailable or unconfigured feeds are reported transparently.
- **PDF Evidence Reports (`backend/app/services/report.py`):** Downloadable XML-safe PDF investigation reports with Incident ID, timestamp, risk score, threat probability vs confidence, contributing indicators, provenance table, threat-feed status, cross-channel relationships, analyst reviews, and response recommendations.
- **Local Image Evidence:** Client-side QR decoding (`jsqr`) and English screenshot OCR (`tesseract.js`) execute locally without uploading image bytes.
- **Multi-Tenant Organization Isolation & Governance:** Organization-scoped investigations, 24-hour single-use analyst invitations, audit logs, human-in-the-loop analyst verification (`PATCH /api/analyses/{id}/review`), 7-day drift monitoring, and time-separated research model evaluation (`POST /api/research/evaluations`).

## Prerequisites

- Windows 10/11 (or Linux/macOS for web/backend)
- Python 3.11+
- Node.js 20+ and npm
- For Electron installers: Windows build environment
- For Android APK builds: Android Studio / Android SDK Platform 37 and **JDK 21**

## Environment Configuration

Copy `backend/.env.example` to `backend/.env`:

```env
DATABASE_URL=sqlite:///./scamnex.db
SECRET_KEY=replace-with-a-long-random-secret
ACCESS_TOKEN_EXPIRE_MINUTES=60
CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173,http://127.0.0.1:5174,https://localhost,scamnex://app
URLHAUS_API_URL=https://urlhaus-api.abuse.ch/v1
# Optional keys:
# URLHAUS_AUTH_KEY=
# PHISHTANK_API_KEY=
# SCAMNEX_ENV=development
```

Frontend build-time variable (optional for local default `http://127.0.0.1:8000`):

```env
VITE_API_URL=http://127.0.0.1:8000
```

## Local Setup & Execution (PowerShell)

### 1. Backend API

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\backend
py -3.11 -m venv venv311
.\venv311\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Health check: `http://127.0.0.1:8000/api/health`
- Interactive Swagger/OpenAPI docs: `http://127.0.0.1:8000/docs`

### 2. Frontend Web App (Second PowerShell Window)

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\frontend
npm install
npm run dev
```

- Web UI: `http://localhost:5173`

## Key API Endpoints

- `POST /api/auth/register`, `POST /api/auth/login` — organization workspace registration & JWT authentication
- `POST /api/analyze`, `POST /api/v1/url-analysis` — threat analysis with explainable risk scoring & correlation
- `GET /api/dashboard`, `GET /api/notifications` — SOC telemetry, trends, feed status, and alerts
- `GET /api/analyses`, `GET /api/analyses/{id}`, `PATCH /api/analyses/{id}/review` — search, inspect, and review incidents
- `GET /api/campaigns`, `GET /api/campaigns/{id}`, `GET /api/graph`, `GET /api/timeline` — cross-channel correlation & temporal drift
- `GET /api/reports/{id}.pdf` — downloadable PDF evidence report
- `GET /api/brands`, `POST /api/brands`, `PUT /api/brands/{id}` — trusted brand reference management
- `GET /api/ml/status`, `GET /api/temporal/drift`, `POST/GET /api/research/evaluations` — ML baseline status and evaluation
- `GET /api/settings`, `GET /api/safe-url-inspection/status`, `POST /api/safe-url-inspection` — runtime config & safe inspection gate

## Testing

### Backend Unit & Integration Tests

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\backend
.\venv311\Scripts\python.exe -m unittest discover -s tests -v
```

### Frontend Production Build & Playwright E2E Suite

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\frontend
npm run build
npm run test:e2e
```

## Platform Builds

### Electron Desktop (Windows)

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\frontend
npm run desktop:package:local   # Local package in frontend/out/
# Production:
$env:VITE_API_URL = 'https://<your-api-domain>'
npm run desktop:make
```

### Capacitor Android

Requires Android SDK Platform 37 and **JDK 21**:

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\frontend
npm run android:sync
npm run android:debug
```

## Public Web Deployment (Vercel + Render)

Configuration files are included in the repository:
- `frontend/vercel.json` — Vite SPA rewrite rules for Vercel
- `render.yaml` & `Dockerfile` — FastAPI backend deployment for Render or container platforms

See [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md) for exact environment variable and deployment steps.

## Known Limitations & Future Enhancements

- **Safe URL Inspection:** Live remote page fetching remains intentionally disabled (`503`) until sandboxed network isolation and DNS-rebinding protections are provisioned.
- **Domain Age / TLS Handshake:** Passive WHOIS/RDAP and live TLS certificate handshakes are not queried offline so submitted suspicious URLs are never contacted.
- **Seed ML Dataset Size:** Bundled baseline models train on `datasets/message_seed.csv` (70 rows) and `datasets/url_seed.csv` (40 rows); larger organization-approved datasets can be evaluated via `/research`.
- **Android Toolchain:** Capacitor `android:debug` Gradle compilation requires JDK 21 on the build host.
