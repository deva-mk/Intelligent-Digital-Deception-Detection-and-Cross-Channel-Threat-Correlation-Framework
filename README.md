# SCAMNEX

SCAMNEX is an evidence-aware cybersecurity application for URL, message, brand and cross-channel scam campaign analysis.

## Additional investigation workflows

- **QR and screenshot evidence:** Select a QR image or a suspicious-site screenshot in the Analysis workspace. QR decoding (`jsqr`) and English screenshot OCR (Tesseract.js) run locally; the image itself is not uploaded or opened. Decoded text and extracted visible text can be analyzed and stored with the existing investigation. If OCR cannot extract text, paste the visible text into the analysis box. SCAMNEX currently does not perform pixel-level logo classification; brand-name similarity and login/payment text are indicators, not proof of impersonation.
- **Organization isolation:** Each new account gets a private organization and administrator role. Existing pre-upgrade accounts and unassigned legacy incidents are migrated together into a `SCAMNEX Legacy Workspace` to preserve the former shared-workspace access; new accounts do not join it automatically. Admins can issue one-time, 24-hour invitation codes to matching email addresses; analysts in that organization share investigations and campaigns. Existing investigation history is never moved when accepting an invitation. Organization audit records are available to administrators.
- **Analyst verification:** Reviewers can record confirmed-malicious, confirmed-legitimate, or inconclusive labels, notes, and evidence. These labels are kept separate from automated model training; the application does not retrain on submissions or analyst labels.
- **Temporal monitoring:** The timeline compares recent organization-scoped URL/message feature distributions. Alerts indicate possible drift and recommend review; they are not claims of model degradation. The research evaluation API computes metrics only from supplied labeled examples and requires unique sample IDs, domain-isolated splits, and timestamps with training data preceding test data.
- **Safe URL inspection:** Live page fetching is disabled. SCAMNEX does not navigate to submitted URLs. The reserved inspection API applies static HTTPS, port, local-address, allowlist, and denylist checks, and still refuses inspection until network isolation and redirect controls have been independently verified.
- **Browser extension preparation:** `POST /api/v1/url-analysis` is an authenticated, structured URL-analysis endpoint. It analyzes the supplied URL and returns verdicts/evidence without opening the destination. It is not a browser extension.

### Relevant API endpoints

- `POST /api/v1/url-analysis` - authenticated URL intelligence response, including evidence provenance.
- `GET /api/organization/summary`, `GET /api/organization/audit` - organization metrics and admin audit history.
- `POST /api/organization/invitations` and `POST /api/organization/invitations/accept` - one-time organization enrollment.
- `PATCH /api/analyses/{id}/review` - analyst review status, verified label, notes, and evidence.
- `POST /api/brands` and `PUT /api/brands/{id}` - organization-admin managed trusted-brand references (shared platform catalog).
- `GET /api/temporal/drift` - recent feature-distribution monitoring.
- `POST /api/research/evaluations` and `GET /api/research/evaluations` - admin-only, persisted research metrics. Each evaluation records a model/version identifier and each `sample_id` must be a SHA-256 fingerprint, preventing duplicate fingerprints without sending raw message text. Comparable evaluations provide time-separated macro-F1 monitoring.
- `GET /api/safe-url-inspection/status` and `POST /api/safe-url-inspection` - inspection remains disabled.

The API schema is available at `/docs` while the backend is running.

## Prerequisites

- Windows 10/11
- Python 3.11 or newer
- Node.js 20 or newer

## Backend setup (PowerShell)

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\backend
py -3.11 -m venv venv311
.\venv311\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

API documentation: http://127.0.0.1:8000/docs

## Frontend setup (second PowerShell window)

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\frontend
npm install
npm run dev
```

Open: http://localhost:5173

## Test the API

```powershell
curl.exe http://127.0.0.1:8000/api/health
```

Run the backend security, evaluation, and drift tests:

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\backend
.\venv311\Scripts\python.exe -m unittest discover -s tests -v
```

Run browser/API end-to-end flows (the suite starts an isolated SQLite backend and Vite frontend):

```powershell
cd C:\Users\admin\OneDrive\Desktop\MY_PROJECTS\SCAMNEX\frontend
npx playwright install --with-deps chromium
npm run test:e2e
```

Register through the UI, or:

```powershell
$body = @{name='Analyst'; email='analyst@local.test'; password='TestPass123'} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/auth/register -ContentType 'application/json' -Body $body
```

## Data and model behavior

- SQLite is the default database.
- Dashboard counts and campaigns come from stored analyses.
- The TF-IDF/Logistic Regression baseline trains only when `datasets/message_seed.csv` contains enough rows.
- If the model is unavailable, the API explicitly reports that it is not configured.
- Threat-feed matches are real connector responses only. No results are fabricated.
- Submitted URLs are not opened or executed.
- Browser-side image analysis does not upload image bytes. QR decoding uses the bundled `jsqr` library; English screenshot OCR uses Tesseract.js locally and downloads its OCR worker/model on first use. Neither image nor OCR text is sent to the OCR provider. Brand-name matches are indicators only; logos are not pixel-classified.
- Organization-owned analyses, campaigns, dashboard data, reports, graph, and timeline queries are scoped to the signed-in user's organization. New organizations start private.
- Model evaluation is experimental reporting only. Reported values are computed from the submitted test examples; no benchmark or superiority claim is made by default.

## Android application

The existing React/Vite frontend is wrapped with Capacitor; the Android project is in `frontend/android`.

1. Install Android Studio and Android SDK Platform 37/Build Tools as needed. JDK 21 and an Android SDK are required by the current Capacitor/Gradle toolchain.
2. Start the backend on the host at port 8001 for emulator debug builds.
3. From `frontend`, run:

```powershell
npm install
npm run android:debug
```

The debug build uses `http://10.0.2.2:8001`, enables cleartext traffic only in the debug manifest, and outputs `frontend\android\app\build\outputs\apk\debug\app-debug.apk`. To open the Android Studio project, use `npm run android:open`.

Release builds require the deployed API's HTTPS URL; no production endpoint is hardcoded:

```powershell
$env:VITE_API_URL = 'https://<your-api-domain>'
npm run android:release
```

This builds the release APK and AAB under `frontend\android\app\build\outputs\apk\release\` and `frontend\android\app\build\outputs\bundle\release\`. They are unsigned until a release signing configuration and key are supplied. Do not distribute unsigned release packages.

## Windows desktop application

Electron loads the built frontend through a restricted `scamnex://app` protocol, with context isolation, sandboxing, Node integration disabled, external navigation denied, and PDF downloads saved via the system dialog.

For local development/testing against a backend on port 8001:

```powershell
npm run desktop:start
npm run desktop:make:local
```

For a distributable installer, configure the production API URL first:

```powershell
$env:VITE_API_URL = 'https://<your-api-domain>'
npm run desktop:make
```

Electron Forge writes the Windows setup executable and ZIP package under `frontend\out\make\`. `npm run desktop:package` creates the unpackaged Windows application directory instead. The backend remains a separately deployed service.

## Mobile/desktop deployment configuration

- Set `VITE_API_URL` at build time to the backend HTTPS origin. It is an endpoint, not a secret; do not put credentials or API keys in frontend variables.
- Configure backend `CORS_ORIGINS` to include the web frontend origin plus `https://localhost` (Capacitor Android) and `scamnex://app` (Electron). Keep production web origins explicit.
- Production Android uses HTTPS only. HTTP is allowed solely in the debug Android manifest for the emulator's host bridge.
- QR decoding and screenshot OCR execute on-device/in the desktop renderer. The English OCR worker/model is fetched and cached by Tesseract.js on first use; the image itself is not uploaded.
- A production API URL, Android signing key, and signing configuration have not been supplied, so production-signed mobile artifacts cannot be produced from this workspace yet.
