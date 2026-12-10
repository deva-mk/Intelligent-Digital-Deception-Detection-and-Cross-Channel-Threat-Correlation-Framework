# SCAMNEX Windows Desktop Build Guide

The Electron wrapper hosts the shared frontend through `scamnex://app`. Its renderer is sandboxed, has no Node integration, and cannot navigate to external URLs.

## Local development

Start the backend at `http://127.0.0.1:8001`, then from `frontend`:

```powershell
npm install
npm run desktop:start
```

## Local Windows package

```powershell
npm run desktop:make:local
```

The app and generated setup/ZIP files are written under `frontend\out\`. Local packages use the development API URL and are intended only for local testing.

## Production package

Use the deployed HTTPS API origin; no API URL is hardcoded:

```powershell
$env:VITE_API_URL = 'https://<your-api-domain>'
npm run desktop:make
```

Configure backend CORS to include `scamnex://app` and the deployed web origin. The API remains a separately deployed service.

