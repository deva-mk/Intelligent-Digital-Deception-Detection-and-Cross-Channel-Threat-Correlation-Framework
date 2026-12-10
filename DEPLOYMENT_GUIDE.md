# SCAMNEX Deployment Guide

## Backend

1. Install the Python dependencies from `backend/requirements.txt`.
2. Set a long, unique `SECRET_KEY` and a durable `DATABASE_URL`.
3. Configure `CORS_ORIGINS` with the exact deployed web origin and the native origins that will be used (`https://localhost` for Capacitor and `scamnex://app` for Electron). Avoid wildcard origins in production.
4. Configure external threat-feed credentials/URLs only through backend environment settings. The frontend build must not contain secrets.
5. Keep safe URL inspection disabled. Do not enable page fetching until network isolation, DNS/IP revalidation, and redirect controls have been independently verified.
6. Back up the database and test restore procedures before production use.

The API schema is served at `/docs` when enabled. Important integration endpoints are listed in the repository README.

## Web

Build and host the static Vite output:

```powershell
cd frontend
npm install
$env:VITE_API_URL = 'https://<your-api-domain>'
npm run build
```

Serve `frontend\dist` over HTTPS and configure the backend CORS allowlist for that exact origin.

## Android

Set `VITE_API_URL` to the production HTTPS API before `npm run android:release`. Supply a protected signing configuration/key separately. Do not distribute unsigned artifacts.

## Windows

Set the same HTTPS `VITE_API_URL` before `npm run desktop:make`. The desktop client is not a backend; it requires the deployed API to be reachable and CORS to permit `scamnex://app`.

## Operational boundaries

- QR decoding/OCR run on the client; the image itself is not uploaded.
- Submitted destinations are analyzed as text and are never opened automatically.
- Live URL inspection remains disabled.
- Model evaluations are computed from supplied, validated data; they are not claims of benchmark superiority.

