# SCAMNEX App Conversion Report

## Result

The existing React/Vite web application remains the primary implementation. Android and Windows desktop wrappers have been added without replacing the browser application.

| Target | Result |
|---|---|
| Web | Production Vite build succeeds; browser preview is available at `http://127.0.0.1:5174`. |
| Android | Capacitor debug APK builds successfully at `frontend/android/app/build/outputs/apk/debug/app-debug.apk`. |
| Windows | Electron Forge packaging is configured. Local setup/ZIP generation is being verified separately; see the testing report. |

## Shared platform behavior

- Native apps use hash-based routing and the same React UI, API client, backend, and database as the web app.
- QR images are decoded locally with `jsqr`; screenshot English OCR runs locally with Tesseract.js. Images are not uploaded or automatically opened.
- PDF reports use authenticated API requests; native builds save/share the resulting file through platform plugins.
- Electron uses a restricted `scamnex://app` origin, isolated renderer, denied external navigation, and the system save dialog for downloads.
- Android permits cleartext only in the debug manifest for emulator-to-host development. Release configuration requires HTTPS.

## Limits and sign-off items

- Android APK compilation passed, but no emulator/device was attached for install-and-run verification.
- Production releases require an operator-provided HTTPS API origin. Android distribution also requires a private signing configuration/key.
- Windows local packages target the development API (`http://127.0.0.1:8001`); they are not production-connected installers.
- Live external threat-feed behavior is not covered by the isolated E2E suite; URLhaus was disabled in that test environment.
- Similarity and extracted visual text are evidence indicators, not proof of brand impersonation.

