# SCAMNEX Android Build Guide

## Requirements

- Windows 10/11, Node.js 20+, and npm.
- JDK 21 (the Capacitor/Gradle toolchain requests Java 21).
- Android SDK Platform 37 and the Android build tools/platform tools.
- For runtime verification: an Android emulator or device. None was connected during this build.

## Debug APK

Start the backend on the host at port 8001. From `frontend`:

```powershell
npm install
npm run android:debug
```

The debug APK is written to:

```text
frontend\android\app\build\outputs\apk\debug\app-debug.apk
```

The emulator connects to the host backend at `http://10.0.2.2:8001`. Debug-only Android configuration allows this HTTP origin. To install on a connected device, enable USB debugging and run:

```powershell
adb install -r .\android\app\build\outputs\apk\debug\app-debug.apk
```

## Release APK/AAB

Configure a deployed HTTPS API origin before building:

```powershell
$env:VITE_API_URL = 'https://<your-api-domain>'
npm run android:release
```

Release outputs are under `android\app\build\outputs\apk\release\` and `android\app\build\outputs\bundle\release\`. They are not distributable until a private signing key and release signing configuration are supplied. Do not commit signing keys or passwords.

