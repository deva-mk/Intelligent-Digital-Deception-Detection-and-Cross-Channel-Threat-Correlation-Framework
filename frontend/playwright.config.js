import { defineConfig } from '@playwright/test'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const frontendDirectory = process.cwd()
const backendDirectory = resolve(frontendDirectory, '..', 'backend')
const python = resolve(backendDirectory, 'venv311', 'Scripts', 'python.exe')
const database = join(tmpdir(), 'scamnex-playwright.sqlite')
const apiUrl = 'http://127.0.0.1:8002'
const appUrl = 'http://127.0.0.1:5175'

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  timeout: 90000,
  reporter: [['list'], ['html', { outputFolder: 'playwright-report', open: 'never' }]],
  use: {
    baseURL: appUrl,
    acceptDownloads: true,
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
  },
  webServer: [
    {
      command: `"${python}" -m uvicorn app.main:app --host 127.0.0.1 --port 8002`,
      cwd: backendDirectory,
      url: `${apiUrl}/api/health`,
      timeout: 60000,
      reuseExistingServer: false,
      env: {
        DATABASE_URL: `sqlite:///${database.replaceAll('\\', '/')}`,
        SECRET_KEY: 'scamnex-local-e2e-only-secret',
        CORS_ORIGINS: `${appUrl},https://localhost,scamnex://app`,
        URLHAUS_API_URL: '',
        URL_INSPECTION_ALLOWLIST: 'example.org',
      },
    },
    {
      command: 'npm run dev -- --host 127.0.0.1 --port 5175 --strictPort --bypass-lock',
      cwd: frontendDirectory,
      url: appUrl,
      timeout: 60000,
      reuseExistingServer: false,
      env: { VITE_API_URL: apiUrl },
    },
  ],
})
