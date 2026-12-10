import { test, expect } from '@playwright/test'
import { API_URL, TEST_PASSWORD, authHeaders } from './helpers.js'

test('screenshot OCR remains local and contributes persisted evidence', async ({ page, request }) => {
  const email = `ocr-${Date.now()}@example.test`
  const unauthenticated = await request.get(`${API_URL}/api/brands`)
  expect(unauthenticated.status()).toBe(401)

  await page.goto('/login')
  await page.getByRole('button', { name: 'New analyst? Create account' }).click()
  await page.getByLabel('Full name').fill('SCAMNEX OCR Analyst')
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password').fill(TEST_PASSWORD)
  await page.getByRole('button', { name: 'Create account' }).click()

  const source = await page.context().newPage()
  await source.setContent(`
    <main style="width:1000px;height:620px;padding:70px;font:42px Arial;color:#101820;background:#fff">
      <h1>PayPal account security</h1>
      <p>Your account is locked. Sign in to verify your password.</p>
      <p>Enter your password and payment card details to continue.</p>
    </main>
  `)
  const screenshot = await source.screenshot({ type: 'png' })
  await source.close()

  await page.goto('/analysis')
  await page.getByRole('button', { name: 'Website screenshot', exact: true }).click()
  await page.locator('input[type="file"]').setInputFiles({
    name: 'suspicious-site.png',
    mimeType: 'image/png',
    buffer: screenshot,
  })
  await expect(page.locator('.image-preview')).toContainText('Text extracted locally', { timeout: 60000 })
  await expect(page.locator('.result-body')).toBeVisible()
  await expect(page.locator('textarea')).toContainText('PayPal')
  await expect(page.locator('textarea')).toContainText('Brand similarity is an indicator only')
  expect(page.url()).toContain('/analysis')

  const token = await page.evaluate(() => localStorage.getItem('scamnex_token'))
  const response = await request.get(`${API_URL}/api/analyses`, {
    headers: authHeaders(token),
  })
  const rows = await response.json()
  const analysis = rows.find(row => row.evidence_records.some(item => item.type === 'screenshot'))
  expect(analysis).toBeTruthy()
  expect(analysis.evidence_records.some(item =>
    item.type === 'screenshot' &&
    item.origin === 'submission' &&
    item.source === 'User-submitted image')).toBeTruthy()
})
