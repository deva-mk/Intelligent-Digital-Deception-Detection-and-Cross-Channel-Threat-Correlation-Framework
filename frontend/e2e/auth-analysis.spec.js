import { test, expect } from '@playwright/test'
import QRCode from 'qrcode'
import { API_URL, TEST_PASSWORD, authHeaders } from './helpers.js'

test('analyst registration, local QR analysis, persisted investigation and PDF download', async ({ page, request }) => {
  const email = `qr-${Date.now()}@example.test`
  const password = TEST_PASSWORD
  const destination = `https://example.org/signin?check=${Date.now()}`

  const unauthenticated = await request.get(`${API_URL}/api/analyses`)
  expect(unauthenticated.status()).toBe(401)

  await page.goto('/login')
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password').fill('incorrect-password')
  await page.getByRole('button', { name: 'Sign in securely' }).click()
  await expect(page.locator('.form-error')).toContainText('Invalid email or password')

  await page.getByRole('button', { name: 'New analyst? Create account' }).click()
  await page.getByLabel('Full name').fill('SCAMNEX QR Analyst')
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)

  await page.goto('/analysis')
  await page.getByRole('button', { name: 'QR code' }).click()
  const image = await QRCode.toBuffer(destination, {
    errorCorrectionLevel: 'H',
    margin: 4,
    width: 360,
  })
  await page.locator('input[type="file"]').setInputFiles({
    name: 'local-qr.png',
    mimeType: 'image/png',
    buffer: image,
  })

  await expect(page.locator('.image-preview')).toContainText('QR content decoded locally')
  await expect(page.locator('.result-body')).toBeVisible()
  await expect(page.locator('textarea')).toHaveValue(destination)
  expect(page.url()).toContain('/analysis')

  const token = await page.evaluate(() => localStorage.getItem('scamnex_token'))
  const listResponse = await request.get(`${API_URL}/api/analyses`, {
    headers: authHeaders(token),
  })
  expect(listResponse.ok()).toBeTruthy()
  const rows = await listResponse.json()
  const analysis = rows.find(row => row.submitted_content === destination)
  expect(analysis).toBeTruthy()
  expect(analysis.analysis_type).toBe('url')
  expect(analysis.evidence_records.some(item => item.type === 'qr_image' && item.origin === 'submission')).toBeTruthy()
  await page.goto('/history')
  await expect(page.getByText(destination)).toBeVisible()
  expect(await page.locator('.page-transition').evaluate(element =>
    getComputedStyle(element).animationName)).toBe('tab-enter')

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('link', { name: `Download report for investigation ${analysis.id}` }).click(),
  ])
  expect(download.suggestedFilename()).toBe(`scamnex-investigation-${analysis.id}.pdf`)
  const reportResponse = await request.get(`${API_URL}/api/reports/${analysis.id}.pdf`, {
    headers: authHeaders(token),
  })
  expect(reportResponse.status()).toBe(200)
  expect((await reportResponse.body()).subarray(0, 4).toString()).toBe('%PDF')
})
