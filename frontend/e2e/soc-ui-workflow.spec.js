import { test, expect } from '@playwright/test'
import { TEST_PASSWORD } from './helpers.js'

test('SOC dark UI: dashboard telemetry, explainable risk analysis, correlation, graph, search, and review modal', async ({ page }) => {
  const email = `soc-ui-${Date.now()}@example.test`
  const consoleErrors = []
  page.on('console', msg => {
    if (msg.type() === 'error') consoleErrors.push(msg.text())
  })
  page.on('pageerror', err => consoleErrors.push(err.message))

  await page.goto('/login')
  await page.getByRole('button', { name: 'New analyst? Create account' }).click()
  await page.getByLabel('Full name').fill('SOC UI Analyst')
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password').fill(TEST_PASSWORD)
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)

  // Verify SmartPlate-inspired Crisp Light theme (#F6F7FB -> rgb(246, 247, 251)) is active
  const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  expect(bg).toBe('rgb(246, 247, 251)')

  // Verify Obsidian Dark mode toggle (#0D1016 -> rgb(13, 16, 22)) and switch back
  await page.getByLabel('Switch to Obsidian Dark mode').click()
  const darkBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  expect(darkBg).toBe('rgb(13, 16, 22)')
  await page.getByLabel('Switch to Crisp Light mode').click()

  // Submit Tamil-English + Brand lookalike phishing submission
  await page.goto('/analysis')
  await page.locator('textarea').fill(
    'Ungal PayPal account suspend aagum! Udane OTP share pannunga at http://paypa1-alert.tk/verify'
  )
  await page.getByRole('button', { name: 'Run analysis' }).click()
  await expect(page.locator('.result-body')).toBeVisible()
  await expect(page.locator('.killchain-bar')).toBeVisible()
  await expect(page.locator('.risk-meter-wrap')).toContainText('/100')
  await expect(page.locator('.result-body')).toContainText('Threat probability')
  await expect(page.locator('.result-body')).toContainText('Evidence confidence')
  await expect(page.locator('.result-body')).toContainText('tamil-english code-mixed (transliterated)')
  await expect(page.locator('.indicator-list')).toBeVisible()
  // Verify defanged IOC copy morph
  const defangBtn = page.locator('.defang-copy-btn').first()
  await defangBtn.click()
  await expect(defangBtn).toHaveClass(/copied/)

  // Submit second cross-channel URL sharing the lookalike domain to form a campaign
  await page.goto('/url-intelligence')
  await page.locator('textarea').fill('http://paypa1-alert.tk/login')
  await page.getByRole('button', { name: 'Run analysis' }).click()
  await expect(page.locator('.campaign-note')).toContainText('CAMPAIGN-0001')

  // Verify Dashboard reflects persisted counts and charts
  await page.goto('/dashboard')
  await expect(page.locator('.metric-grid')).toContainText('Total analyses')
  await expect(page.locator('.metric-grid')).toContainText('Threats detected')
  await expect(page.locator('.metric-grid')).toContainText('Safe submissions')
  await expect(page.locator('.metric-grid')).toContainText('Critical incidents')
  await expect(page.locator('.feed-status-body')).toContainText('URLhaus')

  // Verify Unified Campaign View modal
  await page.goto('/campaigns')
  await expect(page.locator('.campaign-card')).toContainText('CAMPAIGN-0001')
  await page.getByRole('button', { name: 'Inspect unified incident view' }).first().click()
  await expect(page.locator('.modal-card')).toContainText('Correlated cross-channel incidents (2)')
  await page.locator('.modal-head .icon-btn').click()

  // Verify Interactive Relationship Graph filters & controls
  await page.goto('/graph')
  await expect(page.locator('.cytoscape canvas').first()).toBeVisible()
  await page.getByLabel('Filter by node type').selectOption('Brand')
  await page.getByLabel('Filter by node type').selectOption('ALL')

  // Verify Global Search & Notifications popover
  await page.getByLabel('Security alerts').click()
  await expect(page.locator('.notify-popover')).toBeVisible()
  await page.getByLabel('Global indicator search').fill('paypa1-alert.tk')
  await page.getByLabel('Global indicator search').press('Enter')
  await expect(page).toHaveURL(/\/history\?q=paypa1-alert\.tk/)
  await expect(page.locator('tbody tr')).toHaveCount(2)

  // Verify Analyst Review modal (no browser prompt)
  await page.goto('/review')
  await page.getByRole('button', { name: 'Review & Label' }).first().click()
  await expect(page.locator('.modal-card')).toBeVisible()
  await page.locator('.modal-label textarea').fill('Confirmed lookalike PayPal credential lure.')
  await page.getByRole('button', { name: 'Confirm malicious' }).click()
  await expect(page.locator('.modal-card')).toHaveCount(0)

  expect(consoleErrors).toEqual([])
})
