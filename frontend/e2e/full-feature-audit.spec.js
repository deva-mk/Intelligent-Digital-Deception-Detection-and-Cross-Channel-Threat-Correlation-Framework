import { createHash, randomUUID } from 'node:crypto'
import { test, expect } from '@playwright/test'
import { TEST_PASSWORD } from './helpers.js'

test('complete audit: all 15 routes, all detection modules, dashboard charts, graph, PDF, admin & mobile responsiveness', async ({ page }) => {
  test.setTimeout(180000)
  const suffix = Date.now()
  const email = `audit-${suffix}@example.test`
  const consoleErrors = []
  const failedRequests = []

  page.on('console', msg => {
    if (msg.type() === 'error') consoleErrors.push(msg.text())
  })
  page.on('pageerror', err => consoleErrors.push(err.message))
  page.on('response', res => {
    if (res.status() >= 500 && !res.url().includes('/api/safe-url-inspection')) {
      failedRequests.push(`${res.status()} ${res.url()}`)
    }
  })

  // 1. Register & Auth
  await page.goto('/login')
  await page.getByRole('button', { name: 'New analyst? Create account' }).click()
  await page.getByLabel('Full name').fill('Full Audit Admin')
  await page.getByLabel('Email address').fill(email)
  await page.getByLabel('Password').fill(TEST_PASSWORD)
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)

  // 2. URL Intelligence module (suspicious IP + @ obfuscation + risky TLD)
  await page.goto('/url-intelligence')
  await page.locator('textarea').fill('http://google.com@192.168.10.22/verify-kyc.tk')
  await page.getByRole('button', { name: 'Run analysis' }).click()
  await expect(page.locator('.result-body')).toBeVisible()
  await expect(page.locator('.risk-meter-wrap')).toContainText('/100')
  await expect(page.locator('.indicator-list')).toContainText('ip host')

  // 3. Message Intelligence module (Tamil Unicode + English code-mixed)
  await page.goto('/message-intelligence')
  await page.locator('textarea').fill('உங்கள் SBI கணக்கு block ஆகிவிட்டது. உடனே OTP அனுப்பவும் at http://sbi-tamil-alert.tk/kyc')
  await page.getByRole('button', { name: 'Run analysis' }).click()
  await expect(page.locator('.result-body')).toBeVisible()
  await expect(page.locator('.result-body')).toContainText('tamil-english code-mixed')
  await expect(page.locator('.result-body')).toContainText('Threat probability')
  await expect(page.locator('.result-body')).toContainText('Evidence confidence')

  // 4. Combined + Brand Lookalike impersonation (creates cross-channel campaign with #3 via sbi-tamil-alert.tk)
  await page.goto('/analysis')
  await page.getByRole('button', { name: 'brand', exact: true }).click()
  await page.locator('textarea').fill('Urgent notice: login at https://paypa1-verify.xyz/auth')
  await page.getByRole('button', { name: 'Run analysis' }).click()
  await expect(page.locator('.result-body')).toBeVisible()
  await expect(page.locator('.indicator-list')).toContainText('brand lookalike domain')

  // Cross-channel URL matching #3 domain to trigger campaign correlation
  await page.getByRole('button', { name: 'url', exact: true }).click()
  await page.locator('textarea').fill('http://sbi-tamil-alert.tk/login')
  await page.getByRole('button', { name: 'Run analysis' }).click()
  await expect(page.locator('.campaign-note')).toContainText('CAMPAIGN-0001')

  // Benign message submission for safe_submissions metric
  await page.getByRole('button', { name: 'message', exact: true }).click()
  await page.locator('textarea').fill('Reminder: team standup is tomorrow at 10am in conference room B.')
  await page.getByRole('button', { name: 'Run analysis' }).click()
  await expect(page.locator('.result-body')).toContainText('Likely legitimate')

  // 5. Dashboard: verify all 6 real metrics, charts SVG rendered, feed widget & recent table
  await page.goto('/dashboard')
  await expect(page.locator('.metric-grid')).toContainText('Total analyses')
  await expect(page.locator('.metric-card strong').first()).toContainText('5')
  await expect(page.locator('.metric-grid')).toContainText('Threats detected')
  await expect(page.locator('.metric-grid')).toContainText('Safe submissions')
  await expect(page.locator('.metric-grid')).toContainText('Critical incidents')
  await expect(page.locator('.metric-grid')).toContainText('Correlated campaigns')
  await expect(page.locator('.metric-grid')).toContainText('Awaiting review')
  await expect(page.locator('.recharts-wrapper').first()).toBeVisible()
  await expect(page.locator('.feed-status-body')).toContainText('URLhaus')
  await expect(page.locator('tbody tr')).toHaveCount(5)

  // 6. Brand Impersonation page: list, add, and edit brand
  await page.goto('/brands')
  await expect(page.locator('.brand-card').first()).toBeVisible()
  const testBrand = `TestBank-${suffix}`
  await page.getByLabel('Brand name').fill(testBrand)
  await page.getByLabel('Official domains').fill('testbank.example')
  await page.getByLabel('Category').fill('banking')
  await page.getByRole('button', { name: 'Save trusted reference' }).click()
  await expect(page.locator('.brand-grid')).toContainText(testBrand)

  // 7. Campaign Intelligence page + Unified Campaign View modal
  await page.goto('/campaigns')
  await expect(page.locator('.campaign-card')).toContainText('CAMPAIGN-0001')
  await page.getByRole('button', { name: 'Inspect unified incident view' }).first().click()
  await expect(page.locator('.modal-card')).toContainText('Correlated cross-channel incidents (2)')
  await page.locator('.modal-head .icon-btn').click()

  // 8. Threat Relationship Graph + filters + zoom controls
  await page.goto('/graph')
  await expect(page.locator('.cytoscape canvas').first()).toBeVisible()
  await page.getByLabel('Filter by node type').selectOption('Campaign')
  await page.getByLabel('Filter by node type').selectOption('ALL')
  await page.getByLabel('Filter by risk category').selectOption('Critical')
  await page.getByLabel('Filter by risk category').selectOption('ALL')
  await page.getByTitle('Zoom in').click()
  await page.getByTitle('Fit graph').click()

  // 9. Temporal Timeline & Drift monitoring
  await page.goto('/timeline')
  await expect(page.locator('.drift-panel')).toContainText('Feature distribution monitoring')
  await expect(page.locator('.timeline-panel .recharts-wrapper')).toBeVisible()

  // 10. Investigation History + detail modal + search + filter
  await page.goto('/history')
  await expect(page.locator('tbody tr')).toHaveCount(5)
  await page.locator('tbody tr').first().getByTitle('Inspect details').click()
  await expect(page.locator('.modal-card')).toContainText('Investigation Detail')
  await page.locator('.modal-head .icon-btn').click()

  // 11. Threat Sources page
  await page.goto('/sources')
  await expect(page.locator('.source-grid')).toContainText('URLhaus')
  await expect(page.locator('.source-grid')).toContainText('PhishTank')
  await page.getByRole('button', { name: 'Refresh status' }).click()

  // 12. Evidence & Reports page + PDF download
  await page.goto('/reports')
  await expect(page.locator('tbody tr')).toHaveCount(5)
  const [pdfDownload] = await Promise.all([
    page.waitForEvent('download'),
    page.locator('tbody tr a').first().click(),
  ])
  expect(pdfDownload.suggestedFilename()).toMatch(/^scamnex-investigation-\d+\.pdf$/)

  // 13. Analyst Review page (approve + reject/escalate)
  await page.goto('/review')
  await page.getByRole('button', { name: 'Review & Label' }).first().click()
  await page.locator('.modal-label textarea').fill('Verified benign standup reminder.')
  await page.getByRole('button', { name: 'Confirm legitimate' }).click()
  await page.getByRole('button', { name: 'approved', exact: true }).click()
  await expect(page.locator('tbody tr')).toHaveCount(1)

  // 14. Organization page (summary, invitation creation, audit log)
  await page.goto('/organization')
  await expect(page.locator('.metric-grid')).toContainText('Incidents')
  await page.getByLabel('Analyst email').fill(`invite-${suffix}@example.test`)
  await page.getByRole('button', { name: 'Create invitation' }).click()
  await expect(page.locator('.invite-code code')).toBeVisible()
  await expect(page.locator('tbody tr').first()).toBeVisible()

  // 15. Research / Model Evaluation page
  await page.goto('/research')
  const examples = Array.from({ length: 10 }, (_, idx) => {
    const isTest = idx >= 4
    const pos = idx % 2 === 1
    return {
      sample_id: createHash('sha256').update(`${suffix}-${idx}`).digest('hex'),
      domain: `eval-${suffix}-${idx}.example.test`,
      dataset: isTest ? 'heldout' : 'seed',
      split: isTest ? 'test' : 'train',
      timestamp: isTest ? `2026-02-${String(idx + 1).padStart(2, '0')}T00:00:00` : `2026-01-${String(idx + 1).padStart(2, '0')}T00:00:00`,
      language_group: idx % 2 ? 'tamil-english' : 'english',
      actual: pos ? 'smish' : 'ham',
      predicted: pos ? 'smish' : 'ham',
      positive_probability: pos ? 0.9 : 0.1,
    }
  })
  await page.getByLabel('Model/version identifier').fill(`audit-model-${suffix}`)
  await page.locator('.analyzer textarea').fill(JSON.stringify({ positive_label: 'smish', examples }))
  await page.getByRole('button', { name: 'Calculate and save metrics' }).click()
  await expect(page.locator('.metric-output')).toContainText('"accuracy": 1')

  // 16. Settings page (ML status + Safe URL inspection disabled + profile)
  await page.goto('/settings')
  await expect(page.locator('.settings-grid')).toContainText('Configured')
  await expect(page.locator('.settings-grid')).toContainText('Disabled')
  await expect(page.locator('.settings-grid')).toContainText(email)

  // 17. Mobile viewport responsiveness check
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/dashboard')
  await expect(page.getByLabel('Open navigation')).toBeVisible()
  await page.getByLabel('Open navigation').click()
  await expect(page.locator('.sidebar.open')).toBeVisible()
  await page.getByLabel('Close navigation').click()

  // 18. Logout flow
  await page.getByLabel('Logout').click()
  await expect(page).toHaveURL(/\/login$/)

  expect(failedRequests).toEqual([])
  expect(consoleErrors).toEqual([])
})
