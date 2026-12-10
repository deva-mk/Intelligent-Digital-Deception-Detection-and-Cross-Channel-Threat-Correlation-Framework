import { test, expect } from '@playwright/test'
import { API_URL, authHeaders, registerUser } from './helpers.js'

test('verified analyst review is audited and its evidence persists separately', async ({ request }) => {
  const unauthenticated = await request.get(`${API_URL}/api/organization/audit`)
  expect(unauthenticated.status()).toBe(401)

  const analyst = await registerUser(request, 'SCAMNEX Review Analyst')
  const headers = authHeaders(analyst.access_token)
  const analysisResponse = await request.post(`${API_URL}/api/analyze`, {
    headers,
    data: {
      analysis_type: 'message',
      content: 'Urgent delivery payment: provide your account password and OTP to restore access.',
    },
  })
  expect(analysisResponse.status()).toBe(200)
  const created = await analysisResponse.json()
  const modelEvidence = created.evidence_records.find(item => item.origin === 'model')
  expect(modelEvidence).toBeTruthy()
  expect(modelEvidence.id).toMatch(/^EV-/)
  expect(modelEvidence.verification_status).toBe('unverified')
  expect(modelEvidence.related_incident_id).toBe(created.id)

  const reviewResponse = await request.patch(`${API_URL}/api/analyses/${created.id}/review`, {
    headers,
    data: {
      status: 'approved',
      verified_label: 'confirmed_malicious',
      notes: 'Reviewed for the e2e verification flow.',
      evidence: 'Analyst checked the submitted text and observed credential and OTP solicitation.',
    },
  })
  expect(reviewResponse.status()).toBe(200)

  const persistedResponse = await request.get(`${API_URL}/api/analyses/${created.id}`, { headers })
  expect(persistedResponse.status()).toBe(200)
  const persisted = await persistedResponse.json()
  expect(persisted.reviewer_status).toBe('approved')
  expect(persisted.reviews[0].verified_label).toBe('confirmed_malicious')
  expect(persisted.reviews[0].reviewer_id).toBe(analyst.user.id)
  expect(persisted.evidence_records.some(item =>
    item.origin === 'analyst' &&
    item.verification_status === 'confirmed_malicious' &&
    item.related_incident_id === created.id)).toBeTruthy()

  const auditResponse = await request.get(`${API_URL}/api/organization/audit`, { headers })
  expect(auditResponse.status()).toBe(200)
  expect((await auditResponse.json()).some(item =>
    item.action === 'analysis.reviewed' && item.resource_id === String(created.id))).toBeTruthy()
})
