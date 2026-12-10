import { createHash, randomUUID } from 'node:crypto'
import { test, expect } from '@playwright/test'
import { API_URL, authHeaders, registerUser } from './helpers.js'

function evaluationExamples(runId) {
  return Array.from({ length: 10 }, (_, index) => {
    const isTest = index >= 4
    const positive = index % 2 === 1
    return {
      sample_id: createHash('sha256').update(`${runId}-sample-${index}`).digest('hex'),
      domain: `sample-${runId}-${index}.example.test`,
      dataset: isTest ? 'heldout' : 'train',
      split: isTest ? 'test' : 'train',
      timestamp: isTest
        ? `2026-02-${String(index + 1).padStart(2, '0')}T00:00:00`
        : `2026-01-${String(index + 1).padStart(2, '0')}T00:00:00`,
      language_group: index % 2 ? 'tamil-english' : 'english',
      actual: positive ? 'smish' : 'ham',
      predicted: positive ? 'smish' : 'ham',
      positive_probability: positive ? 0.9 : 0.1,
      actual_campaign: positive ? 'campaign-a' : 'campaign-b',
      predicted_campaign: positive ? 'campaign-a' : 'campaign-b',
    }
  })
}

test('validated model evaluation is calculated, organization-scoped and persisted', async ({ request }) => {
  const unauthenticated = await request.get(`${API_URL}/api/research/evaluations`)
  expect(unauthenticated.status()).toBe(401)

  const evaluator = await registerUser(request, 'SCAMNEX Model Evaluator')
  const headers = authHeaders(evaluator.access_token)
  const runId = randomUUID()
  const payload = {
    model_version: `e2e-${runId}`,
    positive_label: 'smish',
    examples: evaluationExamples(runId),
  }

  const createResponse = await request.post(`${API_URL}/api/research/evaluations`, {
    headers,
    data: payload,
  })
  expect(createResponse.status()).toBe(200)
  const created = await createResponse.json()
  expect(created.sample_count).toBe(10)
  expect(created.metrics.protocol.domain_aware).toBeTruthy()
  expect(created.metrics.protocol.time_separated).toBeTruthy()
  expect(created.metrics.test.accuracy).toBe(1)
  expect(created.metrics.tamil_english).toBeTruthy()

  const historyResponse = await request.get(`${API_URL}/api/research/evaluations`, { headers })
  expect(historyResponse.status()).toBe(200)
  const history = await historyResponse.json()
  expect(history.some(row => row.id === created.id && row.model_version === payload.model_version)).toBeTruthy()

  const driftResponse = await request.get(`${API_URL}/api/temporal/drift`, { headers })
  expect(driftResponse.status()).toBe(200)
  expect((await driftResponse.json()).model_performance.status).toBe('insufficient_history')
})
