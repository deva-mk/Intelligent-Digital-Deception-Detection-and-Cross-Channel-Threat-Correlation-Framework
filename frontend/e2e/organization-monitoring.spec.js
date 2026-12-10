import { test, expect } from '@playwright/test'
import { API_URL, authHeaders, registerUser } from './helpers.js'

test('organization invitations, incident isolation, monitoring and disabled inspection', async ({ request }) => {
  const unauthenticated = await request.get(`${API_URL}/api/dashboard`)
  expect(unauthenticated.status()).toBe(401)

  const owner = await registerUser(request, 'SCAMNEX Organization Owner')
  const ownerHeaders = authHeaders(owner.access_token)
  const otherOrg = await registerUser(request, 'SCAMNEX Separate Owner')
  const otherHeaders = authHeaders(otherOrg.access_token)
  const invitee = await registerUser(request, 'SCAMNEX Invited Analyst')

  const invitationResponse = await request.post(`${API_URL}/api/organization/invitations`, {
    headers: ownerHeaders,
    data: { email: invitee.email },
  })
  expect(invitationResponse.status()).toBe(200)
  const invitation = await invitationResponse.json()
  const acceptResponse = await request.post(`${API_URL}/api/organization/invitations/accept`, {
    headers: authHeaders(invitee.access_token),
    data: { token: invitation.token },
  })
  expect(acceptResponse.status()).toBe(200)
  expect((await acceptResponse.json()).role).toBe('analyst')

  const firstText = 'Parcel account requires immediate payment. Visit https://campaign.example/verify to confirm.'
  const secondText = 'Parcel account requires immediate payment. Visit https://campaign.example/verify to confirm now.'
  const firstAnalysis = await request.post(`${API_URL}/api/analyze`, {
    headers: ownerHeaders,
    data: { analysis_type: 'message', content: firstText },
  })
  expect(firstAnalysis.status()).toBe(200)
  const first = await firstAnalysis.json()
  const secondAnalysis = await request.post(`${API_URL}/api/analyze`, {
    headers: ownerHeaders,
    data: { analysis_type: 'message', content: secondText },
  })
  expect(secondAnalysis.status()).toBe(200)
  const second = await secondAnalysis.json()

  const urlAnalysisResponse = await request.post(`${API_URL}/api/v1/url-analysis`, {
    headers: ownerHeaders,
    data: { content: 'https://extension-check.example/path' },
  })
  expect(urlAnalysisResponse.status()).toBe(200)
  const urlAnalysis = await urlAnalysisResponse.json()
  expect(urlAnalysis.analysis_type).toBe('url')

  const brandName = `SCAMNEX E2E ${Date.now()}`
  const brandResponse = await request.post(`${API_URL}/api/brands`, {
    headers: ownerHeaders,
    data: {
      name: brandName,
      official_domains: [`scamnex-${Date.now()}.example`],
      category: 'testing',
    },
  })
  expect(brandResponse.status()).toBe(200)
  const brands = await request.get(`${API_URL}/api/brands`, { headers: ownerHeaders })
  expect((await brands.json()).some(brand => brand.name === brandName)).toBeTruthy()

  const ownerSummary = await request.get(`${API_URL}/api/organization/summary`, { headers: ownerHeaders })
  expect((await ownerSummary.json()).incidents).toBe(3)
  const dashboard = await request.get(`${API_URL}/api/dashboard`, { headers: ownerHeaders })
  expect((await dashboard.json()).total).toBe(3)
  const analystHistory = await request.get(`${API_URL}/api/analyses`, {
    headers: authHeaders(invitee.access_token),
  })
  expect((await analystHistory.json()).map(row => row.id).sort()).toEqual(
    [first.id, second.id, urlAnalysis.id].sort(),
  )

  const isolatedHistory = await request.get(`${API_URL}/api/analyses`, { headers: otherHeaders })
  expect(await isolatedHistory.json()).toEqual([])
  const crossOrganizationRead = await request.get(`${API_URL}/api/analyses/${first.id}`, {
    headers: otherHeaders,
  })
  expect(crossOrganizationRead.status()).toBe(404)

  const graph = await request.get(`${API_URL}/api/graph`, { headers: ownerHeaders })
  expect(graph.status()).toBe(200)
  const graphElements = (await graph.json()).elements
  expect(graphElements.some(element => element.data.id === `analysis-${first.id}`)).toBeTruthy()
  const campaigns = await request.get(`${API_URL}/api/campaigns`, { headers: ownerHeaders })
  expect(campaigns.status()).toBe(200)
  expect((await campaigns.json()).length).toBeGreaterThan(0)
  const timeline = await request.get(`${API_URL}/api/timeline`, { headers: ownerHeaders })
  expect(timeline.status()).toBe(200)
  expect(await timeline.json()).not.toEqual([])
  const drift = await request.get(`${API_URL}/api/temporal/drift`, { headers: ownerHeaders })
  expect(drift.status()).toBe(200)
  expect(['insufficient_data', 'stable', 'alert']).toContain((await drift.json()).status)

  const disabled = await request.get(`${API_URL}/api/safe-url-inspection/status`, { headers: ownerHeaders })
  expect((await disabled.json()).enabled).toBe(false)
  const inspection = await request.post(`${API_URL}/api/safe-url-inspection`, {
    headers: ownerHeaders,
    data: { url: 'https://example.org/inspection-check' },
  })
  expect(inspection.status()).toBe(503)
  const audit = await request.get(`${API_URL}/api/organization/audit`, { headers: ownerHeaders })
  expect((await audit.json()).some(item => item.action === 'organization.invitation_created')).toBeTruthy()
})
