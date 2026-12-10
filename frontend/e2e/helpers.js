import { randomUUID } from 'node:crypto'

export const API_URL = 'http://127.0.0.1:8002'
export const TEST_PASSWORD = 'SCAMNEX-Test-Password-2026'

export async function registerUser(request, name = 'SCAMNEX E2E Analyst', email = '') {
  const suffix = randomUUID()
  const credentials = {
    name,
    email: email || `e2e-${suffix}@example.test`,
    password: TEST_PASSWORD,
  }
  const response = await request.post(`${API_URL}/api/auth/register`, {
    data: credentials,
  })
  if (!response.ok()) {
    throw new Error(`Account setup failed (${response.status()}): ${await response.text()}`)
  }
  return { ...credentials, ...(await response.json()) }
}

export function authHeaders(token) {
  return { Authorization: `Bearer ${token}` }
}
