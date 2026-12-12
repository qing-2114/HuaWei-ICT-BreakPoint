// Node-only contract replay. No browser, package installation or network.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { request, validate } from '../../frontend/src/api.js'

const examples = new URL('../contracts/examples/frontend/', import.meta.url)
const cases = [
  ['attack_completed', 'completed', null],
  ['retest_completed', 'completed', null],
  ['attack_unverified_risk', 'needs_review', 'UNVERIFIED_RISK'],
  ['retest_max_retry_exceeded', 'needs_review', 'MAX_RETRY_EXCEEDED'],
  ['attack_mcp_timeout', 'failed', 'MCP_TIMEOUT']
]

const original = globalThis.fetch
try {
  for (const [name, status, code] of cases) {
    const fixture = JSON.parse(readFileSync(new URL(name + '.json', examples), 'utf8'))
    const { action, request: body, response } = fixture
    assert.equal(response.status, status)
    assert.equal(response.error?.code ?? null, code)
    let calls = 0
    globalThis.fetch = async (url, options) => {
      calls++
      assert.equal(url, '/api/v1/chaos/' + action)
      assert.equal(options.method, 'POST')
      assert.equal(options.credentials, 'omit')
      assert.deepEqual(JSON.parse(options.body), body)
      return Response.json(response)
    }
    if (status === 'failed') {
      // The real read() throws before validate() for a failed response.
      await assert.rejects(request(action, body), error => error.message === response.error.message)
    } else {
      assert.deepEqual(validate(action, response, body), response)
      assert.deepEqual(await request(action, body), response)
    }
    assert.equal(calls, 1)
    console.log(name, status, code ?? response.retest_status ?? '', 'OK')
  }
} finally {
  globalThis.fetch = original
}
