// Node-only contract replay. No browser, package installation or network.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
// Frozen consumer from 7596713. Retain all five checks for the proposed chaos API.
import { request, validate } from '../tests/fixtures/chaos_v1.mjs'
import { request as currentRequest } from '../../frontend/src/api.js'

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
    // Current v1 is a calculation API. Passing a flat workflow result to it
    // must fail, even for a completed attack or a passing retest.
    const file = action === 'attack' ? 'main_case' : 'retest_case'
    const input = JSON.parse(readFileSync(new URL('../../../../examples/' + file + '.json', examples), 'utf8'))
    let currentCalls = 0
    globalThis.fetch = async (url, options) => {
      currentCalls++
      assert.equal(url, '/v1/' + action + 's')
      assert.equal(options.method, 'POST')
      assert.equal(options.credentials, 'omit')
      assert.deepEqual(JSON.parse(options.body), input)
      return Response.json(response)
    }
    await assert.rejects(currentRequest(action, input), /JSON 场景或计算轨迹/)
    assert.equal(currentCalls, 1)
    console.log(name, status, code ?? response.retest_status ?? '', 'proposal OK, v1 rejected flat response')
  }
} finally {
  globalThis.fetch = original
}

// Optional in-process FastAPI responses, supplied by check_v1.py.
if (process.argv[2] === '--native') {
  const exchanges = JSON.parse(readFileSync(0, 'utf8'))
  assert.deepEqual(exchanges.map(x => x.action), ['attack', 'retest'])
  try {
    for (const { action, body, response } of exchanges) {
      let calls = 0
      globalThis.fetch = async (url, options) => {
        calls++
        assert.equal(url, '/v1/' + action + 's')
        assert.equal(options.method, 'POST')
        assert.equal(options.credentials, 'omit')
        assert.deepEqual(JSON.parse(options.body), body)
        return Response.json(response)
      }
      const result = await currentRequest(action, body)
      assert.equal(calls, 1)
      assert.deepEqual(result, response)
      assert.equal(result.status, 'completed')
      if (action === 'attack') {
        assert.equal(result.result.merchant_loss_cents, 1200)
        assert.equal(result.result.exposure.max_loss_cents, 8764800)
      } else {
        assert.equal(result.result.retest_passed, true)
        assert.equal(result.result.post_patch_loss_cents, 0)
        assert.equal(result.result.ux_preservation_score, 0.8)
      }
      console.log(action, 'FastAPI v1 OK')
    }
  } finally {
    globalThis.fetch = original
  }
}
