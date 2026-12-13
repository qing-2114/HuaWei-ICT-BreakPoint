import { test, expect } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import { chaosJob, checkedReport, retestRequest } from '../src/api.js'
import { markdown } from '../src/report.js'

test('异步桥接的 37 组预期与前端签收、复测轮次及报告一致', async () => {
  test.setTimeout(90000)
  const cases = JSON.parse(await readFile('../tools/cases_v151.json', 'utf8'))
  const base = 'http://127.0.0.1:4188'
  let calls = 0
  expect(Object.keys(cases)).toHaveLength(37)
  for (const [key, { query, summary }] of Object.entries(cases)) {
    await test.step(key, async () => {
      const options = { scope: 'matrix-' + key, verifier: 'configured', interval: 30 }
      const input = { ...query.request, scenario_id: query.scenario_id, synthetic_state: query.synthetic_state ?? null, execution_mode: 'agentarts_cloud' }
      const attack = await chaosJob('attack', input, base, options)
      const state = { mode: 'agentarts', attack, input, runtimeInfo: { agentarts: { independent_mcp: 'configured' } } }
      expect(attack.status).toBe(summary.status)
      expect(attack.can_retest).toBe(Boolean(summary.retest))
      expect(checkedReport(state)).toBe(state)
      if (summary.rounds) {
        state.submission = retestRequest(attack)
        state.retest = await chaosJob('retest', state.submission, base, options)
        expect(state.retest).toMatchObject({
          round_count: summary.rounds, retest_mode: 'cloud_verified_replay', trace_ref: attack.trace_ref,
          retest_status: summary.retest, max_loss_after_cents: summary.after_peak,
          ux_preservation_score: summary.ux, brs_score_after: summary.after_brs
        })
        expect(state.retest.error?.code ?? null).toBe(summary.terminal_code ?? null)
        expect(checkedReport(state)).toBe(state)
        calls += attack.independent_mcp.length
      } else {
        expect(attack.independent_mcp).toBeUndefined()
      }
      const report = markdown(state)
      expect(report).toContain('BreakPoint')
      expect(report).not.toMatch(/test-verifier|test-workflow/)
    })
  }
  expect(calls).toBe(180)
})
