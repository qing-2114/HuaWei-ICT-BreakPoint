import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { request, validate } from '../src/api.js'
import { markdown } from '../src/report.js'

const body = { scenario_id: 'demo', original_rule_version: 'v1' }
const risk = { rule_id: 'R1', title: '示例', severity: 'high', status: 'verified', precondition: '购买', steps: ['退款'], proof: { tool: 'MCP', input: { a: 2 }, output: { b: 0 } } }
const attack = { status: 'completed', scenario_id: 'demo', rule_version: 'v1', parsed_rules: [{ rule_id: 'R1', text: '规则' }], vulnerabilities: [risk], blue_patches: [{ target_rule_id: 'R1', before_text: '规则', after_text: '变更' }] }
const retest = { status: 'completed', scenario_id: 'demo', rule_version: 'v2', patch_effective: true, retest_status: 'passed', remaining_vulnerabilities: [], normal_user_scenarios_total: 5, normal_user_scenarios_preserved: 4, ux_preservation_score: 0.8 }

async function server(t, handle) {
  const app = createServer(handle)
  await new Promise(resolve => app.listen(0, '127.0.0.1', resolve))
  t.after(() => { app.close(); app.closeAllConnections() })
  return `http://127.0.0.1:${app.address().port}`
}

test('POST 原样传参，异步任务轮询并关联场景，不携带凭证', async t => {
  const calls = []
  const progress = []
  const base = await server(t, async (req, res) => {
    let content = ''
    for await (const chunk of req) content += chunk
    calls.push([req.method, req.url, content, req.headers.authorization])
    res.end(JSON.stringify(content ? { status: 'running', task_id: 'x/y', scenario_id: 'demo', message: '解析中' } : retest))
  })
  assert.deepEqual(await request('retest', body, `${base}/`, msg => progress.push(msg)), retest)
  assert.deepEqual(progress, ['解析中'])
  assert.deepEqual(calls, [['POST', '/api/v1/chaos/retest', JSON.stringify(body), undefined], ['GET', '/api/v1/chaos/tasks/x%2Fy', '', undefined]])
})

test('拒绝无效地址、非 JSON、HTTP 错误、失败状态与超时', async t => {
  const responses = [[200, '<html>'], [422, '{"error":{"message":"参数错误"}}'], [200, '{"status":"failed","message":"计算失败"}']]
  const base = await server(t, (_, res) => {
    const next = responses.shift()
    if (next) res.writeHead(next[0]).end(next[1])
  })
  for (const bad of ['https://u:p@example.com', 'file:///x', `${base}?x=1`]) await assert.rejects(request('attack', {}, bad), /地址/)
  for (const reason of [/JSON/, /422.*参数错误/, /计算失败/]) await assert.rejects(request('attack', {}, base), reason)
  await assert.rejects(request('attack', {}, base, undefined, 60), /超时/)
})

test('证据不完整时降级候选风险并移除对应补丁，拒绝无效金额、关联与版本', () => {
  const run = fields => validate('attack', { ...attack, ...fields }, {})
  assert.equal(run({}).blue_patches.length, 1)
  for (const fields of [{ proof: null }, { steps: [] }, { steps: null }, { proof: { tool: 'MCP', input: {}, output: '未知' } }, { precondition: '' }]) {
    const result = run({ vulnerabilities: [{ ...risk, ...fields }] })
    assert.equal(result.vulnerabilities[0].status, 'candidate')
    assert.deepEqual(result.blue_patches, [])
  }
  for (const fields of [{ parsed_rules: [] }, { rule_version: '' }, { max_loss_before_cents: 0.3 }, { hourly_loss_curve_before: [-1] }, { brs_score_before: '0' }]) assert.throws(() => run(fields), /数据/)
})

test('复测按场景、样本数、阈值、补丁有效性和剩余高危校验', () => {
  const run = fields => validate('retest', { ...retest, ...fields }, body)
  assert.equal(run({}).retest_status, 'passed')
  assert.equal(run({ remaining_vulnerabilities: null }).remaining_vulnerabilities, null)
  assert.equal(run({ retest_status: 'failed' }).retest_status, 'failed')
  assert.throws(() => run({ scenario_id: 'other' }), /场景/)
  for (const fields of [{ status: 'needs_review' }, { patch_effective: false }, { remaining_vulnerabilities: [risk] }, { remaining_vulnerabilities: null }, { ux_preservation_score: 0.7 }, { normal_user_scenarios_preserved: 3 }]) assert.equal(run(fields).retest_status, 'needs_review')
})

test('报告保留来源、假设、证据、版本、状态和错误，零基线不展示虚假收敛率', () => {
  const input = { raw_rule_text: '<img>', random_seed: 42, business_params: { average_order_value_cents: 1234, cost_ratio_bps: 6000, expected_orders: 1, budget_cap_cents: 10000 } }
  const snapshot = { mode: 'mock', input, attack: { ...attack, assumptions: ['示例假设'], max_loss_before_cents: 0 }, retest: { ...retest, max_loss_after_cents: 0, exposure_reduction_rate: 1 } }
  const md = markdown(snapshot)
  for (const field of ['Mock', '¥12.34', '示例假设', 'MCP', 'v1 → v2', '收敛率 N/A', '80%', '已验证', '变更']) assert.ok(md.includes(field), field)
  assert.ok(!md.includes('<img>'))
  assert.match(markdown({ ...snapshot, retest: null, error: '请求超时' }), /请求超时；尚无复测结果/)
})
