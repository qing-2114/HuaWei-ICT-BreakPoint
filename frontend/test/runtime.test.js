import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { chaosJob, chaosPresets, chaosRequest, chaosRuntimeStatus, request } from '../src/api.js'
import { markdown } from '../src/report.js'
import { attack, retest } from '../src/mock.js'
import main from '../../examples/main_case.json' with { type: 'json' }
import patch from '../../examples/retest_case.json' with { type: 'json' }

const input = { ...main, exposure: { ...main.exposure, time_horizon_hours: 1 } }
const loss = { p50_loss_cents: 500, p95_loss_cents: 800, max_loss_cents: 900 }
const exposure = {
  ...loss,
  estimate_type: 'parameterized_simulation_not_a_prediction',
  hourly_series: [{ ...loss, hour: 1 }],
  simulation_parameters: input.exposure,
  assumptions: ['演示']
}
const result = {
  valid: true,
  final_paid_cents: 26800,
  refund_cents: 10000,
  merchant_net_cents: 16800,
  merchant_profit_cents: -1200,
  merchant_loss_cents: 1200,
  exploit_gain_cents: 3300,
  calculation_trace: ['退款'],
  assumptions: [],
  exposure
}
const first = {
  scenario_id: main.scenario_id,
  rule_version: main.rule_version,
  status: 'completed',
  evidence_status: 'verified',
  result
}
const verification = {
  patch_effective: true,
  retest_passed: true,
  post_patch_loss_cents: 0,
  remaining_attack_paths: [],
  ux_threshold: 0.8,
  ux_preservation_score: 0.8,
  normal_user_scenarios_total: 5,
  normal_user_scenarios_preserved: 4,
  calculation_trace: ['重算']
}
const second = {
  scenario_id: patch.scenario_id,
  original_rule_version: 'v1',
  patched_rule_version: 'v2',
  status: 'completed',
  result: verification
}

async function server(t, replies) {
  const calls = []
  const app = createServer(async (req, res) => {
    let content = ''
    for await (const chunk of req) content += chunk
    calls.push([req.method, req.url, content ? JSON.parse(content) : null, req.headers.authorization])
    const next = replies.shift()
    if (next) res.writeHead(next[0], { 'Content-Type': 'application/json' }).end(JSON.stringify(next[1]))
  })
  await new Promise(resolve => app.listen(0, '127.0.0.1', resolve))
  t.after(() => { app.close(); app.closeAllConnections() })
  return { base: `http://127.0.0.1:${app.address().port}/bridge/`, calls }
}

test('同步 v1 端点原样传参和接收响应，不携带凭证', async t => {
  const { base, calls } = await server(t, [[200, first], [200, second]])
  assert.deepEqual(await request('attack', input, base), first)
  assert.deepEqual(await request('retest', patch, base), second)
  assert.deepEqual(calls, [['POST', '/bridge/v1/attacks', input, undefined], ['POST', '/bridge/v1/retests', patch, undefined]])
})

test('错误地址、缺失路由、代理失败、两种 422、无效 JSON 与超时', async t => {
  const { base } = await server(t, [[404], [502], [422, { detail: { message: '金额错误' } }], [422, { detail: [{ msg: '缺少字段' }] }], [200]])
  for (const bad of ['https://u:p@example.com', 'file:///x', `${base}?x=1`]) await assert.rejects(request('attack', input, bad), /地址/)
  for (const reason of [/404.*接口/, /502.*代理/, /422.*金额错误/, /422.*缺少字段/, /JSON/]) await assert.rejects(request('attack', input, base), reason)
  await assert.rejects(request('attack', input, base, 60), /超时/)
})

test('拒绝评估场景错配、证据矛盾、金额或曲线异常', async t => {
  const invalid = [
    { scenario_id: 'other' },
    { rule_version: 'v2' },
    { evidence_status: 'not_reproduced' },
    ...[{ calculation_trace: [] }, { merchant_loss_cents: 0 }, { refund_cents: 1.1 }, { exposure: { ...exposure, hourly_series: [] } }]
      .map(r => ({ result: { ...result, ...r } }))
  ]
  const { base } = await server(t, invalid.map(fields => [200, { ...first, ...fields }]))
  for (const fields of invalid) await assert.rejects(request('attack', input, base), /不一致/, JSON.stringify(fields))
})

test('UX 未达标保留需复核状态，拒绝伪通过、版本或剩余风险矛盾', async t => {
  const review = { ...second, status: 'needs_review', result: { ...verification, normal_user_scenarios_preserved: 3, ux_preservation_score: 0.6, retest_passed: false } }
  const invalid = [
    { ...review, status: 'completed' },
    { ...second, patched_rule_version: 'v3' },
    ...[{ remaining_attack_paths: ['main'] }, { post_patch_loss_cents: 1 }, { normal_user_scenarios_preserved: 3 }, { patch_effective: false }]
      .map(r => ({ ...second, result: { ...verification, ...r } }))
  ]
  const { base } = await server(t, [review, ...invalid].map(data => [200, data]))
  assert.deepEqual(await request('retest', patch, base), review)
  for (const fields of invalid) await assert.rejects(request('retest', patch, base), /不一致/, JSON.stringify(fields))
})

test('chaos 工作流端点、预置列表、运行状态、异步轮询与大基点精度校验', async t => {
  const chaosAttack = {
    scenario_id: 'bp-1',
    rule_version: 'v1',
    status: 'completed',
    vulnerabilities: [{ plan_id: 'p1', rule_id: 'R4', status: 'verified' }],
    candidates: [{ plan_id: 'p2', rule_id: 'R5', status: 'candidate' }],
    max_loss_before_cents: 8764800
  }
  const chaosRetest = {
    scenario_id: 'bp-1',
    original_rule_version: 'v1',
    rule_version: 'v2',
    status: 'completed',
    retest_status: 'passed',
    patch_effective: true,
    ux_preservation_score: 0.8,
    ux_threshold: 0.8,
    max_loss_after_cents: 0,
    exposure_reduction_bps: '-9999999999999990000'
  }
  const fakePass = { ...chaosRetest, ux_preservation_score: 0.6 }
  const overlap = { ...chaosAttack, candidates: [{ plan_id: 'p1', rule_id: 'R4', status: 'candidate' }] }
  const { base } = await server(t, [
    [200, { presets: [{ id: 'promo-demo-001', name: '主案例' }] }],
    [200, { local_mcp: { ready: true }, agentarts: { configured: false } }],
    [200, chaosAttack],
    [200, chaosRetest],
    [200, { job_id: 'job-1', job_status: 'queued' }],
    [200, { job_id: 'job-1', job_status: 'running' }],
    [200, { job_id: 'job-1', job_status: 'completed', result: chaosAttack }],
    [200, fakePass],
    [200, overlap]
  ])
  const list = await chaosPresets(base)
  assert.equal(list[0].id, 'promo-demo-001')
  const st = await chaosRuntimeStatus(base)
  assert.equal(st.local_mcp.ready, true)
  assert.deepEqual(await chaosRequest('attack', { raw_rule_text: '满300减50' }, base), chaosAttack)
  const retestBody = { scenario_id: 'bp-1', original_rule_version: 'v1', patches: [], random_seed: 1 }
  assert.deepEqual(await chaosRequest('retest', retestBody, base), chaosRetest)
  const seen = []
  const polled = await chaosJob('attack', { raw_rule_text: '满300减50' }, base, {
    interval: 10,
    onProgress: job => seen.push(job.job_status)
  })
  assert.deepEqual(polled, chaosAttack)
  assert.deepEqual(seen, ['running', 'completed'])
  await assert.rejects(chaosRequest('retest', retestBody, base), /UX 阈值/)
  await assert.rejects(chaosRequest('attack', { raw_rule_text: '满300减50' }, base), /互斥/)
})

test('报告保留来源、假设、证据、版本、状态和错误，零基线不展示虚假收敛率', () => {
  const sampleInput = {
    raw_rule_text: '<img>',
    random_seed: 42,
    business_params: { average_order_value_cents: 1234, cost_ratio_bps: 6000, expected_orders: 1, budget_cap_cents: 10000 }
  }
  const snapshot = {
    mode: 'mock',
    input: sampleInput,
    attack: { ...attack, assumptions: ['示例假设'], max_loss_before_cents: 0 },
    retest: { ...retest, max_loss_after_cents: 0, exposure_reduction_rate: 1 }
  }
  const md = markdown(snapshot)
  for (const field of ['Mock', '¥12.34', '示例假设', 'MCP', 'v1 → v2', '收敛率 N/A', '80%', '已验证', attack.blue_patches[0].after_text]) {
    assert.ok(md.includes(field), field)
  }
  assert.ok(!md.includes('<img>'))
  assert.match(markdown({ ...snapshot, retest: null, error: '请求超时' }), /请求超时；尚无复测结果/)

  const cloudMd = markdown({
    mode: 'agentarts',
    input: sampleInput,
    attack: {
      ...attack,
      source: 'AGENTARTS_CLOUD',
      vulnerabilities: [{ ...attack.vulnerabilities[0], plan_id: 'user_R3', evidence_complete: false, proof: { tool: 'simulate_promo_exploit', input: null, output: { exploit_gain_cents: 100 } } }],
      candidates: [{ rule_id: 'R5', title: '限购缺失', severity: 'medium', status: 'candidate', precondition: '缺历史', steps: ['核验'] }]
    },
    retest: { ...retest, retest_mode: 'cloud_verified_replay', exposure_reduction_bps: '10000' },
    error: ''
  })
  assert.ok(cloudMd.includes('AGENTARTS\\_CLOUD'))
  assert.ok(cloudMd.includes('10000'))
  assert.ok(cloudMd.includes('限购缺失'))
  assert.ok(cloudMd.includes('缺少复算输入'))
  assert.ok(cloudMd.includes('查看已完成复测'))
})
