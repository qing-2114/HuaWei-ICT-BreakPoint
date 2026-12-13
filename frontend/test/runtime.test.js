import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { validateReductionBps, checkedReport, retestRequest, chaosJob, chaosPresets, chaosRequest, chaosRuntimeStatus, request } from '../src/api.js'
import { markdown, scores } from '../src/report.js'
import { attack, retest, example } from '../src/mock.js'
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
  const { attack: chaosAttack, retest: chaosRetest, input: submitted } = validReport()
  const fakePass = { ...chaosRetest, ux_preservation_score: 0.6 }
  const overlap = { ...chaosAttack, candidates: [{ plan_id: 'p1', rule_id: 'R4', status: 'candidate' }] }
  const { base } = await server(t, [
    [200, { presets: [{ id: 'promo-demo-001', name: '主案例' }] }],
    [200, { local_mcp: { ready: true }, agentarts: { configured: false } }],
    [200, chaosAttack],
    [200, chaosRetest],
    [200, { job_id: 'job-0123456789ab', action: 'attack', job_status: 'queued' }],
    [200, { job_id: 'job-0123456789ab', action: 'attack', job_status: 'running' }],
    [200, { job_id: 'job-0123456789ab', action: 'attack', job_status: 'completed', result: chaosAttack }],
    [200, fakePass],
    [200, overlap]
  ])
  const list = await chaosPresets(base)
  assert.equal(list[0].id, 'promo-demo-001')
  const st = await chaosRuntimeStatus(base)
  assert.equal(st.local_mcp.ready, true)
  assert.deepEqual(await chaosRequest('attack', submitted, base), chaosAttack)
  const retestBody = retestRequest(chaosAttack)
  assert.deepEqual(await chaosRequest('retest', retestBody, base), chaosRetest)
  const seen = []
  const polled = await chaosJob('attack', submitted, base, {
    interval: 10,
    onProgress: job => seen.push(job.job_status)
  })
  assert.deepEqual(polled, chaosAttack)
  assert.deepEqual(seen, ['running', 'completed'])
  await assert.rejects(chaosRequest('retest', retestBody, base), /UX 阈值/)
  await assert.rejects(chaosRequest('attack', submitted, base), /互斥/)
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
  assert.ok(cloudMd.includes('需人工复核'))
  assert.ok(cloudMd.includes('缺少残留明细'))
  assert.ok(!cloudMd.includes('复测：通过'))
  assert.ok(cloudMd.includes('限购缺失'))
  assert.ok(cloudMd.includes('缺少复算输入'))
  assert.ok(cloudMd.includes('查看已完成复测'))
})

function validReport() {
  const before = main.calculation
  const after = patch.verification.attack_after
  const params = { ...main.exposure, loss_per_order_cents: 3300 }
  const plan = { plan_id: 'p1', rule_id: 'R4', steps: ['退货'], simulate_promo_exploit: before }
  const proposal = { plan_id: 'p1', target_rule_id: 'R4', before_text: '部分退货', after_text: '重算', suggestion_id: 's1', suggestion_version: 'v2',
    normalized_text: '重算', original_rule_version: 'v1', operation: 'recalculate_refund', parameters: { refund_policy: after.refund_policy } }
  const sim = { merchant_loss_cents: 0, exploit_gain_cents: 0 }
  const submitted = { ...example, raw_rule_text: '满300减50；会员88折；可叠加直播券；部分退货。' }
  const shared = { ...submitted, execution_mode: 'local_mcp', synthetic_state: null, error: null,
    brs_score_before: 71, brs_components_before: { exposure: 80, exploitability: 60, impact: 50, confidence: 90 },
    scenario_id: 'bp-1', attack_snapshot_id: 'snap', status: 'completed',
    evidence_verified: true, loss_source: 'exploit_gain_cents', max_loss_before_cents: 8764800,
    hourly_loss_curve_before: Array(24).fill(8764800) }
  const row = { plan_id: 'p1', rule_id: 'R4', patch: proposal, before, after, simulation: sim, verification, verification_input: { ...patch.verification, ux_threshold: 0.8 },
    verify_proof: { tool: 'verify_rule_patch', input: { ...patch.verification, ux_threshold: 0.8 }, output: verification },
    simulation_proof: { tool: 'simulate_promo_exploit', input: after, output: sim } }
  return JSON.parse(JSON.stringify({ mode: 'chaos', input: submitted,
    attack: { ...shared, rule_version: 'v1', can_retest: true, blue_patches: [proposal], parsed_rules:
      ['满300减50', '会员88折', '可叠加直播券', '部分退货'].map((text, i) => ({ text, rule_id: 'R' + (i + 1) })),
      simulation_params: params, candidates: [{ plan_id: 'p2', rule_id: 'R5', status: 'candidate' }],
      vulnerabilities: [{ ...plan, status: 'verified', evidence_complete: true, plan_snapshot: plan, recalculated: result,
        proof: { tool: 'simulate_promo_exploit', input: before, output: result } }] },
    retest: { ...shared, ...verification, original_rule_version: 'v1', rule_version: 'v2', retest_status: 'passed', verification,
      brs_score_after: 10, brs_components_after: { exposure: 0, exploitability: 0, impact: 10, confidence: 40 },
      proof: row.simulation_proof, blue_patches: [proposal], next_patches: [], can_retry: false,
      round_count: 1, rounds: [{ version: 'v2', patches: [proposal], results: [row], remaining: [], verification }], remaining_vulnerabilities: [],
      simulation_params_before: params, simulation_params: { ...params, loss_per_order_cents: 0 },
      hourly_loss_curve_after: Array(24).fill(0), max_loss_after_cents: 0, exposure_reduction_rate: 1, exposure_reduction_bps: 10000 }
  }))
}

test('快照、轮次及实际补丁决定重试键', () => {
  const a = validReport().attack
  const first = retestRequest(a)
  assert.deepEqual(first, retestRequest(a))
  assert.equal(first.patches[0].suggestion_id, 's1')
  a.blue_patches[0].after_text = '仅记录日志'
  assert.notEqual(first.idempotency_key, retestRequest(a).idempotency_key)
  assert.notEqual(retestRequest(a).idempotency_key, retestRequest(a, { round_count: 1 }).idempotency_key)
})

test('矛盾证据拒绝同步和异步响应，页面、打印和两种导出共用复核结论', async t => {
  const valid = validReport()
  assert.equal(checkedReport(valid), valid)
  assert.match(markdown(valid), /已确认无残留/)
  for (const mutate of [
    a => { a.status = 'failed' },
    a => { a.error = { code: 'EVIDENCE_CONFLICT' } },
    a => { a.vulnerabilities[0].status = 'candidate' },
    a => { a.brs_score_before = -1 },
    a => { a.brs_components_before.impact++ },
    a => { a.role_checks = { Retest: 'review' } },
    a => { a.review_role = 'Retest' },
    (a, r) => { r.review_role = 'Retest' },
    a => { a.simulation_params.expected_orders++ },
    a => { a.simulation_params.budget_cap_cents++ },
    a => { a.simulation_params.random_seed++ },
    (a, r) => { r.business_params.cost_ratio_bps = 6400 },
    (a, r) => { r.simulation_params_before.expected_orders++; r.simulation_params.expected_orders++ },
    a => { a.business_params.cost_ratio_bps = 6400 },
    a => { a.random_seed++ },
    a => { a.raw_rule_text += '；退款时原优惠全部保留。' },
    a => { a.parsed_rules[0].text = '满300减60' },
    a => { a.synthetic_state = {} },
    (a, r) => { r.brs_score_after = 98765 },
    (a, r) => { r.brs_score_after++ },
    (a, r) => { r.brs_components_after.confidence = 101 },
    (a, r) => { r.brs_score_before++ },
    a => { delete a.vulnerabilities[0].proof.input },
    a => { a.vulnerabilities[0].proof.output.merchant_loss_cents++ },
    a => { a.vulnerabilities[0].rule_id = 'R999' },
    a => { a.vulnerabilities[0].proof.output = { valid: true, exploit_gain_cents: 7 } },
    a => { a.hourly_loss_curve_before[5] = 99999999 },
    (a, r) => { Object.assign(r.verification, { retest_passed: false, remaining_attack_paths: ['refund'], post_patch_loss_cents: 1200 }) },
    (a, r) => { r.normal_user_scenarios_preserved = 3 },
    (a, r) => { r.rounds[0].results[0].verification.retest_passed = false },
    (a, r) => { r.simulation_params.random_seed++ },
    (a, r) => { r.random_seed++ },
    (a, r) => { r.blue_patches[0].after_text = '支持部分退货，退款无需重算优惠。' },
    (a, r) => { r.proof.output.merchant_loss_cents++ },
    (a, r) => { r.rounds[0].patches[0].after_text = '退款无需重算优惠。' },
    (a, r) => { r.rounds[0].results[0].verification_input.attack_after.refund_policy.recalculate_or_claw_back_benefit = false },
    (a, r) => {
      for (const p of [r.blue_patches[0], r.rounds[0].patches[0], r.rounds[0].results[0].patch]) p.after_text = p.normalized_text = '仅记录日志'
    },
    (a, r) => {
      for (const p of [r.blue_patches[0], r.rounds[0].patches[0], r.rounds[0].results[0].patch]) p.parameters = {}
    },
    (a, r) => { delete r.remaining_vulnerabilities }
  ]) {
    const data = validReport()
    mutate(data.attack, data.retest)
    const action = mutate.length === 1 ? 'attack' : 'retest'
    const body = action === 'attack' ? data.input : retestRequest(data.attack)
    const { base } = await server(t, [[200, data[action]], [200, { job_id: 'job-0123456789ab', action, job_status: 'queued' }], [200, { job_id: 'job-0123456789ab', action, job_status: 'completed', result: data[action] }]])
    await assert.rejects(chaosRequest(action, body, base), /不一致/)
    await assert.rejects(chaosJob(action, body, base), /不一致/)
    const safe = checkedReport(data)
    assert.equal(safe.retest.status, 'needs_review')
    assert.doesNotMatch(JSON.stringify(safe), /"passed"/)
    assert.doesNotMatch(markdown(data), /复测：通过/)
  }
})

test('超大负收敛基点使用字符串无损校验', () => {
  validateReductionBps(1, 1e15, '-9999999999999990000')
  assert.throws(() => validateReductionBps(1, 1e15, '-9999999999999990001'), /收敛基点/)
})

test('证据冲突与缺少复算输入分别标识，复核报告不保留通过结论', () => {
  for (const missing of [false, true]) {
    const state = validReport()
    Object.assign(state.attack, { status: 'needs_review', can_retest: false, error: { code: 'EVIDENCE_CONFLICT' } })
    if (missing) delete state.attack.vulnerabilities[0].proof.input
    const report = checkedReport(state)
    assert.equal(report.attack.vulnerabilities[0].status, 'conflict')
    assert.equal(report.retest.status, 'needs_review')
    assert.doesNotMatch(markdown(state), /已验证|复测：通过/)
    assert.match(markdown(state), missing ? /缺少复算输入/ : /复算冲突/)
  }
})

test('画布需五角色一致，完整配套结果也必须匹配实际提交的输入', async t => {
  const state = validReport()
  state.mode = 'agentarts'
  state.attack.execution_mode = state.retest.execution_mode = 'agentarts_cloud'
  state.attack.brs_basis = 'agentarts_cloud'
  state.attack.role_checks = { Parser: 'matched', Red: 'matched', Judge: 'matched', Blue: 'matched', Retest: 'matched' }
  assert.equal(checkedReport(state), state)
  for (const edit of [
    s => { s.input.business_params.cost_ratio_bps = 6400 },
    s => {
      for (const view of [s.input, s.attack, s.retest]) view.business_params.cost_ratio_bps = 6400
      assert.equal(s.attack.vulnerabilities[0].proof.input.items[0].cost, 18000)
    },
    s => {
      delete s.attack.brs_basis
      delete s.attack.role_checks
      s.attack.review_role = 'Retest'
    },
    s => { s.input.synthetic_state = { returns: { enforced: false } } },
    s => { s.attack.role_checks.Retest = 'review' },
    s => { delete s.attack.role_checks },
    s => { delete s.attack.role_checks.Parser }
  ]) {
    const changed = structuredClone(state)
    edit(changed)
    const body = { ...changed.input, execution_mode: 'agentarts_cloud' }
    const { base } = await server(t, [[200, changed.attack], [200, { job_id: 'job-0123456789ab', action: 'attack', job_status: 'queued' }], [200, { job_id: 'job-0123456789ab', action: 'attack', job_status: 'completed', result: changed.attack }]])
    await assert.rejects(chaosRequest('attack', body, base), /不一致/)
    await assert.rejects(chaosJob('attack', body, base), /不一致/)
    assert.equal(checkedReport(changed).attack.can_retest, false)
    assert.doesNotMatch(JSON.stringify(checkedReport(changed)), /"passed"/)
    assert.doesNotMatch(markdown(changed), /复测：通过/)
  }
})

test('只有相同公式和来源的完整评分可比较', () => {
  const tags = { brs_basis: 'normalized_deterministic', brs_version: 'BRS-1.0' }
  const a = { ...attack, ...tags }
  const r = { ...retest, ...tags }
  assert.equal(scores(a, r).after, r)
  for (const change of [{ brs_basis: 'mock' }, { brs_version: 'v0' }, { brs_components_after: {} }]) {
    assert.equal(scores(a, { ...r, ...change }).after, null)
  }
  assert.equal(scores(attack, r).after, null)
})

test('独立复算必须关联同一请求并覆盖原计划与轮次，冲突时移除通过标识', () => {
  const state = validReport()
  state.mode = 'agentarts'
  state.attack.execution_mode = state.retest.execution_mode = 'agentarts_cloud'
  state.attack.role_checks = { Parser: 'matched', Red: 'matched', Judge: 'matched', Blue: 'matched', Retest: 'matched' }
  const trace = 'a'.repeat(32)
  state.attack.trace_ref = state.retest.trace_ref = 'agentarts:' + trace
  state.retest.retest_mode = 'cloud_verified_replay'
  state.attack.mcp_verification = { rounds: 1, release_version: '1.5.1' }
  state.attack.independent_mcp = [
    ['p1', 0, 'simulate_promo_exploit'], ['p1', 1, 'verify_rule_patch'], ['p1', 1, 'simulate_promo_exploit'],
    ['all', 0, 'estimate_financial_exposure'], ['all', 0, 'calculate_risk_metrics'],
    ['all', 1, 'estimate_financial_exposure'], ['all', 1, 'calculate_risk_metrics']
  ].map(([plan_id, round, tool], i) => ({ plan_id, round, tool, request_id: trace + '-' + (i + 1),
    input_sha256: 'b'.repeat(64), output_sha256: 'e'.repeat(64), status: 'ok', source: 'INDEPENDENT_MCP', version: '1.5.1' }))
  assert.equal(checkedReport(state), state)
  assert.match(markdown(state), /独立 MCP 复算已匹配/)
  for (const change of [
    pair => { pair.retest.trace_ref = 'agentarts:' + 'c'.repeat(32) },
    pair => { delete pair.retest.retest_mode },
    pair => { delete pair.attack.role_checks },
    pair => { pair.retest.execution_mode = 'local_mcp' }
  ]) {
    const pair = structuredClone(state)
    change(pair)
    assert.equal(checkedReport(pair).attack.can_retest, false)
    assert.doesNotMatch(markdown(pair), /复算已匹配|复测：通过/)
  }
  const edited = structuredClone(state)
  edited.retest.retest_mode = 'local_reverified_after_edit'
  assert.match(markdown(edited), /手动修改后由本地重新计算/)
  for (const edit of [
    rows => rows.pop(),
    rows => rows.forEach(row => { row.version = '1.5.0' }),
    rows => { rows[0].plan_id = 'p2' },
    rows => { rows[1].round = 2 },
    rows => { rows[2].request_id = 'other' },
    rows => { rows[3].version = '0.1.0' },
    rows => { rows[4].input_sha256 = 'bad' }
  ]) {
    const next = structuredClone(state)
    edit(next.attack.independent_mcp)
    assert.equal(checkedReport(next).attack.can_retest, false)
    assert.doesNotMatch(markdown(next), /复算已匹配|复测：通过/)
  }
})

test('短暂故障只重查原任务，提交和业务拒绝不重试', async t => {
  const { input, attack } = validReport()
  const queued = { job_id: 'job-111122223333', action: 'attack', job_status: 'queued' }
  const completed = { ...queued, job_status: 'completed', result: attack }
  const { base, calls } = await server(t, [
    [200, queued], [503, {}], [504, {}], [200, completed]
  ])
  const seen = []
  const result = await chaosJob('attack', input, base, { interval: 1, onProgress: job => seen.push(job.job_status) })
  assert.deepEqual(result, attack)
  assert.deepEqual(seen, ['reconnecting', 'reconnecting', 'completed'])
  assert.deepEqual(calls.map(row => row[0]), ['POST', 'GET', 'GET', 'GET'])
  assert.ok(calls.slice(1).every(row => row[1].endsWith('/' + queued.job_id)))
  for (const [code, expected] of [[401, 2], [403, 2], [404, 2], [422, 2], [429, 2], [502, 4]]) {
    const endpoint = await server(t, [[200, queued], [code, {}], [code, {}], [code, {}], [200, completed]])
    await assert.rejects(chaosJob('attack', input, endpoint.base, { interval: 1 }), new RegExp('HTTP ' + code))
    assert.equal(endpoint.calls.length, expected)
  }
  const submit = await server(t, [[503, {}], [200, queued]])
  await assert.rejects(chaosJob('attack', input, submit.base), /503/)
  assert.equal(submit.calls.length, 1)
})

test('任务编号、类型或终态冲突时拒绝结果', async t => {
  const { input, attack } = validReport()
  const queued = { job_id: 'job-111122223333', action: 'attack', job_status: 'queued' }
  const completed = { ...queued, job_status: 'completed', result: attack }
  for (const wrong of [
    { job_id: 'job-444455556666' }, { action: 'retest' }, { job_status: 'running' },
    { job_status: 'unknown' }, { error: { code: 'EVIDENCE_CONFLICT' } }, { result: null }
  ]) {
    const { base } = await server(t, [[200, queued], [200, { ...completed, ...wrong }]])
    await assert.rejects(chaosJob('attack', input, base), /异步任务/)
  }
  for (const wrong of [{ job_id: '../attack' }, { action: 'retest' }, { job_status: 'completed' }]) {
    const { base, calls } = await server(t, [[200, { ...queued, ...wrong }], [200, completed]])
    await assert.rejects(chaosJob('attack', input, base), /任务编号/)
    assert.equal(calls.length, 1)
  }
})
