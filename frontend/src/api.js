function root(base) {
  if (!base) {
    if (typeof location === 'undefined') return ''
    return location.pathname.replace(/\/index\.html$/, '').replace(/\/+$/, '')
  }
  const url = URL.parse(base)
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error('请填写不含凭证、查询参数或锚点的 HTTP(S) 后端地址')
  }
  return url.href.replace(/\/+$/, '')
}

function endpoint(base) {
  return `${root(base)}/v1`
}

function chaosRoot(base) {
  return `${root(base)}/api/v1/chaos`
}

const natural = n => Number.isSafeInteger(n) && n >= 0
const strings = list => Array.isArray(list) && list.every(item => typeof item === 'string' && item.trim())
function check(ok, name) {
  if (!ok) throw new Error(`后端数据缺失或不一致：${name}`)
}

function exposure(data, params) {
  const series = data?.hourly_series
  const keys = ['p50_loss_cents', 'p95_loss_cents', 'max_loss_cents']
  check(data?.estimate_type === 'parameterized_simulation_not_a_prediction' && strings(data.assumptions) &&
    Object.entries(params).every(([k, v]) => data.simulation_parameters?.[k] === v), '敞口模拟参数')
  check(Array.isArray(series) && series.length === params.time_horizon_hours && series.every((row, i) =>
    row?.hour === i + 1 && keys.every(k => natural(row[k]) && row[k] >= (series[i - 1]?.[k] ?? 0)) &&
    row.p50_loss_cents <= row.p95_loss_cents && row.p95_loss_cents <= row.max_loss_cents) &&
    keys.every(k => data[k] === series.at(-1)[k]), '敞口模拟金额或曲线')
}

function validateRefund(a, result) {
  if (!a) return
  check([a.paid_cents, a.refund_cents, a.allocated_cents, a.recalculated_cents,
    a.retained_cost_cents, a.merchant_loss_cents].every(natural) &&
    a.refund_cents - a.allocated_cents === a.allocation_delta_cents &&
    a.refund_cents - a.recalculated_cents === a.recalculation_delta_cents &&
    a.paid_cents - a.refund_cents === a.merchant_net_cents &&
    Math.max(0, a.retained_cost_cents - a.merchant_net_cents) === a.merchant_loss_cents &&
    typeof a.reason === 'string', '退款复算')
  if (result) check(result.final_paid_cents === a.paid_cents && result.refund_cents === a.refund_cents &&
    result.merchant_loss_cents === a.merchant_loss_cents &&
    a.high_risk === (result.exploit_gain_cents > 0 && result.merchant_loss_cents > 0), '退款依据')
}

function assessment(data, body) {
  validateRefund(data.refund_audit, data.result)
  const r = data.result
  check(data.rule_version === body.rule_version && data.status === 'completed' && r.valid === true, '规则版本或计算状态')
  check([r.final_paid_cents, r.refund_cents, r.exploit_gain_cents, r.merchant_loss_cents].every(natural) &&
    [r.merchant_net_cents, r.merchant_profit_cents].every(Number.isSafeInteger) &&
    r.merchant_net_cents === r.final_paid_cents - r.refund_cents &&
    r.merchant_loss_cents === Math.max(0, -r.merchant_profit_cents), '金额（整数分）')
  const status = r.exploit_gain_cents === 0 ? 'not_reproduced' : data.refund_audit && !r.merchant_loss_cents ? 'review' : 'verified'
  check(strings(r.assumptions) && data.evidence_status === status, '证据状态')
  if (body.exposure) exposure(r.exposure, body.exposure)
  else check(r.exposure == null, '未请求敞口模拟')
}

function retest(data, body) {
  const r = data.result
  const total = r.normal_user_scenarios_total
  const kept = r.normal_user_scenarios_preserved
  check(data.original_rule_version === body.original_rule_version && data.patched_rule_version === body.patched_rule_version &&
    data.original_rule_version !== data.patched_rule_version, '复测版本')
  check(total === body.verification.normal_user_scenarios.length && total > 0 && natural(kept) && kept <= total &&
    r.ux_threshold === (body.verification.ux_threshold ?? 0.8) && r.ux_preservation_score === Math.round(kept * 10000 / total) / 10000, '正常样本或 UX 保留度')
  check(natural(r.post_patch_loss_cents) && strings(r.remaining_attack_paths) &&
    (r.post_patch_loss_cents === 0) === (r.remaining_attack_paths.length === 0) && typeof r.patch_effective === 'boolean' &&
    (!r.patch_effective || r.post_patch_loss_cents === 0), '补丁状态或剩余风险')
  const passed = r.patch_effective && r.ux_preservation_score >= r.ux_threshold
  check(r.retest_passed === passed && data.status === (passed ? 'completed' : 'needs_review'), '复测结论')
}

function failure(status, detail, path) {
  const message = Array.isArray(detail) ? detail.map(item => item?.msg).filter(Boolean).join('；') : detail?.message
  if (status === 404) return `HTTP 404：未找到接口 ${path}，请检查后端根地址和代理配置`
  if (status >= 500) return `HTTP ${status}：请检查后端服务和代理，确认 /health 可访问`
  return `HTTP ${status}：${message || '后端请求失败'}`
}

class TransientReadError extends Error {}

async function fetchJson(path, options, timeout) {
  const signal = AbortSignal.timeout(timeout)
  let response, data
  try {
    response = await fetch(path, {
      ...options,
      signal,
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store'
    })
    data = await response.json().catch(error => { if (!(error instanceof SyntaxError)) throw error })
  } catch (error) {
    const Failure = options.method === 'GET' ? TransientReadError : Error
    throw new Failure(signal.aborted ? '请求超时，请稍后重试' : '连接失败，请检查后端地址、网络和跨域设置', { cause: error })
  }
  if (!response.ok) {
    const Failure = options.method === 'GET' && [502, 503, 504].includes(response.status) ? TransientReadError : Error
    throw new Failure(failure(response.status, data?.detail, path))
  }
  check(data && typeof data === 'object' && !Array.isArray(data), 'JSON 响应体')
  return data
}

export async function request(action, body, base, timeout = 30000) {
  check(['attack', 'retest'].includes(action), '任务类型')
  const path = `${endpoint(base)}/${action}s`
  const data = await fetchJson(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  }, timeout)
  check(data?.scenario_id === body.scenario_id && strings(data?.result?.calculation_trace) && data.result.calculation_trace.length, 'JSON 场景或计算轨迹')
  if (action === 'attack') assessment(data, body)
  else retest(data, body)
  return data
}

function same(a, b) {
  if (a === b) return true
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false
  return Object.keys(a).length === Object.keys(b).length && Object.keys(a).every(k => Object.hasOwn(b, k) && same(a[k], b[k]))
}

function validCurve(points, peak) {
  return Array.isArray(points) && points.length === 24 && points.at(-1) === peak &&
    points.every((x, i) => natural(x) && x >= (points[i - 1] ?? 0))
}

function validateScore(data, phase) {
  const score = data['brs_score_' + phase]
  const parts = data['brs_components_' + phase]
  const keys = Object.hasOwn(parts ?? {}, 'financial_exposure_score')
    ? ['financial_exposure_score', 'exploitability_score', 'impact_scope_score', 'evidence_confidence_score']
    : ['exposure', 'exploitability', 'impact', 'confidence']
  check(parts && Object.keys(parts).length === keys.length && keys.every(k => Object.hasOwn(parts, k)), 'BRS 分项')
  const values = keys.map(k => parts[k])
  if (phase === 'before' && score === null && values.every(x => x === null)) return
  const weights = [35, 25, 20, 20]
  check([score, ...values].every(n => Number.isFinite(n) && n >= 0 && n <= 100) &&
    score === Math.round(values.reduce((sum, v, i) => sum + v * weights[i], 0)) / 100, 'BRS 评分与分项')
}

function validateInput(data, body) {
  check(body && typeof body.raw_rule_text === 'string' && body.business_params && natural(body.random_seed) &&
    data.rule_version === 'v1' && data.execution_mode === (body.execution_mode ?? 'local_mcp') &&
    (!body.scenario_id || data.scenario_id === body.scenario_id) &&
    data.scenario_type === (body.scenario_type ?? 'ecommerce_promo') &&
    data.raw_rule_text === body.raw_rule_text && data.random_seed === body.random_seed &&
    same(data.business_params, body.business_params) && Object.hasOwn(data, 'synthetic_state') &&
    same(data.synthetic_state, body.synthetic_state ?? null), '请求与攻击快照')
  const trimPeriod = /[；;]/u.test(body.raw_rule_text)
  const clauses = body.raw_rule_text.split(/[；;\r\n]|(?<=。)/u)
    .map(s => trimPeriod ? s.replace(/^[\s。]+|[\s。]+$/gu, '') : s.trim()).filter(Boolean)
  check(same(data.parsed_rules?.map(r => r.text), clauses) &&
    data.parsed_rules.every((r, i) => r.rule_id === 'R' + (i + 1)), '规则原文与解析条款')
}

function validateOrder(order, planId, params) {
  const main = Array.isArray(order?.items) && order.items.filter(item => item?.sku === 'main')
  const probe = order?.exploit_action === 'boundary' && /^boundary_R\d+_(\d+)$/u.exec(planId)
  const price = probe ? Number(probe[1]) : params?.average_order_value_cents
  const ratio = params?.cost_ratio_bps
  check(main?.length === 1 && main[0].quantity === 1 && natural(price) && price > 0 &&
    main[0].unit_price === price && natural(ratio) && ratio <= 10000, '主商品价格与成本比例')
  const cost = Number((BigInt(price) * BigInt(ratio) + 5000n) / 10000n)
  check(main[0].cost === cost && (!Object.hasOwn(main[0], 'cost_cents') || main[0].cost_cents === cost), '主商品成本')
  if (order.exploit_action === 'budget') check(order.state?.capacity === params.budget_cap_cents, '预算容量')
}

function validateExposure(params, input) {
  const business = input.business_params
  check(params && business && params.expected_orders === business.expected_orders &&
    params.random_seed === input.random_seed, '模拟订单数与种子')
  if (params.has_budget_cap === false) {
    const limits = input.raw_rule_text?.split(/[；;。\r\n]/u).filter(s => /预算|熔断/u.test(s))
    check(params.budget_cap_cents == null && limits?.length &&
      limits.every(s => /^(?:本次|本)?(?:活动)?预算(?:为)?(?:无上限|不限)$/u.test(s.replace(/\s/gu, ''))), '无上限预算条款')
  } else {
    check(params.has_budget_cap === true && params.budget_cap_cents === business.budget_cap_cents, '模拟预算上限')
  }
}

function validateIndependentReceipts(data, ids) {
  const records = data.independent_mcp
  const verification = data.mcp_verification
  if (records === undefined && verification === undefined) return
  const trace = /^agentarts:([a-f0-9]{32})$/.exec(data.trace_ref)?.[1]
  check(trace && data.execution_mode === 'agentarts_cloud' && data.evidence_verified === true &&
    data.can_retest === true && Array.isArray(records) && records.length, '独立复算来源')
  const last = verification?.rounds
  check([1, 2].includes(last), '独立复算轮次')
  const expected = []
  for (const id of ids) expected.push([id, 0, 'simulate_promo_exploit'])
  for (let round = 1; round <= last; round++) {
    for (const id of ids) expected.push([id, round, 'verify_rule_patch'], [id, round, 'simulate_promo_exploit'])
  }
  for (const round of [0, last]) expected.push(['all', round, 'estimate_financial_exposure'], ['all', round, 'calculate_risk_metrics'])
  const key = item => JSON.stringify(item)
  const actual = records.map((record, i) => {
    check(record?.request_id === trace + '-' + (i + 1) && record.source === 'INDEPENDENT_MCP' &&
      record.status === 'ok' && /^\d+\.\d+\.\d+$/.test(record.version) && record.version === verification.release_version &&
      [record.input_sha256, record.output_sha256].every(hash => /^[a-f0-9]{64}$/.test(hash)), '独立复算回执')
    return key([record.plan_id, record.round, record.tool])
  })
  check(same(actual.sort(), expected.map(key).sort()), '独立复算计划与工具集合')
}

function validateChaosAttack(data, body, verifier) {
  check(typeof data.scenario_id === 'string' && data.scenario_id.length > 0, 'scenario_id')
  check(['completed', 'needs_review', 'failed'].includes(data.status), '工作流状态')
  check(Array.isArray(data.vulnerabilities) && Array.isArray(data.candidates), '漏洞与候选数组')
  validateRefund(data.refund_audit, data.vulnerabilities.find(v =>
    v.proof?.input?.exploit_action === 'partial_refund')?.recalculated)
  const vulnIds = new Set(data.vulnerabilities.map(v => v.plan_id).filter(Boolean))
  check(data.candidates.every(c => !vulnIds.has(c.plan_id)), '候选与漏洞互斥')
  if (verifier === 'configured' && body.execution_mode === 'agentarts_cloud' && data.can_retest) {
    check(data.independent_mcp && data.mcp_verification, '独立复算来源')
  }
  validateIndependentReceipts(data, vulnIds)
  if (data.status !== 'completed' && !data.can_retest && !data.evidence_verified) return
  check(!data.review_role, '攻击待复核角色')
  check(data.status === 'completed' && data.error === null && data.can_retest === true &&
    data.vulnerabilities.every(v => v.status === 'verified') &&
    data.candidates.every(c => c.status === 'candidate'), '攻击状态与裁决')
  validateInput(data, body)
  validateScore(data, 'before')
  if (data.mcp_verification || data.brs_basis === 'agentarts_cloud' || data.role_checks !== undefined) {
    check(data.execution_mode === 'agentarts_cloud' &&
      same(data.role_checks, { Parser: 'matched', Red: 'matched', Judge: 'matched', Blue: 'matched', Retest: 'matched' }), '画布角色裁决')
  }
  check(data.evidence_verified === true && data.attack_snapshot_id && vulnIds.size && vulnIds.size === data.vulnerabilities.length, '计划及快照')
  check(validCurve(data.hourly_loss_curve_before, data.max_loss_before_cents), '补丁前曲线')
  validateExposure(data.simulation_params, body)
  if (data.exposure_summary_before) validateExposure(data.exposure_summary_before.simulation_parameters, body)
  for (const row of data.vulnerabilities) {
    const plan = row.plan_snapshot
    check(row.evidence_complete && plan?.plan_id === row.plan_id && plan.rule_id === row.rule_id &&
      data.parsed_rules?.some(rule => rule.rule_id === row.rule_id) &&
      strings(row.steps) && row.steps.length && same(row.steps, plan.steps), '计划归属')
    check(row.proof?.tool === 'simulate_promo_exploit' && row.proof.input?.currency === 'CNY' &&
      same(row.proof.input, plan.simulate_promo_exploit) && row.proof.output?.valid === true &&
      same(row.proof.output, row.recalculated), '攻击证据与复算结果')
    validateOrder(row.proof.input, row.plan_id, body.business_params)
    if (row.evidence?.request !== undefined) check(same(row.evidence.request, row.proof.input), '原始工具请求')
    if (plan.estimate_financial_exposure) validateExposure(plan.estimate_financial_exposure, body)
    if (data.attack_plans) check(same(data.attack_plans.find(p => p.plan_id === row.plan_id), plan), '攻击计划与工具输入')
  }
  check(data.loss_source === 'exploit_gain_cents' && data.simulation_params?.loss_per_order_cents ===
    Math.max(...data.vulnerabilities.map(v => v.proof.output.exploit_gain_cents)), '单笔敞口基数')
}

function validUx(v) {
  const total = v?.normal_user_scenarios_total
  const kept = v?.normal_user_scenarios_preserved
  return natural(total) && total > 0 && natural(kept) && kept <= total && v.ux_threshold === 0.8 &&
    v.ux_preservation_score === Math.round(kept * 10000 / total) / 10000
}

function checkAction(row) {
  const { before, after, patch } = row
  const { operation, parameters } = patch
  check(patch.normalized_text === patch.after_text && patch.original_rule_version === 'v1', '补丁条款')
  if (operation === 'unchanged' || operation === 'retain_refund') {
    check(same(parameters, {}) && same(before, after) && !row.verification.retest_passed, '保留原政策')
  } else if (before.exploit_action === 'partial_refund') {
    check(['recalculate_refund', 'recheck_single_refund'].includes(operation) &&
      same(parameters, { refund_policy: { recalculate_or_claw_back_benefit: true } }) &&
      same(after, { ...before, ...parameters }), '退款动作')
  } else {
    const cumulative = operation === 'cumulative'
    check((cumulative ? before.exploit_action === 'returns' : operation === before.exploit_action) &&
      same(parameters, cumulative ? { enforced: true, cumulative: true } : { enforced: true }) &&
      same(after, { ...before, state: { ...before.state, enforced: true }, ...(cumulative ? { cumulative: true } : {}) }), '执行动作')
  }
}

function checkSubmission(group, patches) {
  check(Array.isArray(patches) && patches.length && new Set(patches.map(p => p.plan_id)).size === patches.length, '提交计划')
  for (const edit of patches) {
    const actual = group.results.find(row => row.plan_id === edit.plan_id)?.patch
    check(actual && actual.target_rule_id === edit.target_rule_id && actual.after_text === edit.after_text.trim() &&
      (actual.operation === 'unchanged' || ['suggestion_id', 'suggestion_version', 'operation', 'parameters'].every(k =>
        edit[k] === undefined || same(edit[k], actual[k]))), '提交条款与实测动作')
  }
}

function validateChaosRetest(data, body, attack) {
  check(!data.review_role && !attack?.review_role, '复测待复核角色')
  if (data.status === 'failed' && data.error?.code === 'INVALID_INPUT') {
    throw new Error(`复测输入无效（${data.error.plan_id}）${data.error.message}`)
  }
  validateScore(data, 'before')
  validateScore(data, 'after')
  check(data.scenario_id === body.scenario_id && data.attack_snapshot_id &&
    data.attack_snapshot_id === body.attack_snapshot_id, '复测场景与快照')
  if (attack?.mcp_verification) {
    check(data.execution_mode === 'agentarts_cloud' && data.trace_ref === attack.trace_ref, '独立复算请求关联')
    check(['cloud_verified_replay', 'local_reverified_after_edit'].includes(data.retest_mode), '独立复算复测方式')
    if (data.retest_mode === 'cloud_verified_replay') {
      check(data.round_count === attack.mcp_verification.rounds && body.target_round === 1, '画布复测轮次')
    }
  }
  check(data.original_rule_version === body.original_rule_version && data.original_rule_version === 'v1', '原始规则版本')
  check(data.random_seed === body.random_seed, '复测种子')
  validateExposure(data.simulation_params_before, attack ?? data)
  check(['completed', 'needs_review', 'failed'].includes(data.status), '复测状态')
  const passed = data.status === 'completed'
  check(data.evidence_verified && data.retest_status === (passed ? 'passed' : 'failed'), '复测结论')
  const v = data.verification
  check(validUx(data) && validUx(v) && (!passed || data.ux_preservation_score >= 0.8), 'UX 阈值与样本')
  check(['patch_effective', 'post_patch_loss_cents', 'normal_user_scenarios_total', 'normal_user_scenarios_preserved',
    'ux_threshold', 'ux_preservation_score'].every(key => data[key] === v[key]), '核验明细')
  check(v.retest_passed === passed && Array.isArray(data.remaining_vulnerabilities) &&
    same(data.remaining_vulnerabilities.map(x => x.plan_id), v.remaining_attack_paths) &&
    (!passed || (v.patch_effective && !v.remaining_attack_paths.length && !data.error)), '剩余风险')
  check([1, 2].includes(data.round_count) && data.rounds?.length === data.round_count &&
    data.rule_version === 'v' + (data.round_count + 1), '复测轮次')
  const ids = (attack?.vulnerabilities ?? data.rounds[0].results).map(x => x.plan_id).sort()
  check(ids.length && new Set(ids).size === ids.length, '计划集合')
  const last = data.rounds.at(-1)
  check(same(data.blue_patches, last.patches) && Array.isArray(data.next_patches) &&
    Boolean(data.next_patches.length) === data.can_retry && (!passed || !data.can_retry), '实测补丁与后续建议')
  checkSubmission(last, body.patches)
  const submitted = new Set(body.patches.map(edit => edit.plan_id))
  for (const patch of last.patches) {
    if (!submitted.has(patch.plan_id)) {
      const previous = data.rounds.at(-2)?.patches.find(p => p.plan_id === patch.plan_id)
      check(same(previous, patch), '未提交计划被修改')
    }
  }
  if (data.retest_mode !== 'cloud_verified_replay') check(data.round_count === body.target_round, '请求轮次')
  for (const [index, group] of data.rounds.entries()) {
    check(same(group.patches, group.results.map(row => row.patch)), '逐轮实测条款')
    check(group.version === 'v' + (index + 2) && same(group.results.map(row => row.plan_id).sort(), ids), '逐轮计划集合')
    const residual = []
    for (const row of group.results) {
      const { verification: proof, simulation: sim, before, after, patch } = row
      validateOrder(before, row.plan_id, (attack ?? data).business_params)
      if (attack) {
        const finding = attack.vulnerabilities.find(f => f.plan_id === row.plan_id)
        const rule = attack.parsed_rules.find(r => r.rule_id === row.rule_id)
        check(row.rule_id === finding.rule_id && same(before, finding.proof.input) && patch.before_text === rule.text, '原始请求')
      }
      checkAction(row)
      check(patch.plan_id === row.plan_id && patch.target_rule_id === row.rule_id &&
        row.verify_proof?.tool === 'verify_rule_patch' && row.simulation_proof?.tool === 'simulate_promo_exploit' &&
        same(row.verification_input, row.verify_proof.input) && row.verification_input?.ux_threshold === proof.ux_threshold &&
        same(row.verify_proof.input.attack_before, before) && same(row.verify_proof.input.attack_after, after) &&
        same(row.verify_proof.output, proof) && same(row.simulation_proof.input, after) &&
        same(row.simulation_proof.output, sim) && validUx(proof) &&
        row.verify_proof.input.normal_user_scenarios.length === proof.normal_user_scenarios_total &&
        natural(sim.merchant_loss_cents) && sim.merchant_loss_cents === proof.post_patch_loss_cents, '逐计划工具证据')
      const tolerance = after.state?.max_rounding_delta_cents
      const rounding = tolerance != null && (sim.rounding_delta_cents !== sim.final_paid_cents - sim.reference_paid_cents ||
        Math.abs(sim.rounding_delta_cents) > tolerance)
      if (!proof.patch_effective || proof.remaining_attack_paths.length || sim.exploit_gain_cents !== 0 ||
          sim.rule_violation || rounding || (after.exploit_action !== 'boundary' && sim.merchant_loss_cents)) residual.push(row.plan_id)
      if (group === data.rounds.at(-1) && passed) check(proof.retest_passed && proof.ux_preservation_score >= 0.8, '计划结论')
    }
    const weakest = group.results.reduce((left, right) =>
      left.verification.ux_preservation_score <= right.verification.ux_preservation_score ? left : right).verification
    check(same(group.verification, { ...weakest, patch_effective: !residual.length,
      retest_passed: !residual.length && group.results.every(row => row.verification.retest_passed),
      remaining_attack_paths: residual, post_patch_loss_cents: Math.max(...group.results.map(x => x.simulation.merchant_loss_cents)) }) &&
      same(group.remaining, residual), '逐轮残留与 UX')
    if (group !== last) check(group.verification.ux_preservation_score >= 0.8, '低 UX 后禁止重试')

  }
  const worst = last.results.reduce((left, right) => {
    const delta = right.simulation.exploit_gain_cents - left.simulation.exploit_gain_cents
    return (delta || right.simulation.merchant_loss_cents - left.simulation.merchant_loss_cents) > 0 ? right : left
  })
  check(same(last.verification, v) && same(data.proof, worst.simulation_proof), '终态与明细')
  for (const risk of data.remaining_vulnerabilities) {
    const row = last.results.find(item => item.plan_id === risk.plan_id)
    check(row && row.rule_id === risk.rule_id && same(risk.proof, row.simulation_proof), '残留证据')
  }
  const before = data.max_loss_before_cents
  const after = data.max_loss_after_cents
  check(validCurve(data.hourly_loss_curve_before, before) && validCurve(data.hourly_loss_curve_after, after), '累计敞口曲线')
  if (attack) check(attack.evidence_verified && attack.can_retest && data.attack_snapshot_id === attack.attack_snapshot_id &&
    ['scenario_id', 'scenario_type', 'execution_mode', 'raw_rule_text', 'synthetic_state', 'random_seed', 'business_params',
      'brs_score_before', 'brs_components_before', 'hourly_loss_curve_before'].every(k => same(attack[k], data[k])) &&
    same(attack.simulation_params, data.simulation_params_before), '攻击快照口径')
  const loss = Math.max(...data.rounds.at(-1).results.map(x => x.simulation.exploit_gain_cents))
  check(data.loss_source === 'exploit_gain_cents' && same(data.simulation_params,
    { ...data.simulation_params_before, loss_per_order_cents: loss }), '模拟参数')
  check(data.exposure_reduction_rate === (before ? (before - after) / before : null), '收敛率')
  check(!passed || after === 0, '已通过但仍有套利敞口')
  validateReductionBps(before, after, data.exposure_reduction_bps)
}

export function validateReductionBps(before, after, bps) {
  if (before) {
    check(Number.isSafeInteger(bps) || (typeof bps === 'string' && /^-?\d+$/.test(bps)), '收敛基点精度')
    const numerator = BigInt(Math.abs(before - after)) * 10000n
    const rounded = (numerator + BigInt(before) / 2n) / BigInt(before)
    check(BigInt(bps) === (before < after ? -rounded : rounded), '收敛基点')
  } else check(bps == null, '零基线')
}

export function checkedReport(state) {
  const { mode, attack, retest } = state
  if (!attack || mode === 'mock' || mode === 'api') return state
  try {
    validateChaosAttack(attack, { ...state.input, execution_mode: mode === 'agentarts' ? 'agentarts_cloud' : 'local_mcp' }, state.runtimeInfo?.agentarts?.independent_mcp)
    if (attack.error?.code === 'EVIDENCE_CONFLICT') throw new Error('证据冲突，需人工复核')
    if (retest) validateChaosRetest(retest, state.submission ?? retestRequest(attack), attack)
    return state
  } catch (error) {
    return { ...state, error: attack.error?.code === 'EVIDENCE_CONFLICT' ? state.error : error.message,
      attack: { ...attack, independent_mcp: undefined, mcp_verification: undefined, status: 'needs_review', can_retest: false, evidence_verified: false,
        message: '证据冲突，需人工复核', hourly_loss_curve_before: null, blue_patches: [], stage_statuses: [],
        max_loss_before_cents: null, exposure_summary_before: null, brs_score_before: null, brs_components_before: null,
        error: { ...attack.error, code: 'EVIDENCE_CONFLICT' },
        vulnerabilities: (attack.vulnerabilities ?? []).map(v => ({ ...v, status: 'conflict', evidence_complete: false,
          title: v.proof?.input ? '复算冲突' : '缺少复算输入' })) },
      retest: retest ? { status: 'needs_review', retest_status: 'failed', retest_mode: retest.retest_mode,
        retest_summary: '证据缺失或与复算冲突，需人工复核。', remaining_vulnerabilities: null } : null }
  }
}

const retryKeys = new WeakMap()

export function retestRequest(attack, previous) {
  const patches = previous?.next_patches?.length ? previous.next_patches : attack.blue_patches
  const body = {
    scenario_id: attack.scenario_id, attack_snapshot_id: attack.attack_snapshot_id,
    original_rule_version: attack.rule_version, random_seed: attack.random_seed, target_round: (previous?.round_count ?? 0) + 1,
    patches: patches.map(({ plan_id, target_rule_id, after_text, suggestion_id, suggestion_version, operation, parameters }) =>
      ({ plan_id, target_rule_id, after_text, suggestion_id, suggestion_version, operation, parameters }))
  }
  const signature = JSON.stringify(body)
  if (retryKeys.get(attack)?.signature !== signature) {
    const key = crypto.getRandomValues(new Uint32Array(4)).join('-')
    retryKeys.set(attack, { signature, key })
  }
  return { ...body, idempotency_key: retryKeys.get(attack).key }
}

export async function chaosPresets(base = '', timeout = 10000) {
  const data = await fetchJson(`${chaosRoot(base)}/presets`, { method: 'GET' }, timeout)
  check(Array.isArray(data.presets), '预置场景列表')
  return data.presets
}

export async function chaosRuntimeStatus(base = '', timeout = 10000) {
  return fetchJson(`${chaosRoot(base)}/runtime/status`, { method: 'GET' }, timeout)
}

export async function chaosBenchmark(base = '', timeout = 30000) {
  const data = await fetchJson(`${chaosRoot(base)}/benchmark`, { method: 'GET' }, timeout)
  check(data?.metrics && Array.isArray(data.cases), '基准评测结果')
  return data
}

export async function chaosRequest(action, body, base = '', timeout = 60000, scope = 'browser-console') {
  check(['attack', 'retest'].includes(action), '任务类型')
  const data = await fetchJson(`${chaosRoot(base)}/${action}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Caller-Scope': scope },
    body: JSON.stringify(body)
  }, timeout)
  if (action === 'attack') validateChaosAttack(data, body)
  else validateChaosRetest(data, body)
  return data
}

export async function chaosJob(action, body, base = '', { timeout = 120000, interval = 350, scope = 'browser-console', onProgress, verifier } = {}) {
  check(['attack', 'retest'].includes(action), '任务类型')
  const submitted = await fetchJson(`${chaosRoot(base)}/jobs/${action}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Caller-Scope': scope },
    body: JSON.stringify(body)
  }, 15000)
  check(typeof submitted.job_id === 'string' && /^job-[a-f0-9]{12}$/.test(submitted.job_id) &&
    submitted.action === action && submitted.job_status === 'queued', '任务编号或类型')
  const deadline = Date.now() + timeout
  const pause = ms => new Promise(resolve => setTimeout(resolve, Math.min(ms, Math.max(0, deadline - Date.now()))))
  let interruptions = 0
  while (Date.now() < deadline) {
    let job
    try {
      job = await fetchJson(`${chaosRoot(base)}/jobs/${submitted.job_id}`, {
        method: 'GET',
        headers: { 'X-Caller-Scope': scope }
      }, Math.max(1, Math.min(15000, deadline - Date.now())))
    } catch (error) {
      if (!(error instanceof TransientReadError) || interruptions >= 2) throw error
      interruptions++
      onProgress?.({ ...submitted, job_status: 'reconnecting' })
      await pause(interval * (2 ** interruptions))
      continue
    }
    if (Date.now() >= deadline) break
    check(job.job_id === submitted.job_id && job.action === action, '异步任务归属')
    check(['queued', 'running', 'completed', 'failed'].includes(job.job_status), '异步任务状态')
    check((job.job_status === 'completed') === (job.result != null) &&
      (job.job_status === 'failed') === (job.error != null), '异步任务终态')
    if (job.job_status === 'completed') {
      if (action === 'attack') validateChaosAttack(job.result, body, verifier)
      else validateChaosRetest(job.result, body)
      onProgress?.(job)
      return job.result
    }
    if (job.job_status === 'failed') throw new Error(job.error?.message || '异步工作流执行失败')
    onProgress?.(job)
    interruptions = 0
    await pause(interval)
  }
  throw new Error('异步任务查询超时，原任务可能仍在执行')
}
