function endpoint(base) {
  if (!base) return '/api/v1/chaos'
  const url = URL.parse(base)
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error('请填写不含凭证、查询参数或锚点的 HTTP(S) 后端地址')
  }
  return `${url.href.replace(/\/+$/, '')}/api/v1/chaos`
}

async function read(url, options, signal) {
  const response = await fetch(url, { ...options, signal, redirect: 'error', credentials: 'omit', cache: 'no-store' })
  const data = await response.json().catch(() => null)
  if (!response.ok || data?.status === 'failed') {
    const message = data?.error?.message || data?.message || '后端任务失败'
    throw new Error(response.ok ? message : `HTTP ${response.status}：${message}`)
  }
  if (!data?.status) throw new Error('后端响应无效，缺少 JSON 状态')
  return data
}

const text = value => typeof value === 'string' && value.trim().length > 0
const cents = value => Number.isSafeInteger(value) && value >= 0
const score = value => Number.isFinite(value) && value >= 0 && value <= 100
const strings = values => Array.isArray(values) && values.every(text)

function check(ok, field) {
  if (!ok) throw new Error(`后端数据缺失或不一致：${field}`)
}

function finding(item) {
  check(text(item?.rule_id) && text(item.title) && ['high', 'medium', 'low'].includes(item.severity), '风险条目')
  check(['verified', 'candidate'].includes(item.status) && strings(item.steps ?? []), '证据状态或步骤')
  const { proof } = item
  const steps = item.steps ?? []
  const evidence = value => value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length > 0
  const verified = item.status === 'verified' && text(item.precondition) && steps.length &&
    text(proof?.tool) && evidence(proof.input) && evidence(proof.output)
  return { ...item, steps, status: verified ? 'verified' : 'candidate' }
}

export function validate(action, data, body) {
  check(['completed', 'needs_review'].includes(data?.status), '任务状态')
  check(text(data.scenario_id) && text(data.rule_version), '场景或规则版本')
  check(data.message == null || typeof data.message === 'string', '任务说明')
  const attack = action === 'attack'
  const phase = attack ? 'before' : 'after'
  const loss = data[`max_loss_${phase}_cents`]
  const brs = data[`brs_score_${phase}`]
  const curve = data[`hourly_loss_curve_${phase}`]
  const parts = data[`brs_components_${phase}`]
  check(loss == null || cents(loss), '敞口（整数分）')
  check(brs == null || score(brs), 'BRS')
  check(curve == null || (Array.isArray(curve) && curve.every(cents)), '小时敞口（整数分）')
  check(parts == null || (typeof parts === 'object' && !Array.isArray(parts) && Object.values(parts).every(v => v == null || score(v))), 'BRS 分项')
  if (attack) {
    const { parsed_rules = [], assumptions = [], unknowns = [], vulnerabilities = [], blue_patches = [] } = data
    check(Array.isArray(parsed_rules) && parsed_rules.every(r => text(r?.rule_id) && text(r.text)), '规则清单')
    if (data.status === 'completed') check(Array.isArray(data.vulnerabilities) && Array.isArray(data.parsed_rules) && Array.isArray(data.blue_patches), '评估结果')
    const ids = new Set(parsed_rules.map(r => r.rule_id))
    check(ids.size === parsed_rules.length && strings(assumptions) && strings(unknowns), '规则编号、假设或未知项')
    check(Array.isArray(vulnerabilities) && Array.isArray(blue_patches), '风险或补丁列表')
    const findings = vulnerabilities.map(finding)
    check(findings.every(v => ids.has(v.rule_id)), '风险关联规则')
    check(blue_patches.every(p => ids.has(p?.target_rule_id) && text(p.before_text) && text(p.after_text)), '补丁目标或内容')
    const patches = blue_patches.filter(p => findings.some(v => v.rule_id === p.target_rule_id && v.status === 'verified'))
    return { ...data, parsed_rules, assumptions, unknowns, vulnerabilities: findings, blue_patches: patches }
  }
  check(data.scenario_id === body.scenario_id && (!data.original_rule_version || data.original_rule_version === body.original_rule_version), '复测场景或原版本')
  const { normal_user_scenarios_total: total, normal_user_scenarios_preserved: kept, ux_preservation_score: ux,
    remaining_vulnerabilities: remaining, retest_status: verdict, exposure_reduction_rate: rate } = data
  check(remaining == null || Array.isArray(remaining), '剩余风险')
  check((total == null || cents(total)) && (kept == null || cents(kept)) && !(total != null && kept > total), '正常样本数')
  check(ux == null || (Number.isFinite(ux) && ux >= 0 && ux <= 1), 'UX 保留度')
  check(rate == null || (Number.isFinite(rate) && rate <= 1), '收敛率')
  check(verdict == null || ['passed', 'failed', 'needs_review'].includes(verdict), '复测状态')
  const risks = (remaining ?? []).map(finding)
  const supported = data.rule_version !== body.original_rule_version && data.status === 'completed' && data.patch_effective === true && remaining &&
    !risks.some(v => v.severity === 'high') && total > 0 && ux >= 0.8 && Math.abs(kept / total - ux) < 1e-6
  if (!verdict || (verdict === 'passed' && !supported)) {
    return { ...data, remaining_vulnerabilities: remaining == null ? null : risks, status: 'needs_review', retest_status: 'needs_review',
      message: '复测证据不足或不符合验收条件，需人工复核', retest_summary: '暂无法确认补丁通过' }
  }
  return { ...data, status: verdict === 'needs_review' ? 'needs_review' : data.status, remaining_vulnerabilities: remaining == null ? null : risks }
}

export async function request(action, body, base, onProgress = () => {}, timeout = 30000) {
  check(['attack', 'retest'].includes(action), '任务类型')
  const root = endpoint(base)
  const signal = AbortSignal.timeout(timeout)
  const options = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
  try {
    let data = await read(`${root}/${action}`, options, signal)
    const { task_id: id, scenario_id: scenario } = data
    while (['queued', 'pending', 'running'].includes(data.status)) {
      check(text(id) && !['.', '..'].includes(id), '任务 ID')
      onProgress(text(data.message) ? data.message : `任务 ${id} 正在运行`)
      await new Promise(resolve => setTimeout(resolve, Math.min(800, timeout)))
      data = await read(`${root}/tasks/${encodeURIComponent(id)}`, {}, signal)
      check(data.task_id == null || data.task_id === id, '轮询任务 ID')
      check(!scenario || data.scenario_id == null || data.scenario_id === scenario, '轮询场景 ID')
    }
    return validate(action, data, body)
  } catch (error) {
    if (signal.aborted) throw new Error('请求超时，请稍后重试', { cause: error })
    if (error instanceof TypeError) throw new Error('连接失败，请检查后端地址、网络和跨域设置', { cause: error })
    throw error
  }
}
