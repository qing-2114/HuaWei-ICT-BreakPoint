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

function assessment(data, body) {
  const r = data.result
  check(data.rule_version === body.rule_version && data.status === 'completed' && r.valid === true, '规则版本或计算状态')
  check([r.final_paid_cents, r.refund_cents, r.exploit_gain_cents, r.merchant_loss_cents].every(natural) &&
    [r.merchant_net_cents, r.merchant_profit_cents].every(Number.isSafeInteger) &&
    r.merchant_net_cents === r.final_paid_cents - r.refund_cents &&
    r.merchant_loss_cents === Math.max(0, -r.merchant_profit_cents), '金额（整数分）')
  check(strings(r.assumptions) && data.evidence_status === (r.exploit_gain_cents > 0 ? 'verified' : 'not_reproduced'), '证据状态')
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
    throw new Error(signal.aborted ? '请求超时，请稍后重试' : '连接失败，请检查后端地址、网络和跨域设置', { cause: error })
  }
  if (!response.ok) throw new Error(failure(response.status, data?.detail, path))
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

function validateChaosAttack(data) {
  check(typeof data.scenario_id === 'string' && data.scenario_id.length > 0, 'scenario_id')
  check(['completed', 'needs_review', 'failed'].includes(data.status), '工作流状态')
  check(Array.isArray(data.vulnerabilities) && Array.isArray(data.candidates), '漏洞与候选数组')
  const vulnIds = new Set(data.vulnerabilities.map(v => v.plan_id).filter(Boolean))
  check(data.candidates.every(c => !vulnIds.has(c.plan_id)), '候选与漏洞互斥')
  if (data.max_loss_before_cents != null) check(natural(data.max_loss_before_cents), '补丁前敞口')
}

function validateChaosRetest(data, body) {
  check(data.scenario_id === body.scenario_id, '复测场景匹配')
  check(data.original_rule_version === body.original_rule_version, '原始规则版本')
  check(data.rule_version && data.rule_version !== data.original_rule_version, '补丁规则版本演进')
  check(['completed', 'needs_review', 'failed'].includes(data.status), '复测状态')
  check(['passed', 'failed', 'needs_review'].includes(data.retest_status), '复测结论')
  if (data.status === 'completed') {
    check(data.retest_status === 'passed' && data.patch_effective === true, '复测通过条件')
    check(data.ux_preservation_score >= (data.ux_threshold ?? 0.8), 'UX 阈值')
  }
  if (data.max_loss_after_cents != null) check(natural(data.max_loss_after_cents), '补丁后敞口')
  if (data.exposure_reduction_bps != null) {
    const bps = data.exposure_reduction_bps
    check(Number.isSafeInteger(bps) || (typeof bps === 'string' && /^-?\d+$/.test(bps)), '收敛基点精度')
  }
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
  if (action === 'attack') validateChaosAttack(data)
  else validateChaosRetest(data, body)
  return data
}

export async function chaosJob(action, body, base = '', { timeout = 120000, interval = 350, scope = 'browser-console', onProgress } = {}) {
  check(['attack', 'retest'].includes(action), '任务类型')
  const submitted = await fetchJson(`${chaosRoot(base)}/jobs/${action}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Caller-Scope': scope },
    body: JSON.stringify(body)
  }, 15000)
  check(typeof submitted.job_id === 'string' && submitted.job_id.length > 0, '任务编号')
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    const job = await fetchJson(`${chaosRoot(base)}/jobs/${submitted.job_id}`, {
      method: 'GET',
      headers: { 'X-Caller-Scope': scope }
    }, 15000)
    if (onProgress) onProgress(job)
    if (job.job_status === 'completed') {
      if (action === 'attack') validateChaosAttack(job.result)
      else validateChaosRetest(job.result, body)
      return job.result
    }
    if (job.job_status === 'failed') {
      throw new Error(job.error?.message || '异步工作流执行失败')
    }
    await new Promise(resolve => setTimeout(resolve, interval))
  }
  throw new Error('异步任务轮询超时，请稍后重试')
}
