import preset from '../../examples/main_case.json' with { type: 'json' }
import { checkedReport } from './api.js'
import { apiSections, refundLines, scores } from './report.js'

const el = id => document.getElementById(id)
const all = query => document.querySelectorAll(query)
const escape = s => String(s ?? 'N/A').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;')
const badge = (label, tone = '') => `<span class="badge ${tone}">${escape(label)}</span>`
const percent = x => Number.isFinite(x) ? `${+(x * 100).toFixed(2)}%` : 'N/A'
const money = x => Number.isSafeInteger(x) ? `¥${(x / 100).toLocaleString('zh-CN', { minimumFractionDigits: 2 })}` : 'N/A'

export function bind({ load, run, retest, reset, download, selectPreset, refreshRuntime, runBenchmark }) {
  el('load').onclick = () => load()
  el('sandbox').onsubmit = event => {
    event.preventDefault()
    run()
  }
  el('retest').onclick = () => retest()
  el('run-benchmark').onclick = () => runBenchmark()
  el('mode').onchange = () => {
    reset()
    refreshRuntime()
  }
  el('base').onchange = refreshRuntime
  el('preset').onchange = event => selectPreset(event.target.value)
  el('sandbox').oninput = event => {
    if (event.target.id === 'preset') return
    reset()
  }
  for (const button of all('[data-format]')) button.onclick = () => download(button.dataset.format)
}

export function renderPresets(presets, activeId) {
  const select = el('preset')
  if (!presets.length) return
  select.innerHTML = presets.map(item =>
    `<option value="${escape(item.id)}"${item.id === activeId ? ' selected' : ''}>[${escape(item.category)}] ${escape(item.name)}</option>`
  ).join('')
  const current = presets.find(item => item.id === activeId) || presets[0]
  el('preset-desc').textContent = current?.description || ''
}

export function setInput({ raw_rule_text, business_params, random_seed, synthetic_state }) {
  el('rules').value = raw_rule_text
  el('amount').value = business_params.average_order_value_cents / 100
  el('cost').value = business_params.cost_ratio_bps / 100
  el('orders').value = business_params.expected_orders
  el('budget').value = business_params.budget_cap_cents / 100
  el('seed').value = random_seed
  const stateEl = el('synthetic-state')
  stateEl.value = synthetic_state ? JSON.stringify(synthetic_state, null, 2) : ''
  el('state-box').open = Boolean(synthetic_state)
}

function number(id, name, decimal, min = 0, max = Number.MAX_SAFE_INTEGER) {
  const raw = el(id).value.trim()
  const [whole, fraction = ''] = raw.split('.')
  const value = Number(decimal ? whole + fraction.padEnd(2, '0') : whole)
  const valid = decimal ? /^\d+(\.\d{1,2})?$/.test(raw) : /^\d+$/.test(raw)
  if (!valid || !Number.isSafeInteger(value) || value < min || value > max) {
    el(id).focus()
    throw new Error(`${name}请输入${min ? '正' : '非负'}${decimal ? '数，最多两位小数' : '整数'}${id === 'cost' ? '，不得超过 100%' : ''}`)
  }
  return value
}

export function read() {
  const mode = el('mode').value
  const base = el('base').value.trim()
  if (mode === 'api') return { input: null, mode, base }
  const raw_rule_text = el('rules').value.trim()
  if (!raw_rule_text) throw new Error('请输入促销规则或加载案例')
  const business_params = {
    average_order_value_cents: number('amount', '客单价', true, 1),
    cost_ratio_bps: number('cost', '成本比例', true, 0, 10000),
    expected_orders: number('orders', '预计单量', false, 1),
    budget_cap_cents: number('budget', '预算上限', true)
  }
  let synthetic_state = null
  const rawState = el('synthetic-state').value.trim()
  if (rawState) {
    try {
      const parsed = JSON.parse(rawState)
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('invalid')
      synthetic_state = parsed
    } catch {
      el('state-box').open = true
      el('synthetic-state').focus()
      throw new Error('合成状态参数必须是合法的 JSON 对象')
    }
  }
  const input = {
    scenario_type: 'ecommerce_promo',
    raw_rule_text,
    business_params,
    random_seed: number('seed', '随机种子', false)
  }
  if (synthetic_state) input.synthetic_state = synthetic_state
  return { input, mode, base }
}

function rules(a) {
  if (!a) return ''
  const list = (items, label) => items?.length ? `<h3>${label}</h3>${items.map(t => `<p>${escape(t)}</p>`).join('')}` : ''
  const kbEntries = a.knowledge && typeof a.knowledge === 'object' ? Object.entries(a.knowledge) : []
  const kbBlock = kbEntries.length
    ? `<h3>知识库检索</h3><div class="tag-row">${kbEntries.map(([k, v]) => {
      const ids = Array.isArray(v) ? v : (v?.accepted || v?.embedded_fallback || [])
      return badge(`KB-${k}: ${ids.length ? ids.join(',') : '无命中'}`)
    }).join('')}</div>`
    : ''
  return `<h3>规则解析</h3>${a.parsed_rules?.map(r => `<p>${badge(r.rule_id)} ${escape(r.text)}</p>`).join('') || '<p>暂无规则</p>'}
    ${kbBlock}${list(a.assumptions, '输入假设')}${list(a.unknowns, '待确认项')}`
}

function finding(v) {
  const level = { high: '高危', medium: '中危', low: '低危' }[v.severity] || '风险'
  const proof = v.proof?.tool ? `<details><summary>MCP 计算轨迹 · ${escape(v.proof.tool)}</summary><pre>${escape(JSON.stringify(v.proof, null, 2))}</pre></details>` : ''
  const gap = v.missing_evidence_code ? badge(v.missing_evidence_code, 'medium') : ''
  const planBadge = v.plan_id ? badge(v.plan_id) : ''
  const incomplete = v.status === 'verified' && (v.evidence_complete === false || !v.proof?.input)
    ? badge(v.evidence_gaps?.[0] || '缺少复算输入', 'high')
    : ''
  return `<article>${badge(level, v.severity)} ${badge(v.rule_id)} ${planBadge} ${v.status === 'conflict' ? badge('证据冲突', 'high') : v.status === 'verified' ? badge('已验证', 'good') : badge('候选风险 · 未验证', 'medium')} ${gap} ${incomplete}
    <h4>${escape(v.title)}</h4><p>前置条件：${escape(v.precondition)}</p>
    <ol>${v.steps?.map(s => `<li>${escape(s)}</li>`).join('') || ''}</ol>${proof}</article>`
}

function feed(a, r, verdict) {
  if (!a) return ''
  const activePatches = r?.rounds?.at(-1)?.patches ?? a.blue_patches
  const renderPatches = items => items?.map(p => `<article>${badge(p.target_rule_id)}${p.plan_id ? ` ${badge(p.plan_id)}` : ''}${p.operation ? ` ${badge(p.operation)}` : ''}<del>− ${escape(p.before_text)}</del><ins>＋ ${escape(p.after_text)}</ins>${p.mechanism ? `<p>机制：${escape(p.mechanism)}</p>` : ''}</article>`).join('')
  const roundLabel = r?.round_count != null ? ` · 轮次 ${r.round_count}/${r.max_rounds ?? 2}` : ''
  const modeTag = r?.retest_mode === 'cloud_verified_replay'
    ? ` ${badge('查看已完成复测', 'good')}`
    : r?.retest_mode === 'local_reverified_after_edit'
      ? ` ${badge('修改后本地重算复测', 'medium')}`
      : ''
  const summary = r ? `<h3>回归复测 ${badge(verdict, verdict === '复测通过' ? 'good' : 'medium')}${modeTag}${escape(roundLabel)}</h3>
    <p>${escape(r.retest_summary ?? r.message)}</p><p>剩余风险：${r.remaining_vulnerabilities == null ? '缺少残留明细' : r.remaining_vulnerabilities.length || '已确认无残留'}</p>${r.remaining_vulnerabilities?.map(finding).join('') ?? ''}
    ${r.rounds?.map(group => group.results.map(row => `<details><summary>${escape(group.version)} · ${escape(row.plan_id)} · 商家亏损 ${money(row.simulation.merchant_loss_cents)}</summary><pre>${escape(JSON.stringify({ patch: row.patch, verify: row.verify_proof, simulation: row.simulation_proof }, null, 2))}</pre></details>`).join('')).join('') ?? ''}` : ''
  const errorBox = (r?.error || a.error) ? `<article class="high"><strong>${escape((r?.error || a.error).code)}</strong><p>${escape((r?.error || a.error).message || '流程终止或转人工复核')}</p></article>` : ''
  const candidates = a.candidates?.length ? `<h3>候选风险（未证实）</h3>${a.candidates.map(finding).join('')}` : ''
  const metaTags = [a.source, a.scenario_id, `${a.rule_version}${r ? ` → ${r.rule_version}` : ''}`, a.trace_ref].filter(Boolean)
  return `<div class="tag-row">${metaTags.map(t => badge(t)).join('')}</div>
    ${errorBox}${[a.message, r?.message].filter(Boolean).map(s => `<p>${escape(s)}</p>`).join('')}
    ${summary}<h3>${a.error?.code === 'EVIDENCE_CONFLICT' ? '冲突证据待复核' : '已验证漏洞证据'}</h3>${a.vulnerabilities?.map(finding).join('') || '<p>暂无已证实漏洞，不能据此判定安全</p>'}
    ${candidates}<h3>补丁 Diff</h3>${renderPatches(activePatches) || '<p>暂无可应用补丁</p>'}
    ${r?.next_patches?.length ? '<h3>下一轮建议（尚未复测）</h3>' + renderPatches(r.next_patches) : ''}`
}

function curve(before = [], after = []) {
  const length = Math.max(before.length, after.length)
  const peak = [...before, ...after].reduce((max, x) => Math.max(max, x), 0)
  if (!length) return '<div class="plot">暂无逐小时敞口曲线数据（不填充 Mock 数据）</div>'
  const lines = [before, after].map((series, i) => {
    const points = series.map((y, x) => `${4 + 292 * x / Math.max(length - 1, 1)},${88 - 81 * y / (peak || 1)}`)
    return points.length ? `<polyline stroke="${i ? '#02846b' : '#3459e6'}" points="${points.join(' ')} ${points.at(-1)}"/>` : ''
  })
  return `<small>${money(peak)}</small><svg class="plot" role="img" aria-label="逐小时模拟资金敞口" viewBox="0 0 300 92">${lines.join('')}</svg><small>0 元 · 共 ${length} 小时</small>`
}

function metrics(a, r) {
  const row = (title, before, after) => `<div class="row"><span>${title}</span><b>${escape(before)}</b><b>${escape(after)}</b></div>`
  const parts = { exposure: '资金敞口 35%', exploitability: '可利用性 25%', impact: '影响范围 20%', confidence: '证据可信度 20%' }
  const reduction = a?.max_loss_before_cents > 0 && r?.max_loss_after_cents != null ? r.exposure_reduction_rate : null
  const bpsText = r?.exposure_reduction_bps != null ? `${r.exposure_reduction_bps} bps` : 'N/A'
  const tools = [...(a?.tool_calls || []), ...(r?.tool_calls || [])]
  const receipts = a?.independent_mcp
  const verification = Array.isArray(receipts) && receipts.length
    ? `<details><summary>桥接服务独立 MCP 复算一致（${receipts.length} 次）</summary><p>核对画布返回的原始计划与各轮补丁。手动修改后的本地复测另计。</p><pre>${escape(JSON.stringify(receipts, null, 2))}</pre></details>`
    : ''
  const ledger = tools.length
    ? `<details><summary>确定性工具调用记录（${tools.length}）</summary><div class="tag-row">${tools.map(t => badge(`${t.tool}: ${t.status}`, t.status === 'ok' ? 'good' : 'medium')).join('')}</div></details>`
    : ''
  const score = scores(a, r)
  return `<p>${escape(score.label)}</p>${row('BRS 风险分', '补丁前', '补丁后')}${row('总分 / 100', score.before?.brs_score_before, score.after?.brs_score_after)}
    <details><summary>分项与权重</summary>${Object.entries(parts).map(([key, name]) => row(name, score.before?.brs_components_before?.[key], score.after?.brs_components_after?.[key])).join('')}</details>
    <h3>模拟资金敞口</h3><p>${escape(a?.disclaimer || '按参数估算，不代表实际损失')}</p>
    ${a?.loss_source ? row('单笔模拟敞口基数', money(a.simulation_params?.loss_per_order_cents), money(r?.simulation_params?.loss_per_order_cents)) : ''}
    ${curve(a?.hourly_loss_curve_before ?? [], r?.hourly_loss_curve_after ?? [])}
    <p class="before">补丁前峰值 <b>${money(a?.max_loss_before_cents)}</b></p><p class="after">补丁后峰值 <b>${money(r?.max_loss_after_cents)}</b></p>
    <div class="pair"><span>敞口收敛率<b>${percent(reduction)}</b><small>精确基点 ${escape(bpsText)}</small></span><span>UX 保留度<b>${percent(r?.ux_preservation_score)}</b></span></div>
    ${r ? `<p>正常样本保留 ${escape(r.normal_user_scenarios_preserved)} / ${escape(r.normal_user_scenarios_total)} · MVP 阈值 ${percent(r.ux_threshold ?? 0.8)}</p>` : ''}
    ${ledger}${verification}`
}

function renderApi(input, a, r) {
  const sections = apiSections(input ?? preset, a, r)
  const block = name => sections[name].length ? `<h3>${name}</h3>${sections[name].map(s => `<p>${escape(s)}</p>`).join('')}` : ''
  const [before, after] = sections.样例补丁
  const exposure = a?.result.exposure
  el('fixed').innerHTML = block('固定主案例') + block('模拟参数')
  el('feed').innerHTML = a ? `${block('计算证据')}
    <details><summary>计算轨迹与假设</summary>${block('计算轨迹')}${block('输入假设')}</details>
    <h3>样例补丁 Diff</h3><del>− ${escape(before)}</del><ins>＋ ${escape(after)}</ins>${block('回归复测')}` : ''
  el('metrics').innerHTML = block('正常用户') + block('模拟资金敞口') + curve(exposure?.hourly_series.map(h => h.max_loss_cents)) +
    (exposure ? `<details><summary>每小时峰值（分）</summary>${block('小时序列')}</details>` : '')
}

function renderStages(mode, a, r) {
  const activeStages = r?.stage_statuses || a?.stage_statuses
  if (activeStages?.length) {
    el('stages').innerHTML = activeStages.map((s, i) => `<li class="${escape(s.status)}"><b>${i + 1}</b>${escape(s.name)}</li>`).join('')
    return
  }
  const isApi = mode === 'api'
  const steps = isApi ? ['主案例', '金额计算', '证据状态', '样例补丁', '回归复测'] : ['规则解析', '红军攻击', '裁判裁决', '蓝军补丁', '回归复测']
  const reached = isApi
    ? [true, a, a, a, r]
    : [a?.parsed_rules?.length, a?.vulnerabilities?.length || a?.candidates?.length, a?.vulnerabilities?.some(v => v.status === 'verified'), a?.blue_patches?.length, r]
  el('stages').innerHTML = steps.map((s, i) => `<li class="${reached[i] ? 'done' : ''}"><b>${i + 1}</b>${s}</li>`).join('')
}

export function renderRuntimeBadge(mode, runtimeInfo) {
  const node = el('runtime-badge')
  if (mode === 'mock') {
    node.textContent = '离线 Mock'
    node.className = 'badge medium'
    return
  }
  if (!runtimeInfo) {
    node.textContent = '后端待连接'
    node.className = 'badge medium'
    return
  }
  if (mode === 'agentarts') {
    if (runtimeInfo.agentarts?.independent_mcp === 'invalid') {
      node.textContent = 'AgentArts 独立复算配置不完整'
      node.className = 'badge high'
    } else if (runtimeInfo.agentarts?.configured) {
      node.textContent = `AgentArts 已配置 (${runtimeInfo.agentarts.endpoint_host})`
      if (runtimeInfo.agentarts.independent_mcp === 'configured') node.textContent += ' · 独立 MCP 已配置'
      node.className = 'badge good'
    } else {
      node.textContent = 'AgentArts 凭证未配置（仅服务端管理）'
      node.className = 'badge medium'
    }
    return
  }
  const release = runtimeInfo.release_version ? 'v' + runtimeInfo.release_version + ' · ' : ''
  node.textContent = `${release}MCP 引擎就绪 · ${runtimeInfo.local_mcp?.engine || '0.1.0'}`
  node.className = 'badge good'
}

function renderBenchmark(data) {
  if (!data) return '<p>点击「运行全套基准」验证全部 15 组预置案例的 §7.2 核心指标与复算一致性。</p>'
  const m = data.metrics
  const rows = data.cases.map(c => `<p>${badge(c.category)} ${escape(c.id)} · ${escape(c.retest_status === 'not_run' ? c.attack_status : c.retest_status)}${c.error_code ? ` (${escape(c.error_code)})` : ''}</p>`).join('')
  return `<div class="pair"><span>证据完整率<b>${percent(m.evidence_completeness_rate)}</b><small>${m.evidence_complete_count}/${m.verified_total}</small></span><span>复算一致率<b>${percent(m.evidence_recalc_match_rate)}</b><small>${m.evidence_recalc_match_count}/${m.verified_total}</small></span></div>
    <p>回归通过率 ${percent(m.regression_pass_rate)}（${m.regression_passed_count}/${m.patchable_total}） · 漏洞复现率 ${percent(m.reproduction_rate)}（${m.verified_total}/${m.total_findings}） · 最低 UX ${percent(m.min_ux_preservation_score)} · 可复现性 ${m.reproducibility_verified ? badge('一致', 'good') : badge('异常', 'high')}</p>
    <details><summary>展开 ${data.preset_count} 组基准明细</summary>${rows}</details>`
}

export function render(state) {
  const { mode, input, attack: a, retest: r, error, progress, runtimeInfo, benchmark } = checkedReport(state)
  const busy = Boolean(progress)
  const isApi = mode === 'api'
  const isMock = mode === 'mock'
  const isCloud = mode === 'agentarts'
  const review = (r ?? a)?.status === 'needs_review' || (isApi && (a?.evidence_status === 'review' || (r && !r.result.retest_passed)))
  const failed = (r ?? a)?.status === 'failed'
  const verdict = failed ? '执行阻断' : review ? '需人工复核' : isApi && r ? '复测通过' : { passed: '复测通过', failed: '复测未通过', needs_review: '需人工复核' }[r?.retest_status]
  const status = progress || (error ? '执行失败' : verdict || (a ? '评估完成' : '待启动'))
  const notices = {
    chaos: '本地真实 MCP + 五角色编排 · 支持全部 18 项攻击与两轮有界复测',
    agentarts: '华为云 AgentArts 云端工作流 · 经后端桥接异步调用，密钥不入浏览器',
    api: '同步计算 API v1 · 确定性固定主案例',
    mock: 'Mock 模拟 · 固定演示数据，未调用真实服务'
  }
  el('notice').textContent = notices[mode] || ''
  renderRuntimeBadge(mode, runtimeInfo)
  el('endpoint').hidden = isMock
  el('fixed').hidden = !isApi
  el('editable').hidden = isApi
  el('preset-wrap').hidden = el('preset-desc').hidden = isApi || isMock
  el('benchmark-wrap').hidden = isApi || isMock
  el('benchmark').innerHTML = isApi || isMock ? '' : renderBenchmark(benchmark)
  el('load').hidden = isApi
  el('state-box').hidden = isApi || isMock
  el('status').textContent = status
  el('status').className = `badge ${error || failed ? 'high' : busy ? '' : review || verdict === '复测未通过' ? 'medium' : a ? 'good' : ''}`
  el('error').hidden = !error
  el('error').textContent = error || ''
  for (const control of all('select, input, textarea, button')) control.disabled = busy
  for (const button of all('[data-format]')) button.disabled = !a || busy
  const canRound1 = isApi
    ? (a?.status === 'completed' && a.evidence_status === 'verified' && !r)
    : isMock
      ? (a?.status === 'completed' && Boolean(a.blue_patches?.length) && !r)
      : (Boolean(a?.can_retest) && !r)
  const canRound2 = !isApi && !isMock && Boolean(r?.can_retry)
  const retestBtn = el('retest')
  retestBtn.hidden = !(canRound1 || canRound2)
  retestBtn.textContent = canRound2 ? '应用第 2 轮建议并复测'
    : isCloud && a?.mcp_verification ? '查看画布已完成的 ' + a.mcp_verification.rounds + ' 轮复测' : '应用补丁并复测'
  el('empty').hidden = Boolean(a)
  el('prompt').textContent = progress || (error ? '评估未完成' : '等待启动攻防')
  el('hint').textContent = busy
    ? (isCloud ? '正在通过后端桥接异步调用 AgentArts 云端工作流' : '正在执行确定性算账与攻防评估')
    : error
      ? '请检查提示后重新启动'
      : '选择预置场景或自定义规则与参数后启动攻防。'
  renderStages(mode, a, r)
  el('parsed').innerHTML = isApi ? '' : rules(a)
  if (isApi) return renderApi(input, a, r)
  const audit = a?.refund_audit
    ? '<h3>退款依据</h3>' + refundLines(a.refund_audit).map(t => `<p>${escape(t)}</p>`).join('') : ''
  el('feed').innerHTML = audit + feed(a, r, verdict)
  el('metrics').innerHTML = metrics(a, r)
}
