import preset from '../../examples/main_case.json' with { type: 'json' }
import { apiSections } from './report.js'

const el = id => document.getElementById(id)
const all = query => document.querySelectorAll(query)
const escape = s => String(s ?? 'N/A').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
const badge = (label, tone = '') => `<span class="badge ${tone}">${escape(label)}</span>`
const percent = x => Number.isFinite(x) ? `${+(x * 100).toFixed(2)}%` : 'N/A'
const money = x => Number.isSafeInteger(x) ? `¥${(x / 100).toLocaleString('zh-CN', {minimumFractionDigits: 2})}` : 'N/A'

export function bind({load, run, retest, reset, download}) {
  el('load').onclick = () => load()
  el('sandbox').onsubmit = event => {
    event.preventDefault()
    run()
  }
  el('retest').onclick = () => retest()
  el('mode').onchange = () => reset()
  el('sandbox').oninput = () => reset()
  for (const button of all('[data-format]')) button.onclick = () => download(button.dataset.format)
}

export function setInput({raw_rule_text, business_params, random_seed}) {
  el('rules').value = raw_rule_text
  el('amount').value = business_params.average_order_value_cents / 100
  el('cost').value = business_params.cost_ratio_bps / 100
  el('orders').value = business_params.expected_orders
  el('budget').value = business_params.budget_cap_cents / 100
  el('seed').value = random_seed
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
  if (el('mode').value === 'api') return { input: null, mode: 'api', base: el('base').value.trim() }
  const raw_rule_text = el('rules').value.trim()
  if (!raw_rule_text) throw new Error('请输入促销规则或加载案例')
  const business_params = {
    average_order_value_cents: number('amount', '客单价', true, 1),
    cost_ratio_bps: number('cost', '成本比例', true, 0, 10000),
    expected_orders: number('orders', '预计单量', false, 1),
    budget_cap_cents: number('budget', '预算上限', true)
  }
  const input = {scenario_type: 'ecommerce_promo', raw_rule_text, business_params, random_seed: number('seed', '随机种子', false)}
  return {input, mode: el('mode').value, base: el('base').value.trim()}
}

function rules(a) {
  if (!a) return ''
  const list = (items, label) => items?.length ? `<h3>${label}</h3>${items.map(t => `<p>${escape(t)}</p>`).join('')}` : ''
  return `<h3>规则解析</h3>${a.parsed_rules?.map(r => `<p>${badge(r.rule_id)} ${escape(r.text)}</p>`).join('') || '暂无规则'}
    ${list(a.assumptions, '输入假设')}${list(a.unknowns, '待确认项')}`
}

function finding(v) {
  const level = {high: '高危', medium: '中危', low: '低危'}[v.severity]
  const proof = v.proof?.tool ? `<details><summary>MCP 计算轨迹 · ${escape(v.proof.tool)}</summary><pre>${escape(JSON.stringify(v.proof, null, 2))}</pre></details>` : ''
  return `<article>${badge(level, v.severity)} ${badge(v.rule_id)} ${v.status === 'verified' ? badge('已验证', 'good') : badge('候选风险 · 未验证', 'medium')}
    <h4>${escape(v.title)}</h4><p>前置条件：${escape(v.precondition)}</p>
    <ol>${v.steps?.map(s => `<li>${escape(s)}</li>`).join('')}</ol>${proof}</article>`
}

function feed(a, r, verdict) {
  if (!a) return ''
  const patches = a.blue_patches?.map(p => `<article>${badge(p.target_rule_id)}<del>− ${escape(p.before_text)}</del><ins>＋ ${escape(p.after_text)}</ins></article>`).join('')
  const summary = r ? `<h3>回归复测 ${badge(verdict, verdict === '复测通过' ? 'good' : 'medium')}</h3>
    <p>${escape(r.retest_summary ?? r.message)}</p><p>剩余风险：${escape(r.remaining_vulnerabilities?.length)}</p>${r.remaining_vulnerabilities?.map(finding).join('') ?? ''}` : ''
  return `<p>${escape(a.scenario_id)} · ${escape(a.rule_version)}${r ? ` → ${escape(r.rule_version)}` : ''}</p>
    ${[a.message, r?.message, a.trace_ref, r?.trace_ref].filter(Boolean).map(s => `<p>${escape(s)}</p>`).join('')}
    ${summary}<h3>风险证据</h3>${a.vulnerabilities?.map(finding).join('') || '暂无风险条目，不能据此判定安全'}
    <h3>补丁 Diff</h3>${patches || '暂无可应用补丁'}`
}

function curve(before = [], after = []) {
  const length = Math.max(before.length, after.length)
  const peak = [...before, ...after].reduce((max, x) => Math.max(max, x), 0)
  if (!length) return '<div class="plot">暂无曲线数据</div>'
  const lines = [before, after].map((series, i) => {
    const points = series.map((y, x) => `${4 + 292 * x / Math.max(length - 1, 1)},${88 - 81 * y / (peak || 1)}`)
    return points.length ? `<polyline stroke="${i ? '#02846b' : '#3459e6'}" points="${points.join(' ')} ${points.at(-1)}"/>` : ''
  })
  return `<small>${money(peak)}</small><svg class="plot" role="img" aria-label="逐小时模拟资金敞口" viewBox="0 0 300 92">${lines.join('')}</svg><small>0 元 · 共 ${length} 小时</small>`
}

function metrics(a, r) {
  const row = (title, before, after) => `<div class="row"><span>${title}</span><b>${escape(before)}</b><b>${escape(after)}</b></div>`
  const parts = {exposure: '资金敞口 35%', exploitability: '可利用性 25%', impact: '影响范围 20%', confidence: '证据可信度 20%'}
  const reduction = a?.max_loss_before_cents > 0 && r?.max_loss_after_cents != null ? r.exposure_reduction_rate : null
  return `${row('BRS 风险分', '补丁前', '补丁后')}${row('总分 / 100', a?.brs_score_before, r?.brs_score_after)}
    <details><summary>分项与权重</summary>${Object.entries(parts).map(([key, name]) => row(name, a?.brs_components_before?.[key], r?.brs_components_after?.[key])).join('')}</details>
    <h3>模拟资金敞口</h3><p>按参数估算，不代表实际损失</p>
    ${curve(a?.hourly_loss_curve_before ?? [], r?.hourly_loss_curve_after ?? [])}
    <p class="before">补丁前峰值 <b>${money(a?.max_loss_before_cents)}</b></p><p class="after">补丁后峰值 <b>${money(r?.max_loss_after_cents)}</b></p>
    <div class="pair"><span>敞口收敛率<b>${percent(reduction)}</b></span><span>UX 保留度<b>${percent(r?.ux_preservation_score)}</b></span></div>
    ${r ? `<p>正常样本保留 ${escape(r.normal_user_scenarios_preserved)} / ${escape(r.normal_user_scenarios_total)} · MVP 阈值 80%</p>` : ''}`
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

export function render({mode, input, attack: a, retest: r, error, progress}) {
  const busy = Boolean(progress)
  const mock = mode === 'mock'
  const review = (r ?? a)?.status === 'needs_review' || (!mock && r && !r.result.retest_passed)
  const verdict = review ? '需人工复核' : !mock && r ? '复测通过' : {passed: '复测通过', failed: '复测未通过', needs_review: '需人工复核'}[r?.retest_status]
  const status = progress || (error ? '执行失败' : verdict || (a ? '评估完成' : '待启动'))
  el('notice').textContent = mock ? 'Mock 模拟 · 固定演示数据，未调用真实服务' : '后端 API · 确定性计算，未调用 AgentArts'
  el('endpoint').hidden = el('fixed').hidden = mock
  el('editable').hidden = el('load').hidden = !mock
  el('status').textContent = status
  el('status').className = `badge ${error ? 'high' : busy ? '' : review || verdict === '复测未通过' ? 'medium' : a ? 'good' : ''}`
  el('error').hidden = !error
  el('error').textContent = error || ''
  for (const control of all('select, input, textarea, button')) control.disabled = busy
  for (const button of all('[data-format]')) button.disabled = !a || busy
  el('retest').hidden = a?.status !== 'completed' || (mock ? !a.blue_patches?.length : a.evidence_status !== 'verified') || Boolean(r)
  el('empty').hidden = Boolean(a)
  el('prompt').textContent = progress || (error ? '评估未完成' : '等待启动攻防')
  el('hint').textContent = busy ? '正在等待评估结果' : error ? '请检查提示后重新启动' : '确认规则与参数后启动，查看风险证据和修补建议。'
  const steps = !mock ? ['主案例', '金额计算', '证据状态', '样例补丁', '回归复测'] : ['规则解析', '风险识别', '证据裁决', '补丁建议', '回归复测']
  const reached = !mock ? [true, a, a, a, r] : [a?.parsed_rules?.length, a?.vulnerabilities?.length, a?.vulnerabilities?.some(v => v.status === 'verified'), a?.blue_patches?.length, r]
  el('stages').innerHTML = steps.map((s, i) => `<li class="${reached[i] ? 'done' : ''}"><b>${i + 1}</b>${s}</li>`).join('')
  el('parsed').innerHTML = mock ? rules(a) : ''
  if (!mock) return renderApi(input, a, r)
  el('feed').innerHTML = feed(a, r, verdict)
  el('metrics').innerHTML = metrics(a, r)
}
