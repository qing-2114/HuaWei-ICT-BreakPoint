import { checkedReport } from './api.js'

const value = n => n ?? 'N/A'
const money = n => n == null ? 'N/A' : `¥${(n / 100).toFixed(2)}`
const percent = n => n == null ? 'N/A' : `${+(n * 100).toFixed(2)}%`
const line = s => String(value(s)).replace(/[\r\n]+/g, ' ').replace(/[\\`*_{}[\]()<>#!|~]/g, '\\$&')
const list = (items, render = line) => items?.length ? items.map(v => `- ${render(v)}`).join('\n') : '无记录'

export function refundLines(a) {
  if (!a) return []
  return [
    a.reason,
    `实付 ${money(a.paid_cents)}，实际退款 ${money(a.refund_cents)}`,
    `按实付分摊 ${money(a.allocated_cents)}，实际减分摊 ${money(a.allocation_delta_cents)}`,
    `按留存商品重算 ${money(a.recalculated_cents)}，实际减重算 ${money(a.recalculation_delta_cents)}`,
    `商家净额 ${money(a.merchant_net_cents)}，留存商品成本 ${money(a.retained_cost_cents)}，会计亏损 ${money(a.merchant_loss_cents)}`,
    '两种差额不能相加。未扣回优惠且退款超过分摊实付，并形成会计亏损，才确认该退款风险。'
  ]
}

export function scores(a, r) {
  const label = data => [data?.brs_version ?? '版本未知', data?.brs_basis ?? '来源未知'].join(' · ')
  const valid = (data, phase) => data?.brs_version === 'BRS-1.0' && data.brs_basis === 'normalized_deterministic' &&
    Number.isFinite(data['brs_score_' + phase]) && ['exposure', 'exploitability', 'impact', 'confidence']
      .every(k => Number.isFinite(data['brs_components_' + phase]?.[k]))
  const before = valid(a, 'before')
  const tested = r?.brs_score_after != null
  const compare = before && valid(r, 'after')
  const reason = compare ? '按相同公式和口径复算' : a?.brs_score_before == null
    ? '证据不足，未评分' : !before || tested ? '版本、来源或分项不完整或不一致，不作比较' : '等待复测'
  return { before: before ? a : null, after: compare ? r : null,
    label: label(a) + (tested && label(a) !== label(r) ? ' / ' + label(r) : '') + ' · ' + reason }
}

function finding(v) {
  const severity = { high: '高危', medium: '中危', low: '低危' }[v.severity] || '风险'
  const planNote = v.plan_id ? ` [${line(v.plan_id)}]` : ''
  const evWarn = v.status === 'verified' && (v.evidence_complete === false || !v.proof?.input) ? '（缺少复算输入）' : ''
  return `${line(v.rule_id)}${planNote} · ${severity} · ${v.status === 'conflict' ? '证据冲突' : v.status === 'verified' ? '已验证' : '候选风险'}${evWarn}：${line(v.title)}
  - 前置条件：${line(v.precondition)}
  - 步骤：${(v.steps || []).map(line).join(' → ') || 'N/A'}
  - MCP 证据：${line(v.proof?.tool)}，输入 ${line(JSON.stringify(v.proof?.input))}，输出 ${line(JSON.stringify(v.proof?.output))}`
}

export function markdown(state) {
  const { mode, input, attack, retest, error } = checkedReport(state)
  if (mode === 'api') {
    const sections = apiSections(input, attack, retest)
    return ['# BreakPoint 促销规则评估报告', ...Object.entries(sections).map(([name, lines]) => `## ${name}\n\n${list(lines)}`), line(error || '')].join('\n\n')
  }
  const a = attack ?? {}
  const r = retest ?? {}
  const score = scores(a, r)
  const p = input.business_params
  const verdict = r.status === 'needs_review' ? '需人工复核' : { passed: '通过', failed: '未通过', needs_review: '需人工复核' }[r.retest_status] ?? '未复测'
  const rate = a.max_loss_before_cents > 0 && r.max_loss_after_cents != null ? r.exposure_reduction_rate : null
  const sourceLabel = mode === 'mock'
    ? 'Mock 模拟数据，非真实验证'
    : mode === 'agentarts'
      ? `华为云 AgentArts（${line(a.source || 'AGENTARTS_CLOUD')}）`
      : `本地真实 MCP 工作流（${line(a.source || 'LOCAL_REAL_MCP')}）`
  const verification = a.independent_mcp?.length
    ? ['桥接服务独立 MCP 复算已匹配原画布回执。手动改写的补丁另计。', list(a.independent_mcp, item => line(JSON.stringify(item)))].join('\n')
    : ''
  const patches = r.rounds?.at(-1)?.patches ?? a.blue_patches
  return `# BreakPoint 促销规则评估报告

数据源：${sourceLabel}。资金敞口为基于输入参数的模拟估算，不代表真实损失。

场景：${line(a.scenario_id)} ｜ 规则版本：${line(a.rule_version)} → ${line(r.rule_version)} ｜ Trace：${line(a.trace_ref)} → ${line(r.trace_ref)}

${verification}

## 规则与模拟参数

${line(input.raw_rule_text)}

客单价 ${money(p.average_order_value_cents)} ｜ 成本比例 ${percent(p.cost_ratio_bps / 10000)} ｜ 预计单量 ${p.expected_orders} ｜ 预算上限 ${money(p.budget_cap_cents)} ｜ 随机种子 ${input.random_seed}

${list(a.parsed_rules, rule => `${line(rule.rule_id)}：${line(rule.text)}`)}

假设：${a.assumptions?.map(line).join('；') || '无记录'}

未知项：${a.unknowns?.map(line).join('；') || '无记录'}

## ${a.error?.code === 'EVIDENCE_CONFLICT' ? '冲突证据待复核' : '已验证漏洞与证据'}（${a.status === 'completed' ? '评估完成' : a.status === 'failed' ? '执行阻断' : '需人工复核'}）

${list(a.vulnerabilities, finding)}

${a.refund_audit ? '## 退款依据\n\n' + list(refundLines(a.refund_audit)) : ''}

## 候选风险（未证实）

${list(a.candidates, finding)}

## 补丁 Diff

${list(patches, patch => `${line(patch.target_rule_id)}${patch.plan_id ? ` [${line(patch.plan_id)}]` : ''}：${line(patch.before_text)} → ${line(patch.after_text)}`)}

${r.next_patches?.length ? '## 下一轮建议（尚未复测）\n\n' + list(r.next_patches, p => line(p.plan_id + ' · ' + p.after_text)) : ''}

## 复测：${verdict}${r.retest_mode === 'cloud_verified_replay' ? '（查看已完成复测）' : r.retest_mode === 'local_reverified_after_edit' ? '（手动修改后由本地重新计算）' : ''}

${line(r.retest_summary)}

- BRS 口径：${line(score.label)}
- BRS：${value(score.before?.brs_score_before)}${score.after ? ` → ${score.after.brs_score_after}` : ''}
- BRS 分项：${line(JSON.stringify(score.before?.brs_components_before))}${score.after ? ' → ' + line(JSON.stringify(score.after.brs_components_after)) : ''}
- 单笔模拟敞口基数（分）：${value(a.simulation_params?.loss_per_order_cents)} → ${value(r.simulation_params?.loss_per_order_cents)}
- 模拟敞口：${money(a.max_loss_before_cents)} → ${money(r.max_loss_after_cents)}，收敛率 ${percent(rate)}，精确基点 ${line(r.exposure_reduction_bps)}
- 小时序列（分）：${value(a.hourly_loss_curve_before?.join(', '))} → ${value(r.hourly_loss_curve_after?.join(', '))}
- 正常用户保留度：${percent(r.ux_preservation_score)}（${value(r.normal_user_scenarios_preserved)}/${value(r.normal_user_scenarios_total)}，MVP 阈值 ${percent(r.ux_threshold ?? 0.8)}）

## 逐轮验证证据

${list(r.rounds, group => `${line(group.version)} · 残留 ${group.remaining.map(line).join('、') || '无'}\n${list(group.results, row => `${line(row.plan_id)} · ${line(row.patch.before_text)} → ${line(row.patch.after_text)} · 商家亏损 ${money(row.simulation.merchant_loss_cents)}\n  - ${line(JSON.stringify(row.verify_proof))}\n  - ${line(JSON.stringify(row.simulation_proof))}`)}`)}

## 未完成项与剩余风险

${[error, a.error?.code, r.error?.code, a.message, r.message, !retest && '尚无复测结果'].filter(Boolean).map(line).join('；') || '无额外说明'}

${r.remaining_vulnerabilities == null ? '缺少残留明细' : r.remaining_vulnerabilities.length ? list(r.remaining_vulnerabilities, finding) : '已确认无残留'}
`
}

export function apiSections(input, attack, retest) {
  const c = input.calculation
  const a = attack?.result
  const r = retest?.result
  const e = a?.exposure
  const p = e?.simulation_parameters ?? input?.exposure
  const rules = c.promotion_rules.map(rule => {
    const labels = {
      threshold_off: `满 ${money(rule.threshold)} 减 ${money(rule.discount)}`,
      member_rate: `会员按 ${percent(rule.rate_bps / 10000)} 结算`,
      coupon: `${money(rule.amount)} 优惠券${rule.stackable ? '可叠加' : '不叠加'}`
    }
    return `${rule.rule_id} · ${labels[rule.type]}`
  })
  return {
    固定主案例: ['后端 API · 确定性计算，未调用 AgentArts。仅支持预设的部分退货案例。',
      `${input.scenario_id} · ${input.rule_version} · 退回 ${c.refund_sku}`,
      ...c.items.map(i => `${i.sku} · ${money(i.unit_price)} × ${i.quantity}，单件成本 ${money(i.cost)}`), ...rules],
    模拟参数: p ? [`单笔假设损失 ${money(p.loss_per_order_cents)}，与计算结果独立`,
      `${p.expected_orders} 单 · ${p.time_horizon_hours} 小时 · ${p.simulation_runs} 次模拟`,
      `难度 ${p.exploit_difficulty} · 预算上限 ${p.has_budget_cap ? money(p.budget_cap_cents) : '未设'} · 种子 ${p.random_seed}`,
      ...(p.exploit_success_rate_assumption == null ? [] : [`假设成功率 ${percent(p.exploit_success_rate_assumption)}`])] : [],
    计算证据: a ? [attack.evidence_status === 'verified' ? '已验证 · 退款超过分摊实付' : attack.evidence_status === 'review' ? '需人工复核' : '未复现',
      ...refundLines(attack.refund_audit),
      `实付 ${money(a.final_paid_cents)} · 退款 ${money(a.refund_cents)} · 商家净额 ${money(a.merchant_net_cents)}`,
      `商家损失 ${money(a.merchant_loss_cents)} · 超额退款 ${money(a.exploit_gain_cents)}`] : [],
    计算轨迹: [...a?.calculation_trace ?? [], ...r?.calculation_trace ?? []],
    输入假设: [...a?.assumptions ?? [], ...e?.assumptions ?? []],
    样例补丁: ['按退货商品原价退款，不扣回优惠。', '按保留商品重算优惠，扣回多享受的优惠。'],
    回归复测: r ? [`${retest.original_rule_version} → ${retest.patched_rule_version} · ${r.retest_passed && retest.status === 'completed' ? '复测通过' : '需人工复核'}`,
      `补丁${r.patch_effective ? '有效' : '未生效'} · 单笔商家损失 ${money(a.merchant_loss_cents)} → ${money(r.post_patch_loss_cents)}`,
      `剩余路径：${r.remaining_attack_paths.join('、') || '无'}`] : ['尚未复测'],
    正常用户: r ? [`UX 保留度 ${percent(r.ux_preservation_score)} · 阈值 ${percent(r.ux_threshold)}`,
      `正常样本保留 ${r.normal_user_scenarios_preserved} / ${r.normal_user_scenarios_total}（实付与退款均不变）`] : [],
    模拟资金敞口: e ? ['补丁前累计值，仅为参数化模拟，不代表实际损失。', `峰值 ${money(e.max_loss_cents)}`,
      `P50 ${money(e.p50_loss_cents)} · P95 ${money(e.p95_loss_cents)}`] : ['暂无模拟数据'],
    小时序列: e ? [`逐小时峰值（分）：${e.hourly_series.map(h => h.max_loss_cents).join(', ')}`] : []
  }
}
