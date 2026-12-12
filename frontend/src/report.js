const value = n => n ?? 'N/A'
const money = n => n == null ? 'N/A' : `¥${(n / 100).toFixed(2)}`
const percent = n => n == null ? 'N/A' : `${+(n * 100).toFixed(2)}%`
const line = s => String(value(s)).replace(/[\r\n]+/g, ' ').replace(/[\\`*_{}[\]()<>#!|~]/g, '\\$&')
const list = (items, render = line) => items?.length ? items.map(v => `- ${render(v)}`).join('\n') : '无记录'

function finding(v) {
  const severity = { high: '高危', medium: '中危', low: '低危' }[v.severity]
  return `${line(v.rule_id)} · ${severity} · ${v.status === 'verified' ? '已验证' : '候选风险'}：${line(v.title)}
  - 前置条件：${line(v.precondition)}
  - 步骤：${v.steps.map(line).join(' → ') || 'N/A'}
  - MCP 证据：${line(v.proof?.tool)}，输入 ${line(JSON.stringify(v.proof?.input))}，输出 ${line(JSON.stringify(v.proof?.output))}`
}

export function markdown({ mode, input, attack, retest, error }) {
  const a = attack ?? {}
  const r = retest ?? {}
  const p = input.business_params
  const verdict = r.status === 'needs_review' ? '需人工复核' : { passed: '通过', failed: '未通过', needs_review: '需人工复核' }[r.retest_status] ?? '未复测'
  const rate = a.max_loss_before_cents > 0 && r.max_loss_after_cents != null ? (a.max_loss_before_cents - r.max_loss_after_cents) / a.max_loss_before_cents : null
  return `# BreakPoint 促销规则评估报告

数据源：${mode === 'mock' ? 'Mock 模拟数据，非真实验证' : '后端 API'}。资金敞口为基于输入参数的模拟估算，不代表真实损失。

场景：${line(a.scenario_id)} ｜ 规则版本：${line(a.rule_version)} → ${line(r.rule_version)} ｜ Trace：${line(a.trace_ref)} → ${line(r.trace_ref)}

## 规则与模拟参数

${line(input.raw_rule_text)}

客单价 ${money(p.average_order_value_cents)} ｜ 成本比例 ${percent(p.cost_ratio_bps / 10000)} ｜ 预计单量 ${p.expected_orders} ｜ 预算上限 ${money(p.budget_cap_cents)} ｜ 随机种子 ${input.random_seed}

${list(a.parsed_rules, rule => `${line(rule.rule_id)}：${line(rule.text)}`)}

假设：${a.assumptions?.map(line).join('；') || '无记录'}

未知项：${a.unknowns?.map(line).join('；') || '无记录'}

## 风险与证据（${a.status === 'completed' ? '评估完成' : '需人工复核'}）

${list(a.vulnerabilities, finding)}

## 补丁 Diff

${list(a.blue_patches, patch => `${line(patch.target_rule_id)}：${line(patch.before_text)} → ${line(patch.after_text)}`)}

## 复测：${verdict}

${line(r.retest_summary)}

- BRS：${value(a.brs_score_before)} → ${value(r.brs_score_after)}
- BRS 分项：${line(JSON.stringify(a.brs_components_before))} → ${line(JSON.stringify(r.brs_components_after))}
- 模拟敞口：${money(a.max_loss_before_cents)} → ${money(r.max_loss_after_cents)}，收敛率 ${percent(rate)}
- 小时序列（分）：${value(a.hourly_loss_curve_before?.join(', '))} → ${value(r.hourly_loss_curve_after?.join(', '))}
- 正常用户保留度：${percent(r.ux_preservation_score)}（${value(r.normal_user_scenarios_preserved)}/${value(r.normal_user_scenarios_total)}，MVP 阈值 80%）

## 未完成项与剩余风险

${[error, a.message, r.message, !retest && '尚无复测结果'].filter(Boolean).map(line).join('；') || '无额外说明'}

${list(r.remaining_vulnerabilities, finding)}
`
}
