const clauses = ['满 300 元减 50 元。', '会员享 88 折，直播券抵 20 元。', '支持部分退货。']
export const example = {
  scenario_type: 'ecommerce_promo', raw_rule_text: clauses.join('\n'),
  business_params: { average_order_value_cents: 30000, cost_ratio_bps: 6000, expected_orders: 10000, budget_cap_cents: 50000000 },
  random_seed: 20261212
}
export function matches(input) {
  return input.raw_rule_text === example.raw_rule_text && input.random_seed === example.random_seed &&
    Object.entries(example.business_params).every(([key, value]) => input.business_params[key] === value)
}
const scenario_id = 'DEMO-001'
const pending = {
  rule_id: 'R2', title: '优惠叠加顺序待确认', severity: 'medium', status: 'candidate',
  precondition: '会员与直播券同时适用', steps: ['核对优惠互斥关系和结算顺序']
}
export const attack = {
  scenario_id, rule_version: 'v1', status: 'completed',
  parsed_rules: clauses.map((text, i) => ({ rule_id: `R${i + 1}`, text })),
  assumptions: ['固定样例：退款样本仅使用满减，金额以分计。', '预算仅用于模拟，曲线为 12 小时示例。'],
  unknowns: ['单用户参与上限、预算耗尽后的处理方式未约定。'],
  vulnerabilities: [{
    rule_id: 'R3', title: '部分退货未重算满减', severity: 'high', status: 'verified',
    precondition: '活动按原价退款，未扣回优惠（演示假设）', steps: ['对照退款前后保留商品金额', '核对保留商品应付与实际净支付'],
    proof: { tool: 'simulate_promo_exploit', input: { order_cents: 30000, discount_cents: 5000, returned_cents: 10000 },
      output: { paid_cents: 25000, refund_cents: 10000, expected_net_cents: 20000, actual_net_cents: 15000 } }
  }, pending],
  blue_patches: [{ target_rule_id: 'R3', before_text: clauses[2], after_text: '支持部分退货。按保留商品重算满减，从退款中扣回不再适用的优惠。' }],
  brs_basis: 'mock', brs_version: 'DEMO-1.0',
  brs_components_before: { exposure: 80, exploitability: 80, impact: 60, confidence: 90 }, brs_score_before: 78,
  max_loss_before_cents: 1200000, hourly_loss_curve_before: [0,65000,170000,205000,310000,520000,560000,690000,910000,980000,1020000,1200000]
}
export const retest = {
  scenario_id, rule_version: 'v2', original_rule_version: 'v1', status: 'completed', retest_status: 'passed',
  retest_summary: '原退款样本重算后净支付为 200 元。优惠叠加仍需确认。', patch_effective: true,
  remaining_vulnerabilities: [pending], normal_user_scenarios_total: 10, normal_user_scenarios_preserved: 9, ux_preservation_score: 0.9,
  brs_basis: 'mock', brs_version: 'DEMO-1.0',
  brs_components_after: { exposure: 10, exploitability: 10, impact: 20, confidence: 80 }, brs_score_after: 26,
  max_loss_after_cents: 120000, exposure_reduction_rate: 0.9, hourly_loss_curve_after: [0,8000,16000,25000,27000,42000,57000,76000,80000,92000,105000,120000]
}
