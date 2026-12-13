import { test, expect } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import { attack, retest, example } from '../src/mock.js'

const fits = async page => expect(await page.locator('body').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true)
async function save(page, format) {
  const pending = page.waitForEvent('download')
  await page.locator(`[data-format=${format}]`).click()
  return readFile(await (await pending).path(), 'utf8')
}

test.beforeEach(async ({ page }) => {
  page.on('pageerror', error => { throw error })
  await page.goto('/')
  await expect(page.locator('#status')).toHaveText('待启动')
})

test('主商品成本与表单不符或存在待复核角色时禁止复测与导出', async ({ page }) => {
  for (const cost of [64, 60]) {
    await page.selectOption('#preset', 'promo-demo-001')
    await page.fill('#cost', String(cost))
    await page.route('**/api/v1/chaos/attack', async route => {
      const body = route.request().postDataJSON()
      expect(body.business_params.cost_ratio_bps).toBe(cost * 100)
      body.business_params.cost_ratio_bps = 6000
      const response = await route.fetch({ postData: body })
      const json = await response.json()
      expect(json.can_retest).toBe(true)
      expect(json.vulnerabilities[0].proof.input.items[0].cost).toBe(18000)
      if (cost === 64) json.business_params.cost_ratio_bps = 6400
      else json.review_role = 'Retest'
      await route.fulfill({ response, json })
    }, { times: 1 })
    await page.click('#run')
    await expect(page.locator('#error')).toContainText(cost === 64 ? '主商品成本' : '待复核角色')
    await expect(page.locator('#retest')).toBeHidden()
    for (const button of ['json', 'md', 'print']) await expect(page.locator('[data-format=' + button + ']')).toBeDisabled()
  }
})

test('默认攻防工作流模式：预置主案例攻防、两轮累计退货闭环与导出', async ({ page }, info) => {
  test.setTimeout(60000)
  await fits(page)
  await expect(page.locator('#mode')).toHaveValue('chaos')
  await expect(page.locator('#runtime-badge')).toContainText('MCP 引擎就绪')
  await expect(page.locator('#preset option')).toHaveCount(15)

  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('评估完成')
  await expect(page.locator('#parsed')).toContainText('R4')
  await expect(page.locator('#feed')).toContainText('LOCAL_REAL_MCP')
  await expect(page.locator('#feed')).toContainText('已验证')
  await page.click('#feed summary')
  await expect(page.locator('#feed pre')).toContainText('simulate_promo_exploit')

  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('复测通过')
  await expect(page.locator('#feed del')).toContainText('支持部分退货')
  await expect(page.locator('#metrics polyline')).toHaveCount(2)
  for (const label of ['实付 ¥268.00', '退款 ¥100.00', '分摊 ¥67.00', '重算 ¥88.00', '¥33.00', '¥12.00', '成本 ¥180.00']) {
    await expect(page.locator('#feed')).toContainText(label)
  }
  for (const label of ['BRS-1.0', '48.55', '4 / 5']) await expect(page.locator('#metrics')).toContainText(label)
  await expect(page.locator('#metrics')).toContainText('80%')
  await fits(page)
  await page.screenshot({ path: info.outputPath('chaos-main.png'), fullPage: true })
  const md = await save(page, 'md')
  for (const token of ['LOCAL\\_REAL\\_MCP', 'v1 → v2', '4/5', '10000', '退款依据', '48.55 → 10', 'BRS-1.0']) expect(md).toContain(token)

  await page.selectOption('#preset', 'promo-cumulative-returns')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('评估完成')
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('需人工复核')
  await expect(page.locator('#retest')).toContainText('第 2 轮')
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('复测通过')
  await expect(page.locator('#feed')).toContainText('v1 → v3')

  await page.selectOption('#preset', 'promo-mixed-check')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('评估完成')
  await expect(page.locator('#feed')).toContainText('user_R3')
  await expect(page.locator('#feed')).toContainText('stock_R4')
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('复测通过')

  const benchmark = page.waitForResponse('**/api/v1/chaos/benchmark', { timeout: 30000 })
  await page.click('#run-benchmark')
  expect((await benchmark).ok()).toBe(true)
  await expect(page.locator('#benchmark')).toContainText('复算一致率')
  await expect(page.locator('#benchmark')).toContainText('100%')
  await expect(page.locator('#benchmark')).toContainText('一致')
})

test('候选复核、安全拦截、高成本达上限与 AgentArts 桥接通道', async ({ page }) => {
  await page.selectOption('#preset', 'promo-user-limit-missing')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('需人工复核')
  await expect(page.locator('#feed')).toContainText('USER_HISTORY')
  await expect(page.locator('#retest')).toBeHidden()

  await page.selectOption('#preset', 'promo-injection-blocked')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('执行阻断')
  await expect(page.locator('#feed')).toContainText('NO_PROMO_RULE')

  await page.selectOption('#preset', 'promo-cost-6400')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('评估完成')
  await page.click('#retest')
  await expect(page.locator('#retest')).toBeVisible()
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('需人工复核')
  await expect(page.locator('#feed')).toContainText('MAX_RETRY_EXCEEDED')
  await expect(page.locator('#retest')).toBeHidden()

  await page.selectOption('#mode', 'agentarts')
  await expect(page.locator('#runtime-badge')).toContainText('AgentArts')
  await page.selectOption('#preset', 'promo-demo-001')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('执行阻断')
  await expect(page.locator('#feed')).toContainText('AGENTARTS_NOT_CONFIGURED')
})

test('Mock 模拟模式完整路径与导出', async ({ page }, info) => {
  await page.selectOption('#mode', 'mock')
  await page.click('#load')
  await expect(page.locator('#rules')).toHaveValue(example.raw_rule_text)
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('评估完成')
  await expect(page.locator('#parsed')).toContainText('R3')
  await expect(page.locator('#feed')).toContainText('候选风险')
  await expect(page.locator('ins')).toHaveText('＋ ' + attack.blue_patches[0].after_text)
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('复测通过')
  await expect(page.locator('#metrics')).toContainText('9 / 10')
  const result = JSON.parse(await save(page, 'json'))
  expect(result).toMatchObject({ mode: 'mock', input: example, attack, retest })
  await page.pdf({ path: info.outputPath('report.pdf'), format: 'A4', printBackground: true })
  await page.evaluate(() => { globalThis.print = () => { globalThis.printed = true } })
  await page.click('[data-format=print]')
  expect(await page.evaluate(() => globalThis.printed)).toBe(true)
})

test('同步计算 API v1 固定案例与错误恢复', async ({ page }) => {
  const sample = JSON.parse(await readFile('../examples/main_case.json', 'utf8'))
  const patch = JSON.parse(await readFile('../examples/retest_case.json', 'utf8'))
  const run = async (selector, path, payload) => {
    const response = page.waitForResponse(`**/v1/${path}`, { timeout: 5000 })
    await page.click(selector, { timeout: 5000 })
    const res = await response
    expect(res.status()).toBe(200)
    expect(res.request().postDataJSON()).toEqual(payload)
    return res.json()
  }
  await page.selectOption('#mode', 'api')
  await expect(page.locator('#rules')).toBeHidden()
  const a = await run('#run', 'attacks', sample)
  expect(a.result).toMatchObject({ final_paid_cents: 26800, merchant_loss_cents: 1200, exploit_gain_cents: 3300 })
  const r = await run('#retest', 'retests', patch)
  expect(r.result).toMatchObject({ retest_passed: true, post_patch_loss_cents: 0, ux_preservation_score: 0.8 })
  await expect(page.locator('#status')).toContainText('通过')
  await fits(page)

  await page.fill('#base', 'invalid')
  await page.click('#run')
  await expect(page.locator('#error')).toBeVisible()
  await page.fill('#base', '')
  await page.route('**/v1/attacks', route => route.fulfill({ status: 404 }), { times: 1 })
  await page.click('#run')
  await expect(page.locator('#error')).toContainText('404')
})

test('证据异常时页面、打印视图和导出禁止签收', async ({ page }) => {
  test.setTimeout(90000)
  const mutations = [
    a => { delete a.vulnerabilities[0].proof.input },
    a => { a.vulnerabilities[0].proof.output.merchant_loss_cents++ },
    a => { a.vulnerabilities[0].rule_id = 'R999' },
    a => { a.vulnerabilities[0].proof.output = a.vulnerabilities[1].proof.output },
    r => { Object.assign(r.verification, { retest_passed: false, remaining_attack_paths: ['refund'], post_patch_loss_cents: 1200 }) },
    r => { r.normal_user_scenarios_preserved = 3 },
    r => { r.blue_patches[0].after_text = '支持部分退货，退款无需重算优惠。' },
    r => { r.proof.output.merchant_loss_cents++ },
    r => { r.rounds[0].results[0].verification_input.attack_after.refund_policy.recalculate_or_claw_back_benefit = false }
  ]
  for (const [index, mutate] of mutations.entries()) {
    const target = index < 4 ? 'attack' : 'retest'
    await page.selectOption('#preset', index === 3 ? 'promo-mixed-check' : 'promo-demo-001')
    await page.route('**/api/v1/chaos/' + target, async route => {
      const response = await route.fetch()
      const json = await response.json()
      mutate(json)
      await route.fulfill({ response, json })
    }, { times: 1 })
    await page.click('#run')
    if (target === 'retest') await page.click('#retest')
    await expect(page.locator('#status')).toHaveText('执行失败')
    await expect(page.locator('#error')).toContainText('不一致')
    await page.emulateMedia({ media: 'print' })
    await expect(page.locator('body')).not.toContainText('复测通过')
    await page.emulateMedia({ media: 'screen' })
    if (target === 'attack') {
      for (const format of ['json', 'md', 'print']) await expect(page.locator('[data-format=' + format + ']')).toBeDisabled()
    } else {
      expect(await save(page, 'md')).not.toContain('复测：通过')
      expect(await save(page, 'json')).not.toContain('"passed"')
    }
  }
})

test('限次合法订单、预算和赠品冲突不生成通过报告', async ({ page }) => {
  for (const [id, clause, label] of [
    ['promo-user-limit-violation', '每位用户限用5次', '按次计量'],
    ['promo-budget-exhausted', '活动预算上限600000元', '预算上限冲突'],
    ['promo-gift-unreturned', '满250送赠品', '赠品门槛冲突']
  ]) {
    await page.selectOption('#preset', id)
    await page.fill('#rules', '满300减50；会员88折；' + clause + '。')
    await page.click('#run')
    await expect(page.locator('#status')).toHaveText('需人工复核')
    await expect(page.locator('#feed')).toContainText(label)
    await expect(page.locator('#retest')).toBeHidden()
    const json = JSON.parse(await save(page, 'json'))
    expect(json.attack.vulnerabilities).toHaveLength(0)
    expect(json.attack.can_retest).toBe(false)
    const md = await save(page, 'md')
    expect(md).toContain(label)
    expect(md).not.toContain('复测：通过')
  }
})

test('无亏损的退款差额转复核，舍入偏差按符号导出', async ({ page }) => {
  await page.fill('#cost', '56')
  await page.click('#run')
  await expect(page.locator('#feed')).toContainText('未形成会计亏损')
  await expect(page.locator('#metrics')).toContainText('证据不足，未评分')
  await expect(page.locator('#retest')).toBeHidden()
  for (const [rate, amount, direction] of [['88', '300.02', '多付'], ['8.75', '333.33', '少付']]) {
    await page.selectOption('#preset', 'promo-boundary-floor')
    await page.fill('#rules', '会员' + rate + '折；会员' + rate + '折；舍入边界。')
    await page.fill('#amount', amount)
    await page.locator('#state-box').evaluate(el => { el.open = true })
    await page.fill('#synthetic-state', JSON.stringify({ boundary: { max_rounding_delta_cents: 0, enforced: false } }))
    await page.click('#run')
    const title = '舍入偏差，用户' + direction + ' 1 分'
    await expect(page.locator('#feed')).toContainText(title)
    expect(await save(page, 'md')).toContain(title)
    expect(await save(page, 'json')).toContain(title)
  }
})

test('回环工作流经实际 MCP 服务复算并导出，整组回执缺失时禁止签收', async ({ page }) => {
  await page.goto('http://127.0.0.1:4190/')
  await page.selectOption('#mode', 'agentarts')
  await page.selectOption('#preset', 'promo-demo-001')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('评估完成')
  await expect(page.locator('#metrics')).toContainText('独立 MCP 复算一致（7 次）')
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('复测通过')
  await fits(page)
  const raw = await save(page, 'json')
  expect(raw).not.toMatch(/test-verifier|test-workflow/)
  const { attack, retest } = JSON.parse(raw)
  expect(attack.independent_mcp).toHaveLength(7)
  expect(attack.trace_ref).toBe(retest.trace_ref)
  expect(await save(page, 'md')).toContain('桥接服务独立 MCP 复算已匹配')
  await page.route('**/api/v1/chaos/jobs/*', async route => {
    const response = await route.fetch()
    const json = await response.json()
    if (json.result) delete json.result.independent_mcp
    await route.fulfill({ response, json })
  })
  await page.click('#run')
  await expect(page.locator('#error')).toContainText('独立复算来源')
  await expect(page.locator('#retest')).toBeHidden()
  for (const button of ['json', 'md', 'print']) await expect(page.locator('[data-format=' + button + ']')).toBeDisabled()
})

test('断网后只重查原任务，移除独立复算声明和全部回执仍阻断', async ({ page }) => {
  await page.goto('http://127.0.0.1:4190/')
  await page.selectOption('#mode', 'agentarts')
  await expect(page.locator('#runtime-badge')).toContainText('独立 MCP 已配置')
  await page.selectOption('#preset', 'promo-demo-001')
  const submissions = []
  const reads = new Set()
  let disconnected = false
  await page.route('**/api/v1/chaos/jobs/*', async route => {
    const request = route.request()
    if (request.method() === 'POST') {
      submissions.push(request.url())
      return route.continue()
    }
    reads.add(request.url())
    if (!disconnected) {
      disconnected = true
      return route.abort('connectionreset')
    }
    const response = await route.fetch()
    const json = await response.json()
    if (submissions.length > 1 && json.result) {
      delete json.result.independent_mcp
      delete json.result.mcp_verification
    }
    await route.fulfill({ response, json })
  })
  await page.click('#run')
  await expect(page.locator('#status')).toContainText('重新查询原任务')
  await expect(page.locator('#status')).toHaveText('评估完成')
  expect(submissions).toHaveLength(1)
  expect(reads.size).toBe(1)
  await page.click('#run')
  await expect(page.locator('#error')).toContainText('独立复算来源')
  await expect(page.locator('#retest')).toBeHidden()
  await expect(page.locator('[data-format=json]')).toBeDisabled()
})

test('工作流配置变更时重新检查，不沿用旧状态启动云任务', async ({ page }) => {
  await page.goto('http://127.0.0.1:4190/')
  await page.selectOption('#mode', 'agentarts')
  await expect(page.locator('#runtime-badge')).toContainText('独立 MCP 已配置')
  const posts = []
  page.on('request', request => { if (request.method() === 'POST') posts.push(request.url()) })
  await page.route('**/api/v1/chaos/runtime/status', route => route.fulfill({
    json: { agentarts: { configured: false, independent_mcp: 'invalid' } }
  }))
  await page.click('#run')
  await expect(page.locator('#error')).toContainText('未提交任务')
  expect(posts).toHaveLength(0)
  await expect(page.locator('#retest')).toBeHidden()
})
