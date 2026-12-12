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

test('案例加载、证据与补丁、复测、三种导出及旧结果清理', async ({ page }, info) => {
  await fits(page)
  await page.locator('#rules').fill('')
  await page.click('#load')
  await expect(page.locator('#rules')).toHaveValue(example.raw_rule_text)
  await page.click('#run')
  await expect(page.locator('#run')).toBeDisabled()
  await expect(page.locator('#status')).toHaveText('评估完成')
  await expect(page.locator('#parsed')).toContainText('R3')
  await expect(page.locator('#feed')).toContainText('候选风险')
  await page.click('#feed summary')
  await expect(page.locator('#feed pre')).toContainText('15000')
  await expect(page.locator('ins')).toHaveText('＋ ' + attack.blue_patches[0].after_text)
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('复测通过')
  await expect(page.locator('#metrics polyline')).toHaveCount(2)
  await expect(page.locator('#metrics')).toContainText('9 / 10')
  await fits(page)
  await page.screenshot({ path: info.outputPath('result.png'), fullPage: true })
  const result = JSON.parse(await save(page, 'json'))
  expect(result).toMatchObject({ mode: 'mock', input: example, attack, retest })
  const md = await save(page, 'md')
  for (const text of ['Mock', '90%', 'v1 → v2', '9/10', '候选风险']) expect(md).toContain(text)
  await page.pdf({ path: info.outputPath('report.pdf'), format: 'A4', printBackground: true })
  await page.evaluate(() => { globalThis.print = () => { globalThis.printed = true } })
  await page.click('[data-format=print]')
  expect(await page.evaluate(() => globalThis.printed)).toBe(true)
  await page.fill('#amount', '12.34')
  await expect(page.locator('[data-format=json]')).toBeDisabled()
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('需人工复核')
  await expect(page.locator('#feed')).not.toContainText('已验证')
})

test('输入边界与 API 请求、空结果、异步轮询和失败恢复', async ({ page }) => {
  await page.selectOption('#mode', 'api')
  for (const [id, invalid] of Object.entries({ rules: ' ', cost: '101', amount: '1.345', orders: '0', budget: '-1', seed: '2.1' })) {
    await page.fill('#' + id, invalid)
    await page.click('#run')
    await expect(page.locator('#error')).toBeVisible()
    await page.click('#load')
  }
  const results = [{ status: 'failed', message: '服务不可用' }, { status: 'running', task_id: 't1', message: '解析中' },
    { ...attack, parsed_rules: [], vulnerabilities: [], blue_patches: [], message: '条款'.repeat(500) }, attack, { ...retest, patch_effective: false }]
  const calls = []
  await page.route('**/api/v1/chaos/**', route => {
    calls.push(route.request().postDataJSON())
    return route.fulfill({ json: results.shift() })
  })
  await page.fill('#amount', '12.34')
  await page.click('#run')
  await expect(page.locator('#error')).toContainText('服务不可用')
  expect(calls[0].business_params.average_order_value_cents).toBe(1234)
  await page.click('#load')
  await page.click('#run')
  await expect(page.locator('#status')).toHaveText('解析中')
  await expect(page.locator('#feed')).toContainText('暂无风险')
  await fits(page)
  await page.click('#run')
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('需人工复核')
  expect(calls.at(-1)).toEqual({ scenario_id: attack.scenario_id, original_rule_version: 'v1', random_seed: example.random_seed,
    patches: [{ target_rule_id: 'R3', after_text: attack.blue_patches[0].after_text }] })
  await page.selectOption('#mode', 'mock')
  await expect(page.locator('#feed')).toBeEmpty()
})

test('复测网络失败可重试，未通过时报告与页面一致', async ({ page }) => {
  await page.selectOption('#mode', 'api')
  await page.fill('#base', 'https://example.test/bridge')
  await page.route('https://example.test/bridge/api/v1/chaos/attack', route => route.fulfill({ json: { ...attack, max_loss_before_cents: 0 } }))
  let retry = false
  await page.route('https://example.test/bridge/api/v1/chaos/retest', route => {
    if (retry) return route.fulfill({ json: { ...retest, retest_status: 'failed', patch_effective: false, retest_summary: '仍需调整' } })
    retry = true
    return route.abort()
  })
  await page.click('#run')
  await page.click('#retest')
  await expect(page.locator('#error')).toContainText('连接失败')
  expect(await save(page, 'md')).toContain('尚无复测结果')
  await page.click('#retest')
  await expect(page.locator('#status')).toHaveText('复测未通过')
  await expect(page.locator('.pair')).toContainText('N/A')
  expect(await save(page, 'md')).toContain('复测：未通过')
  expect(JSON.parse(await save(page, 'json')).retest.exposure_reduction_rate).toBeNull()
})
