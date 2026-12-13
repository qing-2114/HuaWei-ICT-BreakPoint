import { homedir } from 'node:os'
import { strict as assert } from 'node:assert'
import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'

const { chromium } = createRequire(new URL('../frontend/package.json', import.meta.url))(
  '@playwright/test',
)
const chrome = ['', homedir()]
  .map((x) => x + '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
  .find((p) => existsSync(p))
const executablePath = process.env.BROWSER_EXECUTABLE_PATH || chrome
const browser = await chromium.launch({ executablePath })
try {
  const page = await browser.newPage({ offline: true })
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  page.on('request', (request) => {
    if (!request.url().startsWith('file:')) errors.push('External request')
  })
  await page.goto(pathToFileURL(process.argv[2]).href)
  const el = (id) => page.locator('#' + id)
  const read = (id) => el(id).innerText()
  console.log(
    'Local load (ms)',
    await page.evaluate(() => performance.getEntriesByType('navigation')[0].loadEventEnd),
  )
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text())
  })
  const production = (await read('edition')).includes('v1.5.2')
  const total = production ? 5 : 37
  const expected = production ? { fail: 1, pass: 2, reject: 1, review: 1 } : { fail: 1, pass: 20, reject: 3, review: 13 }
  await el('search').fill('no-matching-case')
  await page.setViewportSize({ width: 390, height: 844 })
  await el('detail').waitFor({ state: 'visible' })
  assert.equal(await el('search').inputValue(), '')
  const widths = [1440, 1024, 820, 768, 390, 320]
  for (const width of widths) {
    await page.setViewportSize({ width, height: 900 })
    const isMobile = width <= 820
    for (const field of ['filter', isMobile ? 'mobile' : 'search']) {
      assert.ok(await page.locator('label[for="' + field + '"]').isVisible())
    }
    await el('filter').selectOption('all')
    assert.equal(await el('mobile').locator('option').count(), total)
    if (!isMobile) {
      await el('search').fill('no-matching-case')
      assert.equal(await el('detail').isVisible(), false)
      assert.equal(await el('print').isDisabled(), true)
      await el('search').fill(production ? '退货' : '库存')
      assert.ok((await el('list').locator('button').count()) >= 2)
      await el('search').fill('')
    }
    for (let i = 0; i < total; i++) {
      if (isMobile) await el('mobile').selectOption({ index: i })
      else await el('list').locator('button').nth(i).click()
      const row = await page.evaluate(
        (i) => JSON.parse(document.querySelector('#data').textContent).rows[i],
        i,
      )
      assert.equal(await read('title'), row.name)
      assert.equal(
        await el('proof').locator('.round').count(),
        row.report.rounds.flatMap((r) => r.results).length,
      )
      assert.equal(await el('chart').isVisible(), !!row.report.rounds.length)
      assert.equal(await el('refund').isVisible(), !!row.report.refund_audit)
      assert.equal(
        await el('roles').locator('.pass').count(),
        Object.values(row.report.role_checks).filter((x) => x === 'matched').length,
      )
      if (production) {
        assert.match(await read('scope'), /已撤下/)
        const count = [7, 9, 19, 0, 0][i]
        assert.equal(await page.locator('.receipt').count(), count)
        await page.locator('#receipts > details > summary').click()
        assert.ok((await read('receipts')).includes(row.record.trace))
        if (count) {
          await page.locator('.receipt > summary').last().click()
          assert.ok((await read('receipts')).includes(row.record.receipts.at(-1).output_sha256))
        }
        await page.locator('#receipts > details > summary').click()
        await page.evaluate(() => window.scrollTo(0, 0))
      }
      if (!row.report.rounds.length) assert.equal(await el('graph').locator('polyline').count(), 0)
      if (row.id === '18_88_0') assert.match(await read('reduction'), /不适用/)
      if (await el('refund').isVisible()) {
        const whole = await page.locator('#refund strong').evaluateAll((cells) =>
          cells.length === 3 && cells.every((cell) =>
            cell.clientHeight <= parseFloat(getComputedStyle(cell).lineHeight) + 1 &&
            cell.scrollWidth <= cell.clientWidth + 1,
          ),
        )
        assert.ok(whole, 'split amount ' + width + ' ' + row.id)
      }
      if (i === 0) {
        assert.match(await read('refund'), /33\.00.*12\.00/s)
        assert.match(await read('legend'), /87,648/)
        await el('hour').press('Home')
        assert.match(await read('legend'), /4,587/)
        await el('hour').press('End')
        await page.evaluate(() => window.scrollTo(0, 0))
        if (process.argv[3] && [1440, 390].includes(width))
          await page.screenshot({ path: process.argv[3] + width + '.png' })
      }
      if (width === 1440 && ['01+04', 'promo-cost-6400', '16'].includes(row.id)) {
        await page.emulateMedia({ media: 'print' })
        assert.equal(await page.locator('aside').isVisible(), false)
        assert.equal(await el('title').isVisible(), true)
        const pdf = await page.pdf({ format: 'A4' })
        assert.equal(pdf.subarray(0, 4).toString(), '%PDF')
        await page.emulateMedia({ media: 'screen' })
      }
      if (row.id === '16') assert.match(await read('result'), /仍有会计亏损/)
      if (row.id === 'promo-cost-6400') assert.match(await read('result'), /MAX_RETRY_EXCEEDED/)
      await page.evaluate(() =>
        document.querySelectorAll('details').forEach((el) => {
          el.open = true
        }),
      )
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        true,
        width + ' ' + row.id,
      )
      assert.deepEqual(errors, [])
    }
    for (const [key, count] of Object.entries(expected)) {
      await el('filter').selectOption(key)
      assert.equal(await el('mobile').locator('option').count(), count)
    }
    console.log(width, 'passed')
  }
} finally {
  await browser.close()
}
