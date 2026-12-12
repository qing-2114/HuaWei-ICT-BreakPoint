import { bind, read, render, setInput } from './ui.js'
import { request, validate } from './api.js'
import { markdown } from './report.js'
import * as mock from './mock.js'

let state
function reset() {
  state = { mode: document.querySelector('#mode').value, input: null, attack: null, retest: null, error: '', progress: '' }
  render(state)
}
function load() {
  setInput(mock.example)
  reset()
}
function progress(message) {
  state.progress = message
  render(state)
}
async function simulate(action, body) {
  await new Promise(resolve => setTimeout(resolve, 550))
  if (action === 'attack' && !mock.matches(body)) {
    return validate(action, { scenario_id: 'DEMO-CUSTOM', rule_version: 'v1', status: 'needs_review',
      message: 'Mock 仅支持固定案例。请加载案例或切换后端 API 评估自定义输入。' }, body)
  }
  return validate(action, mock[action], body)
}
async function execute(action) {
  if (state.progress) return
  if (action === 'attack') reset()
  state.error = ''
  try {
    const { input, mode, base } = read()
    state.input = input
    const a = state.attack
    const body = action === 'attack' ? input : {
      scenario_id: a.scenario_id, original_rule_version: a.rule_version, random_seed: input.random_seed,
      patches: a.blue_patches.map(({ target_rule_id, after_text }) => ({ target_rule_id, after_text }))
    }
    progress(a ? '正在复测' : '正在评估')
    const result = mode === 'mock' ? await simulate(action, body) : await request(action, body, base, progress)
    if (a) result.exposure_reduction_rate = a.max_loss_before_cents > 0 && result.max_loss_after_cents != null
      ? (a.max_loss_before_cents - result.max_loss_after_cents) / a.max_loss_before_cents : null
    state[action] = result
  } catch (error) {
    state.error = error.message
  } finally {
    progress('')
  }
}
function download(format) {
  if (format === 'print') return window.print()
  const json = format === 'json'
  const file = new Blob([json ? JSON.stringify({ ...state, exposure_basis: '参数化模拟，非实际损失' }, null, 2) : markdown(state)], { type: json ? 'application/json' : 'text/markdown;charset=utf-8' })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(file)
  link.download = `BreakPoint-${state.mode}-${state.attack.scenario_id}.${format}`
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}

bind({ load, reset, run: () => execute('attack'), retest: () => execute('retest'), download })
load()
