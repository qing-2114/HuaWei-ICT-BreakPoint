import { bind, read, render, setInput } from './ui.js'
import { request } from './api.js'
import { markdown } from './report.js'
import assessment from '../../examples/main_case.json'
import verification from '../../examples/retest_case.json'
import * as mock from './mock.js'

let state
function reset() {
  const mode = document.querySelector('#mode').value
  state = { mode, input: mode === 'api' ? assessment : null, attack: null, retest: null, error: '', progress: '' }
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
    return { scenario_id: 'DEMO-CUSTOM', rule_version: 'v1', status: 'needs_review',
      message: 'Mock 仅支持固定案例。请重新加载案例；自定义规则暂未接入解析服务。' }
  }
  return mock[action]
}
async function execute(action) {
  if (state.progress) return
  if (action === 'attack') reset()
  state.error = ''
  try {
    const { input, mode, base } = read()
    if (mode === 'mock') state.input = input
    progress(action === 'attack' ? '正在评估' : '正在复测')
    const response = mode === 'mock' ? await simulate(action, input)
      : await request(action, action === 'attack' ? assessment : verification, base)
    if (mode === 'api' && action === 'retest') {
      const effective = state.attack.result.merchant_loss_cents > 0 && response.result.post_patch_loss_cents === 0
      if (effective !== response.result.patch_effective) throw new Error('复测与原始评估的商家损失不一致')
    }
    state[action] = response
  } catch (error) {
    state.error = error.message
  } finally {
    progress('')
  }
}
function download(format) {
  if (format === 'print') return window.print()
  const json = format === 'json'
  const report = { ...state, exposure_basis: '参数化模拟，非实际损失' }
  if (state.mode === 'api' && state.retest) report.retest_input = verification
  const file = new Blob([json ? JSON.stringify(report, null, 2) : markdown(report)], {
    type: json ? 'application/json' : 'text/markdown;charset=utf-8'
  })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(file)
  link.download = `BreakPoint-${state.mode}-${state.attack.scenario_id}.${format}`
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}

bind({ load, reset, run: () => execute('attack'), retest: () => execute('retest'), download })
load()
