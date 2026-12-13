import { bind, read, render, renderPresets, setInput } from './ui.js'
import { chaosBenchmark, chaosJob, chaosPresets, chaosRequest, chaosRuntimeStatus, request } from './api.js'
import { markdown } from './report.js'
import assessment from '../../examples/main_case.json'
import verification from '../../examples/retest_case.json'
import * as mock from './mock.js'

const fallbackPresets = [{
  id: 'promo-demo-001',
  name: '主案例 · 凑单部分退货未重算',
  category: '凑单与退货',
  description: '满300减50 + 会员88折 + 直播券 + 部分退货未重算。',
  scenario_type: 'ecommerce_promo',
  raw_rule_text: '满300减50；会员88折；可叠加直播券；支持部分退货。',
  business_params: {
    average_order_value_cents: 30000,
    cost_ratio_bps: 6000,
    expected_orders: 10000,
    budget_cap_cents: 50000000
  },
  random_seed: 20261212,
  synthetic_state: null
}]

let presets = fallbackPresets
let activePresetId = fallbackPresets[0].id
let runtimeInfo = null
let benchmarkData = null
let state
const callerScope = `ui-${Math.random().toString(36).slice(2, 10)}`

function reset() {
  const mode = document.querySelector('#mode').value
  state = {
    mode,
    input: mode === 'api' ? assessment : null,
    attack: null,
    retest: null,
    error: '',
    progress: '',
    runtimeInfo,
    benchmark: benchmarkData
  }
  render(state)
}

function selectPreset(id) {
  activePresetId = id
  const item = presets.find(p => p.id === id) || presets[0]
  renderPresets(presets, item.id)
  setInput(item)
  reset()
}

function load() {
  const mode = document.querySelector('#mode').value
  if (mode === 'mock') {
    setInput(mock.example)
    reset()
    return
  }
  selectPreset(activePresetId)
}

function progress(message) {
  state.progress = message
  render(state)
}

async function refreshRuntime() {
  const mode = document.querySelector('#mode').value
  if (mode === 'mock') {
    state.runtimeInfo = null
    render(state)
    return
  }
  const base = document.querySelector('#base').value.trim()
  try {
    runtimeInfo = await chaosRuntimeStatus(base)
  } catch {
    runtimeInfo = null
  }
  try {
    const loaded = await chaosPresets(base)
    if (loaded.length) {
      presets = loaded
      if (!presets.some(p => p.id === activePresetId)) activePresetId = presets[0].id
      renderPresets(presets, activePresetId)
    }
  } catch {
    renderPresets(presets, activePresetId)
  }
  state.runtimeInfo = runtimeInfo
  render(state)
}

async function simulate(action, body) {
  await new Promise(resolve => setTimeout(resolve, 400))
  if (action === 'attack' && !mock.matches(body)) {
    return {
      scenario_id: 'DEMO-CUSTOM',
      rule_version: 'v1',
      status: 'needs_review',
      message: 'Mock 仅支持固定案例。请切换至「攻防工作流（本地真实 MCP）」或重新加载案例。'
    }
  }
  return mock[action]
}

async function execute(action) {
  if (state.progress) return
  if (action === 'attack') reset()
  state.error = ''
  try {
    const { input, mode, base } = read()
    if (mode !== 'api') state.input = input
    progress(action === 'attack' ? '正在执行攻防评估' : '正在执行回归复测')
    let response
    if (mode === 'mock') {
      response = await simulate(action, input)
    } else if (mode === 'api') {
      response = await request(action, action === 'attack' ? assessment : verification, base)
      if (action === 'retest') {
        const effective = state.attack.result.merchant_loss_cents > 0 && response.result.post_patch_loss_cents === 0
        if (effective !== response.result.patch_effective) throw new Error('复测与原始评估的商家损失不一致')
      }
    } else if (action === 'attack') {
      const payload = {
        ...input,
        execution_mode: mode === 'agentarts' ? 'agentarts_cloud' : 'local_mcp'
      }
      response = mode === 'agentarts'
        ? await chaosJob('attack', payload, base, {
          scope: callerScope,
          onProgress: job => progress(`AgentArts 异步任务：${job.job_status}`)
        })
        : await chaosRequest('attack', payload, base, 60000, callerScope)
    } else {
      const activePatches = state.retest?.blue_patches?.length
        ? state.retest.blue_patches
        : state.attack.blue_patches
      const roundSeq = (state.retest?.retry_count ?? 0) + 1
      const retestBody = {
        scenario_id: state.attack.scenario_id,
        original_rule_version: state.attack.rule_version,
        patches: activePatches.map(p => ({
          ...(p.plan_id ? { plan_id: p.plan_id } : {}),
          target_rule_id: p.target_rule_id,
          after_text: p.after_text
        })),
        random_seed: state.attack.random_seed,
        idempotency_key: `${state.attack.scenario_id}-r${roundSeq}`
      }
      response = mode === 'agentarts'
        ? await chaosJob('retest', retestBody, base, { scope: callerScope })
        : await chaosRequest('retest', retestBody, base, 60000, callerScope)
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

async function runBenchmark() {
  if (state.progress) return
  state.error = ''
  try {
    const base = document.querySelector('#base').value.trim()
    progress('正在运行 §7.2 全套基准评测')
    benchmarkData = await chaosBenchmark(base)
    state.benchmark = benchmarkData
  } catch (error) {
    state.error = error.message
  } finally {
    progress('')
  }
}

bind({ load, reset, run: () => execute('attack'), retest: () => execute('retest'), download, selectPreset, refreshRuntime, runBenchmark })
renderPresets(presets, activePresetId)
setInput(presets[0])
reset()
refreshRuntime()
