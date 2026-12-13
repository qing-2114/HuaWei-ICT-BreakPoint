import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { defineConfig } from '@playwright/test'

const baseURL = 'http://127.0.0.1:4189'
const python = process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python'
const candidates = [
  process.env.BROWSER_EXECUTABLE_PATH,
  join(homedir(), 'Applications', 'Google Chrome.app', 'Contents', 'MacOS', 'Google Chrome'),
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
].filter(Boolean)
const executablePath = candidates.find(path => existsSync(path))

export default defineConfig({
  testDir: './e2e',
  use: {
    baseURL,
    channel: executablePath ? undefined : (process.env.BROWSER_CHANNEL || undefined),
    launchOptions: executablePath ? { executablePath } : undefined
  },
  webServer: [{
    command: `"${python}" -m uvicorn frontend.serve:app --host 127.0.0.1 --port 4189`,
    cwd: '..',
    env: { AGENTARTS_RUNTIME_URL: '', AGENTARTS_API_KEY: '', AGENTARTS_IAM_TOKEN: '', BREAKPOINT_VERIFY_MCP_URL: '', BREAKPOINT_VERIFY_MCP_KEY: '' },
    url: `${baseURL}/health`
  }, {
    command: `"${python}" -m uvicorn frontend.e2e.loopback:service --host 127.0.0.1 --port 4188`,
    cwd: '..',
    env: {
      AGENTARTS_AUTH_TYPE: 'api_key', AGENTARTS_WORKFLOW_VERSION: '', AGENTARTS_IAM_TOKEN: '',
      AGENTARTS_RUNTIME_URL: 'http://127.0.0.1:4188/workflow', AGENTARTS_API_KEY: 'test-workflow',
      BREAKPOINT_VERIFY_MCP_URL: 'http://127.0.0.1:4188/mcp', BREAKPOINT_VERIFY_MCP_KEY: 'test-verifier',
      BREAKPOINT_MCP_API_KEY: 'test-verifier'
    },
    url: 'http://127.0.0.1:4188/health'
  }],
  projects: [1366, 1920, 390].map(width => ({
    name: String(width),
    testIgnore: '**/bridge.spec.js',
    use: {
      viewport: { width, height: width === 1366 ? 768 : width === 390 ? 844 : 1080 }
    }
  })).concat([{ name: 'bridge', testMatch: '**/bridge.spec.js' }])
})
