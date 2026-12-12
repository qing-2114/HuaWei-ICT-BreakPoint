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
  webServer: {
    command: `"${python}" -m uvicorn frontend.serve:app --host 127.0.0.1 --port 4189`,
    cwd: '..',
    url: `${baseURL}/health`
  },
  projects: [1366, 1920, 390].map(width => ({
    name: String(width),
    use: {
      viewport: { width, height: width === 1366 ? 768 : width === 390 ? 844 : 1080 }
    }
  }))
})
