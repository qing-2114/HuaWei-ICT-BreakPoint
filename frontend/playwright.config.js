import { defineConfig } from '@playwright/test'

const baseURL = 'http://127.0.0.1:4189'
const python = process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python'
export default defineConfig({
  testDir: './e2e',
  use: { baseURL, channel: process.env.BROWSER_CHANNEL || undefined },
  webServer: {
    command: `"${python}" -m uvicorn frontend.serve:app --host 127.0.0.1 --port 4189`,
    cwd: '..', url: `${baseURL}/health`
  },
  projects: [1366, 1920, 390].map(width => ({ name: String(width), use: {
    viewport: { width, height: width === 1366 ? 768 : width === 390 ? 844 : 1080 }
  } }))
})
