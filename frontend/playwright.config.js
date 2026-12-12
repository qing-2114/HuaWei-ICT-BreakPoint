import { defineConfig } from '@playwright/test'

const baseURL = 'http://127.0.0.1:4189'
export default defineConfig({
  testDir: './e2e',
  use: { baseURL, channel: process.env.BROWSER_CHANNEL || undefined },
  webServer: { command: 'npx vite preview --host 127.0.0.1 --port 4189 --strictPort', url: baseURL },
  projects: [1366, 1920, 390].map(width => ({ name: String(width), use: {
    viewport: { width, height: width === 1366 ? 768 : width === 390 ? 844 : 1080 }
  } }))
})
