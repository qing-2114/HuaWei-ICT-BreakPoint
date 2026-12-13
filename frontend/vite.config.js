import { defineConfig } from 'vite'
import { fileURLToPath } from 'node:url'

const backend = 'http://127.0.0.1:8000'
export default defineConfig({
  server: {
    fs: { allow: ['.', fileURLToPath(new URL('../examples/', import.meta.url))] },
    proxy: {
      '/api/': backend,
      '/v1/': backend,
      '/health': backend,
      '/ping': backend,
      '/invocations': backend,
      '/mcp': backend
    }
  }
})
