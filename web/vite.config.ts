import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const apiTarget = loadEnv(mode, process.cwd(), 'SECURA_').SECURA_API_TARGET || 'http://127.0.0.1:8000'
  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api': apiTarget,
        '/nlip': apiTarget,
        '/ready': apiTarget,
        '/health': apiTarget,
      },
    },
  }
})
