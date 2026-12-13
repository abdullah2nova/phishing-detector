/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

// The browser talks to the dev/preview server on the same origin, and Vite
// forwards API paths to Flask. This keeps the backend's CORS allow-list empty
// during local development instead of loosening it.
//
// PHISHGUARD_API_TARGET is read here (Node side) only. It deliberately has no
// VITE_ prefix, so it is never embedded in the client bundle.
const API_PATHS = ['/api', '/health']

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const target = env.PHISHGUARD_API_TARGET || 'http://127.0.0.1:5000'
  const proxy = Object.fromEntries(
    API_PATHS.map((path) => [path, { target, changeOrigin: false, secure: true }]),
  )

  return {
    devtools: {
      // Remove this `apply` property to enable devtools for build as well
      apply: 'serve',
    },
    plugins: [react()],
    server: { proxy },
    preview: { proxy },
    build: {
      sourcemap: false,
    },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      // Stylesheets stay unprocessed, except raw text read by the RTL style test.
      css: { include: [/\.css\?raw$/] },
      restoreMocks: true,
    },
  }
})
