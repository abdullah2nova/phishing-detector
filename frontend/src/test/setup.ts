import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach, vi } from 'vitest'
import { resetSessionTransport } from '../services/api/client'

// jsdom does not implement scrolling; the app shell scrolls to top on navigation.
window.scrollTo = vi.fn() as unknown as typeof window.scrollTo

afterEach(() => {
  cleanup()
  window.localStorage.clear()
  // The CSRF token and cookie mode are module state; never let one test's session leak into the next.
  resetSessionTransport()
})
