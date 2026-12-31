// Real Chromium, isolated browser contexts, same-origin synthetic data only.
// CDP over an ephemeral loopback-only WebSocket on the disposable CI runner.
// No external browser service or npm dependencies.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

assert.equal(process.env.GITHUB_ACTIONS, 'true')
assert.equal(process.env.CI, 'true')
const origin = new URL(process.argv[2])
assert.equal(origin.hostname, 'localhost')
assert.equal(origin.protocol, 'http:')
assert.equal(origin.pathname, '/')
assert.equal(origin.username + origin.password + origin.search + origin.hash, '')
const passwordDir = process.argv[3]
const profile = await mkdtemp(join(tmpdir(), 'soc-chrome-'))
const browser = spawn(process.env.CHROME_BIN || 'google-chrome', [
  '--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu',
  '--disable-background-networking', '--no-first-run', '--no-default-browser-check',
  '--lang=en-US', '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0',
  '--user-data-dir=' + profile,
  'about:blank',
], { stdio: ['ignore', 'ignore', 'inherit'] })
const pending = new Map()
let sequence = 0
let socket
let stopped = false
function failPending() {
  stopped = true
  for (const entry of pending.values()) entry.reject(new Error('Chromium connection closed'))
  pending.clear()
}
browser.on('error', failPending)
browser.on('exit', failPending)

async function connect() {
  const endpoint = await waitFor('Chromium DevTools endpoint', async () => {
    const [port, path] = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).trim().split('\n')
    if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535 ||
        !/^\/devtools\/browser\/[a-f0-9-]+$/.test(path)) return null
    return 'ws://127.0.0.1:' + port + path
  })
  socket = new WebSocket(endpoint)
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Chromium WebSocket open timeout')), 10000)
    socket.addEventListener('open', () => { clearTimeout(timer); resolve() }, { once: true })
    socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('Chromium WebSocket open failed')) }, { once: true })
  })
  socket.addEventListener('error', failPending)
  socket.addEventListener('close', failPending)
  socket.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data)
    const entry = pending.get(message.id)
    if (!entry) return
    pending.delete(message.id)
    if (message.error) entry.reject(new Error('CDP command failed: ' + entry.method))
    else entry.resolve(message.result)
  })
}
function cdp(method, params = {}, sessionId) {
  if (stopped || socket?.readyState !== WebSocket.OPEN) return Promise.reject(new Error('Chromium is not connected'))
  const id = ++sequence
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id)
      reject(new Error('CDP timeout: ' + method))
    }, 15000)
    pending.set(id, {
      method,
      resolve: (value) => { clearTimeout(timer); resolve(value) },
      reject: (error) => { clearTimeout(timer); reject(error) },
    })
    socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }))
  })
}
async function waitFor(label, check) {
  const deadline = Date.now() + 25000
  do {
    // Navigations can temporarily invalidate the execution context.
    try { const result = await check(); if (result) return result } catch { /* retry */ }
    await delay(150)
  } while (Date.now() < deadline)
  throw new Error('Timed out: ' + label)
}
class Page {
  constructor(sessionId) { this.id = sessionId }
  send(method, params) { return cdp(method, params, this.id) }
  async evaluate(fn, ...args) {
    const result = await this.send('Runtime.evaluate', {
      expression: '(' + fn.toString() + ')(...' + JSON.stringify(args) + ')',
      returnByValue: true, awaitPromise: true,
    })
    if (result.exceptionDetails) throw new Error('Page evaluation failed')
    return result.result.value
  }
  async go(path) {
    assert.ok(path.startsWith('/') && !path.startsWith('//'))
    const result = await this.send('Page.navigate', { url: origin.origin + path })
    assert.ok(!result.errorText, 'Navigation failed')
  }
  async visible(selector, text, partial = false) {
    return this.evaluate((sel, expected, contains) => [...document.querySelectorAll(sel)].some(el =>
      el.getClientRects().length > 0 && !el.disabled &&
      (contains ? el.textContent.trim().includes(expected) : el.textContent.trim() === expected)),
    selector, text, partial)
  }
  async see(selector, text, partial = false) {
    await waitFor('visible ' + text, () => this.visible(selector, text, partial))
  }
  async click(selector, text, partial = false) {
    // Activate the actual DOM control rather than assuming its center is free
    // of sticky headers or animations on a headless browser viewport.
    await waitFor('clickable ' + text, () => this.evaluate((sel, expected, contains) => {
      const el = [...document.querySelectorAll(sel)].find(el => el.getClientRects().length && !el.disabled &&
        (contains ? el.textContent.trim().includes(expected) : el.textContent.trim() === expected))
      if (!el) return false
      el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' })
      el.click()
      return true
    }, selector, text, partial))
  }
  async fill(selector, value) {
    await waitFor('input ' + selector, () => this.evaluate(sel => {
      const el = document.querySelector(sel)
      if (!el || !el.getClientRects().length || el.disabled) return false
      el.focus(); el.select(); return true
    }, selector))
    await this.send('Input.insertText', { text: value })
  }
  async scopeOptions() {
    return waitFor('scope options', () => this.evaluate(() => {
      const select = [...document.querySelectorAll('label')].find(el => el.textContent.startsWith('Incident scope'))?.querySelector('select')
      return select ? [...select.options].map(el => el.value) : null
    }))
  }
  async select(label, value) {
    await waitFor('select ' + label, () => this.evaluate((name, choice) => {
      const select = [...document.querySelectorAll('label')].find(el => el.textContent.startsWith(name) && el.querySelector('select'))?.querySelector('select')
      if (!select || select.disabled || ![...select.options].some(option => option.value === choice)) return false
      select.value = choice
      select.dispatchEvent(new Event('change', { bubbles: true }))
      return true
    }, label, value))
  }
  async api(path) {
    return this.evaluate(async p => {
      const response = await fetch(p, { credentials: 'same-origin' })
      const type = response.headers.get('content-type') || ''
      return { status: response.status, body: type.includes('application/json') ? await response.json() : null }
    }, path)
  }
}
async function login(name, role) {
  // All contexts share the runner's IP. Honor nginx's 20-auth-requests/minute
  // limit rather than disabling or relaxing the production protection.
  if (name !== 'owner') await delay(10000)
  const { browserContextId } = await cdp('Target.createBrowserContext')
  const { targetId } = await cdp('Target.createTarget', { url: 'about:blank', browserContextId })
  const { sessionId } = await cdp('Target.attachToTarget', { targetId, flatten: true })
  const page = new Page(sessionId)
  page.contextId = browserContextId
  await page.send('Page.enable')
  await page.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false })
  await page.send('Page.addScriptToEvaluateOnNewDocument', { source: `try {
    if (!localStorage.getItem('phishguard.preferences.v1')) localStorage.setItem('phishguard.preferences.v1', '{"language":"en"}')
  } catch {}` })
  await page.go('/incidents')
  await page.see('button[type=submit]', 'Sign in')
  await page.fill('input[type=email]', name === 'admin' ? 'admin@example.test' : 'soc-' + name + '@example.test')
  await page.fill('input[type=password]', (await readFile(join(passwordDir, name), 'utf8')).trim())
  await page.click('button[type=submit]', 'Sign in')
  await page.see('h1', 'Security Incidents')
  const session = await page.api('/api/auth/session')
  assert.equal(session.status, 200)
  assert.equal(session.body.user?.role, role)
  assert.equal(session.body.soc_enabled, true)
  return page
}
const marker = 'SOC-QA-SYNTHETIC-METADATA-ONLY'
try {
  await connect()
  console.log('PASS: connected to Chromium through a private loopback endpoint')
  const owner = await login('owner', 'user')
  assert.deepEqual(await owner.scopeOptions(), ['mine'])
  await owner.see('h2,h3,p', 'No incidents in this view')
  await owner.go('/analyze')
  await owner.fill('textarea', marker + ' This is a harmless test message for a synthetic review.')
  await owner.click('button', 'Analyze message')
  await owner.click('a', 'Open in history')
  await owner.click('a', 'Escalate to SOC')
  await owner.click('button', 'Confirm escalation')
  await owner.see('strong', 'Incident created')
  const ownerList = await owner.api('/api/incidents?scope=mine')
  assert.equal(ownerList.status, 200)
  assert.equal(ownerList.body.results.length, 1)
  const item = ownerList.body.results[0]
  assert.equal(item.status, 'open')
  assert.equal(item.version, 1)
  assert.ok(item.analysis_id)
  const id = item.id
  const prefix = id.slice(0, 8)
  const detailPath = '/api/incidents/' + id
  assert.equal(await owner.visible('button', 'Claim incident'), false)
  const ownerDetail = await owner.api(detailPath)
  assert.equal(ownerDetail.body.investigation.basis, 'message_contribution')
  assert.ok(!JSON.stringify(ownerDetail.body.investigation).includes(marker))
  console.log('PASS: owner created an incident from real history; no triage controls')

  const outsider = await login('outsider', 'user')
  assert.deepEqual(await outsider.scopeOptions(), ['mine'])
  await outsider.see('h2,h3,p', 'No incidents in this view')
  assert.equal((await outsider.api(detailPath)).status, 404)
  const outsiderReport = await outsider.api('/api/incidents/report?scope=mine&days=7')
  assert.equal(outsiderReport.status, 200)
  assert.equal(outsiderReport.body.total, 0)
  assert.equal((await outsider.api('/api/incidents/report?scope=all')).status, 403)
  console.log('PASS: unrelated user cannot see or fetch the incident')

  const analyst = await login('analyst', 'analyst')
  assert.deepEqual(await analyst.scopeOptions(), ['mine', 'queue', 'assigned'])
  await analyst.select('Incident scope', 'queue')
  await analyst.click('button', prefix, true)
  await analyst.see('button', 'Claim incident')
  const queueDetail = await analyst.api(detailPath)
  assert.equal(queueDetail.status, 200)
  assert.equal(queueDetail.body.analysis_id, null)
  assert.equal(queueDetail.body.investigation.basis, 'metadata_only')
  assert.deepEqual(queueDetail.body.investigation.signals, [])
  await analyst.see('h3', 'Investigation assistance')
  assert.ok(!JSON.stringify(queueDetail.body).includes(marker))
  assert.equal(await analyst.evaluate(m => document.body.innerText.includes(m), marker), false)
  await analyst.click('button', 'Claim incident')
  await analyst.see('button', 'Release to queue')
  await analyst.click('button', 'Release to queue')
  await analyst.see('strong', 'Incident released')
  await analyst.select('Incident scope', 'queue')
  await analyst.click('button', prefix, true)
  await analyst.click('button', 'Claim incident')
  await analyst.see('button', 'Close incident')
  await analyst.select('Review decision', 'inconclusive')
  await analyst.click('button', 'Close incident')
  await analyst.click('button', 'Confirm closure')
  await analyst.see('strong', 'Incident closed')
  const closed = await analyst.api(detailPath)
  assert.equal(closed.status, 200)
  assert.equal(closed.body.status, 'closed')
  assert.equal(closed.body.version, 5)
  assert.equal(closed.body.resolution, 'inconclusive')
  assert.equal(closed.body.investigation.feedback_state, 'inconclusive')
  assert.deepEqual(closed.body.events.map(e => e.action), ['created', 'claimed', 'released', 'claimed', 'closed'])
  console.log('PASS: analyst claim, release, reclaim and close; ordered timeline; metadata only')

  const admin = await login('admin', 'admin')
  assert.deepEqual(await admin.scopeOptions(), ['mine', 'queue', 'assigned', 'all'])
  await admin.select('Incident scope', 'all')
  await admin.click('button', prefix, true)
  await admin.see('strong', 'Incident closed')
  assert.equal(await admin.visible('button', 'Close incident'), false)
  const adminReport = await admin.api('/api/incidents/report?scope=all&days=90')
  assert.equal(adminReport.status, 200)
  assert.equal(adminReport.body.total, 1)
  assert.equal(adminReport.body.status_counts.closed, 1)
  assert.equal(adminReport.body.claimed_sample, 1)
  assert.equal(adminReport.body.closed_sample, 1)
  assert.equal(adminReport.body.resolution_counts.inconclusive, 1)
  assert.equal(adminReport.body.review_monitor.conclusive, 0)
  assert.equal(adminReport.body.review_monitor.matrix[item.risk_level].inconclusive, 1)
  assert.equal((await admin.api(detailPath)).body.investigation.basis, 'metadata_only')
  console.log('PASS: admin sees the closed incident and scoped aggregate metrics')

  await delay(4000)
  await owner.go('/incidents')
  await owner.click('button', prefix, true)
  await owner.see('strong', 'Incident closed')
  await owner.see('h2', 'SOC performance report')
  const downloadDir = await mkdtemp(join(profile, 'report-'))
  await cdp('Browser.setDownloadBehavior', { behavior: 'allow', browserContextId: owner.contextId, downloadPath: downloadDir })
  await owner.click('button', 'Export SOC CSV')
  const csv = await waitFor('aggregate CSV download', async () => {
    const contents = await readFile(join(downloadDir, 'phishing-guard-soc-report.csv'), 'utf8')
    return contents.includes('"mean_close_seconds"') ? contents : null
  })
  assert.ok(csv.includes('"closed","1"'))
  assert.ok(csv.includes('"schema","soc_report_v2"'))
  assert.ok(csv.includes('"review_' + item.risk_level.toLowerCase() + '_inconclusive","1"'))
  assert.ok(!csv.includes(marker) && !csv.includes(id))
  console.log('PASS: browser downloaded a scoped, metadata-free aggregate CSV')
  await owner.evaluate(() => localStorage.setItem('phishguard.preferences.v1', '{"language":"ar"}'))
  await owner.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true })
  await delay(4000)
  await owner.send('Page.reload')
  await owner.see('h1', 'الحوادث الأمنية')
  await owner.see('h2', 'تقرير أداء العمليات الأمنية')
  await owner.click('button', prefix, true)
  await owner.see('strong', 'تم إغلاق الحادثة')
  await owner.see('h3', 'المساعدة في التحقيق')
  await owner.see('h3', 'خطورة الكشف مقارنة بالمراجعة البشرية')
  assert.equal(await owner.evaluate(() => document.documentElement.dir), 'rtl')
  console.log('PASS: owner sees final review in Arabic RTL at a mobile viewport')
} finally {
  try { await cdp('Browser.close') } catch { browser.kill('SIGKILL') }
  socket?.close()
  if (browser.exitCode === null && browser.signalCode === null) {
    await Promise.race([new Promise(resolve => browser.once('exit', resolve)), delay(3000)])
    if (browser.exitCode === null && browser.signalCode === null) browser.kill('SIGKILL')
  }
  await rm(profile, { recursive: true, force: true })
}
