import assert from 'node:assert/strict'
import { mkdir, readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { resolve } from 'node:path'
import { AxeBuilder } from '@axe-core/playwright'
import { chromium, expect } from '@playwright/test'

const live = process.argv.includes('--live')
const dist = resolve('apps/panel-web/dist')
const fixtureMarker = 'NODEVEYR_STAGE01_BROWSER_FIXTURE_ONLY'
const fixtures = {
  online: { version: 1, ready: true, dataFormat: 1, code: 'READY', node: '24.24.0', sqlite: '3.54.1' },
  offline: { version: 1, ready: false, dataFormat: 1, code: 'PANEL_UNAVAILABLE' },
}
const mime = { html: 'text/html', svg: 'image/svg+xml', css: 'text/css', js: 'text/javascript', ico: 'image/x-icon' }
let fixtureState = 'online'
const fixtureServer = live ? null : createServer(async (request, response) => {
  const name = new URL(request.url, 'http://localhost').pathname
  response.setHeader('X-NodeVeyr-Fixture', fixtureMarker)
  if (name === '/health/ready') {
    response.writeHead(fixtureState === 'online' ? 200 : 503, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify(fixtures[fixtureState]))
    return
  }
  if (name === '/fixture.css') {
    response.writeHead(200, { 'Content-Type': 'text/css' }).end('#fixture-label{position:fixed;right:12px;bottom:12px;z-index:5;padding:6px 10px;background:#1c2837;color:#f5c675;border:1px solid #576578;border-radius:6px;font-size:12px}')
    return
  }
  const file = ['/', '/runtime', '/preferences'].includes(name) ? 'index.html' : name.slice(1)
  if (!/^(?:index\.html|assets\/[\w.-]+)$/.test(file)) { response.writeHead(404).end(); return }
  try {
    const source = await readFile(resolve(dist, file))
    const data = file === 'index.html' ? source.toString('utf8').replace('</head>', '<link rel="stylesheet" href="/fixture.css"></head>').replace('</body>', '<aside id="fixture-label" aria-label="Browser fixture">Browser fixture</aside></body>') : source
    response.writeHead(200, {
      'Content-Type': mime[file.split('.').at(-1)] ?? 'application/octet-stream',
      'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'",
    }).end(data)
  } catch {
    response.writeHead(404).end()
  }
})
if (fixtureServer) {
  fixtureServer.listen(0, '127.0.0.1')
  await once(fixtureServer, 'listening')
}
const url = live ? process.env.NODEVEYR_BROWSER_URL : 'http://127.0.0.1:' + fixtureServer.address().port
const states = live ? [process.env.NODEVEYR_BROWSER_EXPECT] : ['online', 'offline']
if (!url || states.some(state => !Object.hasOwn(fixtures, state))) throw new Error('Supply live browser URL and an online/offline expectation')
const readinessUrl = new URL('/health/ready', url).href
const output = resolve(process.env.NODEVEYR_BROWSER_EVIDENCE ?? 'test-results/stage-01', live ? 'live' : 'fixture')
await mkdir(output, { recursive: true })
try {
  const browser = await chromium.launch({ executablePath: process.env.NODEVEYR_BROWSER_EXECUTABLE })
  try {
    for (const width of [360, 768, 1440]) {
      for (const state of states) {
        fixtureState = state
        const context = await browser.newContext({ viewport: { width, height: 900 }, reducedMotion: 'reduce' })
        const page = await context.newPage()
        const errors = []
        page.on('pageerror', error => errors.push(error.message))
        const [readiness, response] = await Promise.all([
          page.waitForResponse(readinessUrl, { timeout: 5000 }),
          page.goto(url),
        ])
        assert.equal(await response.headerValue('x-nodeveyr-fixture'), live ? null : fixtureMarker)
        assert.equal(readiness.status(), state === 'online' ? 200 : 503)
        assert.deepEqual(await readiness.json(), fixtures[state])
        const status = page.getByRole('status')
        await expect(status).toContainText(state === 'online' ? 'Operational' : 'Unavailable')
        const layout = page.locator('.frame')
        assert.equal(await layout.evaluate(element => getComputedStyle(element).transitionDuration), '0s')
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
        await page.screenshot({ path: resolve(output, state + '-' + width + '.png') })
        await page.keyboard.press('Tab')
        await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused()
        const overviewAudit = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
        assert.deepEqual(overviewAudit.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target) })), [])

        await page.keyboard.press('Control+k')
        await expect(page.getByRole('dialog', { name: 'Commands' })).toBeVisible()
        const search = page.getByRole('textbox', { name: 'Find a page' })
        await expect(search).toBeFocused()
        await search.fill('zz')
        await expect(page.getByText('No matching pages.')).toBeVisible()
        await page.keyboard.press('Escape')
        await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused()
        await page.keyboard.press('Control+k')
        await search.fill('Runtime')
        await page.keyboard.press('Enter')
        await expect(page.getByRole('heading', { name: 'Runtime', exact: true })).toBeFocused()

        const trigger = page.getByRole('button', { name: 'View readiness' })
        await page.keyboard.press('Tab')
        await expect(trigger).toBeFocused()
        await page.keyboard.press('Enter')
        await expect(page.getByRole('button', { name: 'Close readiness' })).toBeFocused()
        await expect(page).toHaveURL(/\/runtime\?inspector=readiness/)
        await page.keyboard.press('Tab')
        await expect(page.getByRole('tab', { name: 'Summary' })).toBeFocused()
        await page.keyboard.press('ArrowRight')
        await expect(page.getByRole('tab', { name: 'Versions' })).toBeFocused()
        await expect(page.getByRole('tab', { name: 'Versions' })).toHaveAttribute('aria-selected', 'true')
        await page.keyboard.press('Escape')
        await expect(trigger).toBeFocused()
        assert.deepEqual(errors, [])
        await context.close()
        console.log('PASS ' + (live ? 'live' : 'fixture') + ' ' + state + ' ' + width + ' px / Chromium ' + browser.version())
      }
    }
  } finally {
    await browser.close()
  }
} finally {
  fixtureServer?.close()
}
