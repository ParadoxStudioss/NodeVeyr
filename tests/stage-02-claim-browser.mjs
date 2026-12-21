import { readFileSync } from 'node:fs'
import { chromium, expect } from '@playwright/test'
import { TOTP } from 'otpauth'

const [url, publicKeyPin, executablePath] = process.argv.slice(2)
if (!/^https:\/\/127\.0\.0\.1:[0-9]+$/.test(url ?? '') || !/^[A-Za-z0-9+/]{43}=$/.test(publicKeyPin ?? '')) {
  throw new Error('Supply the disposable loopback HTTPS URL and fixture certificate SPKI pin')
}

const { token } = JSON.parse(readFileSync(0, 'utf8'))
const browser = await chromium.launch({
  executablePath,
  args: ['--ignore-certificate-errors-spki-list=' + publicKeyPin],
})
let step = 'opening the loopback setup form'
try {
  const page = await browser.newPage({ viewport: { width: 360, height: 800 } })
  await page.goto(url)
  await expect(page.getByRole('heading', { name: 'Create the owner account' })).toBeVisible()
  await expect(page.getByLabel('Setup code')).toHaveAttribute('type', 'password')
  await expect(page.getByLabel('Password', { exact: true })).toHaveAttribute('autocomplete', 'new-password')
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  step = 'submitting the synthetic owner claim'
  await page.getByLabel('Setup code').fill(token)
  await page.getByLabel('Username').fill('browser.owner')
  await page.getByLabel('Time zone').fill('Europe/Budapest')
  await page.getByLabel('Password', { exact: true }).fill('Browser fixture passphrase 39')
  const [response] = await Promise.all([
    page.waitForResponse(item => item.url().endsWith('/api/setup/claim') && item.request().method() === 'POST'),
    page.getByRole('button', { name: 'Create owner account' }).click(),
  ])
  expect(response.status()).toBe(201)
  expect(await response.headerValue('x-nodeveyr-setup-session')).toBeNull()
  const cookies = await page.context().cookies(url)
  expect(cookies).toContainEqual(expect.objectContaining({
    name: '__Host-NodeVeyr-Setup', httpOnly: true, secure: true, sameSite: 'Strict', path: '/',
  }))
  await expect(page.getByRole('heading', { name: 'Owner account created' })).toBeVisible()
  step = 'reloading the recorded setup phase'
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Owner account created' })).toBeVisible()
  const anonymous = await browser.newPage()
  await anonymous.goto(url)
  await expect(anonymous.getByRole('heading', { name: 'Owner setup requires authorization' })).toBeVisible()
  step = 'resuming setup in a new browser session'
  await anonymous.getByLabel('Username').fill('browser.owner')
  await anonymous.getByLabel('Password', { exact: true }).fill('Browser fixture passphrase 39')
  await anonymous.getByRole('button', { name: 'Resume owner setup' }).click()
  await expect(anonymous.getByRole('heading', { name: 'Owner account created' })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Owner setup requires authorization' })).toBeVisible()
  step = 'confirming authenticator enrollment'
  await anonymous.getByRole('button', { name: 'Set up authenticator' }).click()
  const key = anonymous.getByLabel('Authenticator setup key', { exact: true })
  await expect(key).toBeVisible()
  const totp = new TOTP({ secret: await key.inputValue() })
  const untilNewStep = 30_000 - (Date.now() % 30_000)
  if (untilNewStep < 10_000) await new Promise(resolve => setTimeout(resolve, untilNewStep + 50))
  const timestamp = Date.now()
  await anonymous.getByLabel('Authenticator code').fill(totp.generate({ timestamp: timestamp - 30_000 }))
  await anonymous.getByRole('button', { name: 'Confirm authenticator' }).click()
  await expect(anonymous.getByRole('heading', { name: 'Authenticator enrolled' })).toBeVisible()
  step = 'generating owner recovery codes'
  await anonymous.getByText('Recovery codes', { exact: true }).click()
  // Enrollment and recovery issuance share an authenticator attempt limiter.
  await new Promise(resolve => setTimeout(resolve, 1100))
  await anonymous.getByLabel('Fresh authenticator code').fill(totp.generate({ timestamp }))
  const [issued] = await Promise.all([
    anonymous.waitForResponse(item => item.url().endsWith('/api/setup/recovery-codes')),
    anonymous.getByRole('button', { name: 'Generate recovery codes' }).click(),
  ])
  step = 'reading recovery codes after HTTP ' + issued.status()
  expect(issued.status()).toBe(201)
  const codes = anonymous.locator('details li code')
  await expect(codes).toHaveCount(8)
  const recoveryCode = await codes.first().textContent()
  await anonymous.getByRole('button', { name: 'Hide recovery codes' }).click()
  await expect(codes).toHaveCount(0)
  step = 'signing out of setup'
  await anonymous.getByRole('button', { name: 'Sign out' }).click()
  await expect(anonymous.getByRole('heading', { name: 'Owner setup requires authorization' })).toBeVisible()
  expect((await anonymous.context().cookies(url)).some(cookie => cookie.name === '__Host-NodeVeyr-Setup')).toBe(false)
  await anonymous.reload()
  await expect(anonymous.getByLabel('Authenticator code')).toBeVisible()
  step = 'resuming with a recovery code'
  await anonymous.getByRole('button', { name: 'Use a recovery code' }).click()
  await expect(anonymous.getByLabel('Recovery code')).toHaveAttribute('type', 'password')
  await anonymous.getByLabel('Username').fill('browser.owner')
  await anonymous.getByLabel('Password', { exact: true }).fill('Browser fixture passphrase 39')
  await anonymous.getByLabel('Recovery code').fill(recoveryCode)
  await anonymous.getByRole('button', { name: 'Resume owner setup' }).click()
  await expect(anonymous.getByRole('heading', { name: 'Authenticator enrolled' })).toBeVisible()
  step = 'verifying the authenticator for license staging'
  const license = anonymous.getByLabel('FXServer license key')
  await expect(license).toHaveAttribute('type', 'password')
  const fixtureLicense = 'fixture-browser_license-2026'
  await license.fill(fixtureLicense)
  const [blocked] = await Promise.all([
    anonymous.waitForResponse(item => item.url().endsWith('/api/setup/license')),
    anonymous.getByRole('button', { name: 'Save license' }).click(),
  ])
  step = 'checking the license denial after HTTP ' + blocked.status()
  expect(blocked.status()).toBe(403)
  expect(await blocked.json()).toEqual({ code: 'step_up_required' })
  const stepUp = anonymous.getByLabel('Authenticator verification code')
  await expect(stepUp).toBeVisible()
  await expect(anonymous.locator('body')).not.toContainText(fixtureLicense)
  await new Promise(resolve => setTimeout(resolve, 1100))
  await stepUp.fill(totp.generate({ timestamp: timestamp + 30_000 }))
  const [elevated] = await Promise.all([
    anonymous.waitForResponse(item => item.url().endsWith('/api/setup/mfa/step-up')),
    anonymous.getByRole('button', { name: 'Verify authenticator' }).click(),
  ])
  step = 'checking authenticator verification after HTTP ' + elevated.status()
  expect(elevated.status()).toBe(201)
  await expect(license).toBeVisible()
  await expect(license).toHaveValue('')
  step = 'saving the masked license'
  await license.fill(fixtureLicense)
  const [saved] = await Promise.all([
    anonymous.waitForResponse(item => item.url().endsWith('/api/setup/license')),
    anonymous.getByRole('button', { name: 'Save license' }).click(),
  ])
  expect(saved.status()).toBe(200)
  expect(await saved.json()).toEqual({ phase: 'allocation_readiness', licenseConfigured: true })
  await anonymous.reload()
  await expect(anonymous.getByText('FXServer license saved.')).toBeVisible()
  await expect(license).toHaveCount(0)
  await expect(anonymous.locator('body')).not.toContainText(fixtureLicense)
  await anonymous.getByRole('button', { name: 'Set up the game later' }).click()
  await expect(anonymous.getByRole('heading', { name: 'Game setup deferred' })).toBeVisible()
  step = 'checking owner credential change with an already used authenticator code'
  await anonymous.getByRole('button', { name: 'Change owner credentials' }).click()
  const replacement = 'Replacement browser fixture password'
  async function changeOwner(code) {
    await anonymous.getByLabel('New username').fill('browser.replacement')
    await anonymous.getByLabel('New password').fill(replacement)
    await anonymous.getByLabel('Fresh authenticator code').fill(code)
    const [submitted] = await Promise.all([
      anonymous.waitForResponse(item => item.url().endsWith('/api/setup/owner-credentials')),
      anonymous.getByRole('button', { name: 'Replace owner credentials' }).click(),
    ])
    return submitted.status()
  }
  expect(await changeOwner(totp.generate({ timestamp: timestamp + 30_000 }))).toBe(400)
  step = 'changing owner credentials with a fresh authenticator code'
  const targetStep = Math.floor(timestamp / 30_000) + 2
  await new Promise(resolve => setTimeout(resolve, Math.max(1100, (targetStep - 1) * 30_000 - Date.now() + 200)))
  expect(await changeOwner(totp.generate({ timestamp: targetStep * 30_000 }))).toBe(200)
  await expect(anonymous.getByRole('heading', { name: 'Owner setup requires authorization' })).toBeVisible()
  expect((await anonymous.context().cookies(url)).some(cookie => cookie.name === '__Host-NodeVeyr-Setup')).toBe(false)
  step = 'enrolling a new authenticator for the changed owner credentials'
  await anonymous.getByLabel('Username').fill('browser.replacement')
  await anonymous.getByLabel('Password', { exact: true }).fill(replacement)
  await anonymous.getByRole('button', { name: 'Resume owner setup' }).click()
  await anonymous.getByRole('button', { name: 'Set up authenticator' }).click()
  await expect(key).toBeVisible()
  expect(await key.inputValue()).not.toBe(totp.secret.base32)
  const newTOTP = new TOTP({ secret: await key.inputValue() })
  await anonymous.getByLabel('Authenticator code').fill(newTOTP.generate())
  await anonymous.getByRole('button', { name: 'Confirm authenticator' }).click()
  await expect(anonymous.getByRole('heading', { name: 'Game setup deferred' })).toBeVisible()
  await expect(anonymous.getByText('FXServer license saved.')).toBeVisible()
  step = 'checking the owner runtime status'
  await expect(anonymous.getByRole('heading', { name: 'FXServer process' })).toBeVisible()
  await expect(anonymous.getByRole('status').filter({ hasText: 'FXServer supervision is inactive' })).toBeVisible()
  const [runtimeStatus] = await Promise.all([
    anonymous.waitForResponse(item => item.url().endsWith('/api/runtime/status')),
    anonymous.getByRole('button', { name: 'Refresh process status' }).click(),
  ])
  expect(runtimeStatus.status()).toBe(200)
  expect(await runtimeStatus.json()).toEqual({ state: 'inactive' })
  console.log('Passed Chromium owner runtime status and refresh on the inactive game fixture.')
  step = 'checking player roster selection and stale sessions'
  await expect(anonymous.getByText('Live roster unavailable.')).toBeVisible()
  // Force the polling fallback for this fixture; the separate Stage 4 stream test exercises WebSockets.
  await anonymous.routeWebSocket('**/api/runtime/events', ws => ws.close())
  await anonymous.reload()
  let roster = { bridge: { state: 'ready' }, sessions: [
    { id: 'boot.1.1', name: 'Zeta', source: 2, joinedMs: 12000 },
    { id: 'boot.1.2', name: 'Alpha', source: 7, joinedMs: 45000 },
  ] }
  await anonymous.route('**/api/runtime/players', route => route.fulfill({ json: roster }))
  const region = anonymous.getByRole('region', { name: 'Player roster' })
  await region.getByLabel('Filter by name or source').fill('Alpha')
  await region.getByRole('button', { name: 'Alpha · 7' }).click()
  await expect(anonymous).toHaveURL(/[?&]playerSession=boot\.1\.2/)
  await anonymous.reload()
  const inspector = anonymous.getByRole('region', { name: 'Player inspector' })
  await expect(inspector.getByRole('heading', { name: 'Alpha' })).toBeVisible()
  await expect(inspector.getByText('Server source 7. Joined at 45 seconds of server uptime.')).toBeVisible()
  roster = { bridge: { state: 'ready' }, sessions: [{ id: 'boot.1.3', name: 'Replacement', source: 7, joinedMs: 60000 }] }
  await expect(inspector.getByText('This player session is no longer active.')).toBeVisible()
  await expect(inspector.getByRole('heading', { name: 'Replacement' })).toHaveCount(0)
  console.log('Passed Chromium roster filtering, URL restoration and source reuse isolation.')
  console.log('Passed Chromium owner claim, MFA, sign-out, recovery codes, masked license, and owner credential change.')
} catch (error) {
  if (step === 'opening the loopback setup form') throw error
  throw new Error('Browser fixture failed while ' + step)
} finally {
  await browser.close()
}
