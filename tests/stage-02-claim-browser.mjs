import { readFileSync } from 'node:fs'
import { chromium, expect } from '@playwright/test'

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
  await expect(page.getByRole('heading', { name: 'Owner account created' })).toBeVisible()
  step = 'reloading the recorded setup phase'
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Owner account created' })).toBeVisible()
  console.log('Passed Chromium owner claim and restored setup phase at 360 px.')
} catch (error) {
  if (step === 'opening the loopback setup form') throw error
  throw new Error('Browser fixture failed while ' + step)
} finally {
  await browser.close()
}
