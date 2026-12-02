/* Real SPA, synthetic API: disabled/unknown states, drafts, save and mobile. */
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { install } = require('./ui_fixture.cjs');
const config = () => ({ enabled: false, interface: 'uplink', tunnel_port: 4430,
  peers: '', groups: '239.0.0.69:4403', bridge_groups: false, status: 'Off',
  to_peers: 0, from_peers: 0, dropped_duplicate: 0, dropped_budget: 0,
  dropped_unknown_peer: 0, dropped_unknown_group: 0, dropped_source: 0, send_errors: 0 });
(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    for (const width of [320, 390, 1440]) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, locale: 'en-US' });
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', e => errors.push(e.message));
      await install(page);
      let value = {}; // Unknown state must never masquerade as loaded OFF.
      let saved;
      await page.route('**/api/mesh-relay', async route => {
        if (route.request().method() === 'POST') {
          saved = route.request().postDataJSON();
          value = { ...config(), ...saved, status: saved.enabled ? 'Waiting for local and Tailnet addresses' : 'Off' };
          return route.fulfill({ json: { ok: true } });
        }
        return route.fulfill({ json: value });
      });
      await page.goto('http://esp32.test/#network');
      await page.click('.subnav[data-page="network"] [data-sub="multicast"]');
      await page.waitForFunction(() => document.getElementById('mrelay-status').textContent.includes('Unavailable'));
      assert.equal(await page.locator('#mrelay-enabled').isDisabled(), true);
      assert.equal(await page.locator('#mrelay-save').isDisabled(), true);
      value = config();
      await page.click('#mrelay-refresh');
      await page.waitForFunction(() => !document.getElementById('mrelay-enabled').disabled);
      assert.equal(await page.locator('#mrelay-enabled').isChecked(), false);
      await page.locator('#mrelay-enabled').locator('..').click();
      await page.fill('#mrelay-peers', '100.64.0.2');
      await page.click('#mrelay-refresh');
      await page.waitForFunction(() => document.getElementById('mrelay-status').textContent === 'Off');
      assert.equal(await page.locator('#mrelay-peers').inputValue(), '100.64.0.2');
      assert.equal(await page.locator('#mrelay-enabled').isChecked(), true);
      await page.click('#mrelay-save');
      await page.waitForFunction(() => document.getElementById('mrelay-badge').textContent === 'Waiting');
      assert.deepEqual(saved, { enabled: true, interface: 'uplink', tunnel_port: 4430,
        peers: '100.64.0.2', groups: '239.0.0.69:4403', bridge_groups: false });
      assert.equal(await page.locator('#mrelay-save').isDisabled(), true);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
      assert.equal(overflow, false, `horizontal overflow at ${width}px`);
      assert.deepEqual(errors, []);
      await context.close();
    }
    console.log('PASS: multicast UI unknown/off, draft preservation, save and 320/390/1440px (synthetic)');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exit(1); });
