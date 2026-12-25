/* Real SPA, synthetic API: blocked exit node -> direct-access window -> close,
 * and the exit-node DNS switch alone enables Save and is sent. */
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { install, data } = require('./ui_fixture.cjs');
(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext({ viewport: { width: 390, height: 844 }, locale: 'en-US' });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await install(page);
    const status = JSON.parse(JSON.stringify(data['/api/status']));
    await page.route('**/api/status', route => route.fulfill({ json: status }));
    const asked = [];
    await page.route('**/api/tailscale/direct', route => {
      const seconds = route.request().postDataJSON().seconds;
      asked.push(seconds);
      Object.assign(status.tailscale, { direct_access_min: seconds / 60, exit_blocked: !seconds });
      return route.fulfill({ json: { ok: true, direct_access_min: seconds / 60 } });
    });
    let posted = null;
    await page.route('**/api/tailscale', route => {
      if (route.request().method() === 'POST') { posted = route.request().postDataJSON(); return route.fulfill({ json: { ok: true, restart_required: false } }); }
      return route.fulfill({ json: data['/api/tailscale'] });
    });
    const shown = id => page.locator('#' + id).isVisible();
    const open = async () => { await page.goto('about:blank'); await page.goto('http://esp32.test/#status');
      await page.waitForFunction(() => document.getElementById('ts-badge').textContent.trim() !== '—'); };

    await open();                                            /* no exit node: nothing extra */
    assert.equal(await shown('ts-direct'), false);
    Object.assign(status.tailscale, { exit_node_ip: '100.64.0.9', exit_blocked: false, direct_access_min: 0 });
    await open();                                            /* exit node working: nothing extra */
    assert.equal(await shown('ts-direct'), false);
    Object.assign(status.tailscale, { connected: false, exit_blocked: true });
    await open();
    assert.equal(await shown('ts-direct-blocked'), true);
    assert.equal(await shown('ts-direct-on'), true);
    assert.equal(await shown('ts-direct-off'), false);
    await page.click('#ts-direct-on');
    assert.deepEqual(asked, [], 'nothing before the confirmation');
    await page.getByRole('button', { name: 'Allow', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('ts-direct-open').offsetParent !== null);
    assert.deepEqual(asked, [600]);
    assert.equal(await page.locator('#ts-direct-left').textContent(), '10');
    assert.equal(await shown('ts-direct-blocked'), false);
    assert.equal(await shown('ts-direct-on'), false);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'no sideways scroll');
    await page.click('#ts-direct-off');
    await page.waitForFunction(() => document.getElementById('ts-direct-on').offsetParent !== null);
    assert.deepEqual(asked, [600, 0]);

    await page.goto('about:blank'); await page.goto('http://esp32.test/#tailscale');
    const sub = await page.evaluate(() => document.getElementById('ts-exit-dns').closest('.subpage').dataset.sub);
    await page.evaluate(([s]) => document.querySelector(`.subnav[data-page="tailscale"] [data-sub="${s}"]`).click(), [sub]);
    await page.waitForFunction(() => document.getElementById('ts-save').disabled === true &&
      document.getElementById('ts-hostname').value === 'recovery-gateway');
    assert.equal(await page.locator('#ts-exit-dns').isChecked(), false, 'off by default');
    await page.locator('#ts-exit-dns').locator('..').click();
    assert.equal(await page.locator('#ts-save').isDisabled(), false);
    await page.click('#ts-save');
    for (let i = 0; i < 50 && !posted; i++) await page.waitForTimeout(50);
    assert.ok(posted, 'settings posted');
    assert.equal(posted.settings.exit_node_dns, true);
    assert.deepEqual(errors, []);
    console.log('PASS: blocked exit node offers a confirmed 10-minute direct window that can be closed; exit-node DNS off by default and saved (synthetic)');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exit(1); });
