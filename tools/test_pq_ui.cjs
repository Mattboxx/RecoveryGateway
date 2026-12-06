/* Real SPA, synthetic API: the post-quantum handshake switch alone enables
 * Save and is sent; an image without it disables the switch; PQ peer badges. */
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { install, data } = require('./ui_fixture.cjs');
(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    for (const available of [true, false]) {
      const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'en-US' });
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', e => errors.push(e.message));
      await install(page);
      const base = JSON.parse(JSON.stringify(data['/api/tailscale']));
      base.settings.pq_handshake = false;
      base.settings.pq_handshake_available = available;
      base.peers = [
        { hostname: 'pc.tail.ts.net', online: true, direct_path: true, vpn_ip: '100.64.0.2', subnet_routes: [], pq_handshake: true, pq_session: true },
        { hostname: 'nas.tail.ts.net', online: true, direct_path: true, vpn_ip: '100.64.0.3', subnet_routes: [], pq_handshake: true, pq_session: false },
        { hostname: 'old.tail.ts.net', online: true, direct_path: true, vpn_ip: '100.64.0.4', subnet_routes: [] },
      ];
      let posted = null;
      await page.route('**/api/tailscale', async route => {
        if (route.request().method() === 'POST') { posted = route.request().postDataJSON(); return route.fulfill({ json: { ok: true, restart_required: true } }); }
        return route.fulfill({ json: base });
      });
      await page.goto('http://esp32.test/#tailscale');
      const sub = await page.evaluate(() => document.getElementById('ts-pq-handshake').closest('.subpage').dataset.sub);
      await page.click(`.subnav[data-page="tailscale"] [data-sub="${sub}"]`);
      await page.waitForFunction(() => document.getElementById('ts-save').disabled === true &&
        document.getElementById('ts-hostname').value === 'recovery-gateway');
      assert.equal(await page.locator('#ts-pq-handshake').isChecked(), false);
      if (!available) {
        assert.equal(await page.locator('#ts-pq-handshake').isDisabled(), true);
        assert.match(await page.locator('#ts-pq-hint').textContent(), /Not included/);
      } else {
        assert.equal(await page.locator('#ts-pq-handshake').isDisabled(), false);
        await page.locator('#ts-pq-handshake').locator('..').click();
        assert.equal(await page.locator('#ts-pq-handshake').isChecked(), true);
        assert.equal(await page.locator('#ts-save').isDisabled(), false, 'Save must enable for the PQ switch alone');
        await page.click('#ts-save');
        for (let i = 0; i < 50 && !posted; i++) await page.waitForTimeout(50);
        assert.ok(posted, 'settings posted');
        assert.equal(posted.settings.pq_handshake, true);
      }
      await page.click('.subnav[data-page="tailscale"] [data-sub="peers"]');
      await page.waitForFunction(() => document.getElementById('ts-peers-body').textContent.includes('old'));
      const rows = await page.$$eval('#ts-peers-body tbody tr', trs => trs.map(t => t.textContent));
      assert.match(rows.find(r => r.includes('pc')), /PQ(?!…)/);
      assert.match(rows.find(r => r.includes('nas')), /PQ…/);
      assert.doesNotMatch(rows.find(r => r.includes('old')), /PQ/);
      assert.deepEqual(errors, []);
      await context.close();
    }
    console.log('PASS: PQ switch alone enables Save and is sent; unavailable image disables it; PQ / PQ… / no badge per peer (synthetic)');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exit(1); });
