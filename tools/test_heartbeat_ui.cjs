/* Actual SPA, synthetic API, no device access. */
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { install } = require('./ui_fixture.cjs');

(async () => {
  const browser = await chromium.launch({ channel: process.env.TEST_BROWSER_CHANNEL || 'chrome' });
  try {
    for (const width of [390, 1440]) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, locale: 'en-US' });
      await context.addInitScript(() => localStorage.setItem('ui-advanced', '1'));
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', e => errors.push(e.message));
      await install(page);
      let state = { enabled: false, interval_s: 300, has_url: true, running: false,
        last_http: 0, last_ok_ago_s: -1, failures: 0, status: 'Disabled' };
      const posts = [];
      let refuse = false;
      await page.route('http://esp32.test/api/heartbeat', route => {
        if (route.request().method() === 'POST') {
          posts.push(route.request().postDataJSON());
          if (refuse) return route.fulfill({ status: 409, body: 'Heartbeat in progress; retry settings shortly' });
          Object.assign(state, { enabled: posts.at(-1).enabled, interval_s: posts.at(-1).interval_s,
            status: 'Heartbeat scheduled' });
          return route.fulfill({ contentType: 'application/json', body: '{"ok":true}' });
        }
        return route.fulfill({ contentType: 'application/json', body: JSON.stringify(state) });
      });
      await page.goto('http://esp32.test/#automation/notifications');
      await page.locator('#heartbeat-url-hint').filter({ hasText: 'A secret URL is saved' }).waitFor();
      assert.equal(await page.locator('#heartbeat-url').inputValue(), '');
      assert.equal(await page.locator('#heartbeat-card').getAttribute('data-feature-state'), 'disabled');
      await page.locator('label.feature-switch').filter({ has: page.locator('#heartbeat-enabled') }).click();
      assert.equal(await page.locator('#heartbeat-enabled').isChecked(), true);
      await page.locator('#heartbeat-url').fill('https://monitor.example/ping/example');
      await page.locator('#heartbeat-interval').fill('59');
      await page.locator('#heartbeat-save').click();
      await page.locator('#heartbeat-status').filter({ hasText: 'Choose an interval' }).waitFor();
      assert.equal(posts.length, 0);
      await page.locator('#heartbeat-interval').fill('300');
      await page.locator('#heartbeat-save').click();
      await page.locator('#heartbeat-status').filter({ hasText: 'Heartbeat scheduled' }).waitFor();
      assert.equal(posts.length, 1);
      assert.equal(posts[0].enabled, true);
      assert.equal(posts[0].url, 'https://monitor.example/ping/example');
      assert.equal(await page.locator('#heartbeat-url').inputValue(), '');
      refuse = true;
      await page.locator('#heartbeat-save').click();
      await page.locator('#heartbeat-status').filter({ hasText: 'not saved' }).waitFor();
      assert.equal(await page.locator('#heartbeat-save').isEnabled(), true);
      const layout = await page.evaluate(() => {
        const r = document.getElementById('heartbeat-card').getBoundingClientRect();
        return { left: r.left, right: r.right, width: innerWidth };
      });
      assert(layout.left >= 0 && layout.right <= layout.width + 1);
      assert.deepEqual(errors, []);
      await page.locator('#heartbeat-card').screenshot({ path: `build/heartbeat-319/ui-${width}.png` });
      await context.close();
    }
    console.log('PASS heartbeat desktop/mobile: disabled state, hidden URL, interval validation, save, busy response and layout');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
