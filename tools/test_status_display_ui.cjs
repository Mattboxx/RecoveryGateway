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
      const errors = [], posts = [];
      page.on('pageerror', e => errors.push(e.message));
      await install(page);
      const state = { enabled: false, flip: false, backlight_low: false, timeout_min: 0,
        pins: [10, 11, 12, 13, 14, 21], restart_required: false, status: 'Off' };
      let refuse = false, needsRestart = true;
      await page.route('http://esp32.test/api/status-display', route => {
        if (route.request().method() === 'POST') {
          posts.push(route.request().postDataJSON());
          if (refuse) return route.fulfill({ status: 400, body: 'Use six different free GPIOs' });
          Object.assign(state, posts.at(-1), { restart_required: needsRestart });
        }
        return route.fulfill({ contentType: 'application/json', body: JSON.stringify(state) });
      });
      await page.goto('http://esp32.test/#system/general');
      await page.locator('#lcd-status').filter({ hasText: 'Off' }).waitFor();
      assert.equal(await page.locator('#lcd-pins').inputValue(), '10, 11, 12, 13, 14, 21');
      assert.equal(await page.locator('#lcd-enabled').isChecked(), false);
      const banner = page.locator('#pendingRebootBanner');
      assert.equal(await banner.isVisible(), false);
      await page.locator('label.feature-switch').filter({ has: page.locator('#lcd-enabled') }).click();
      await page.locator('#lcd-timeout').fill('10');
      await page.locator('#lcd-flip').check();
      await page.locator('#lcd-save').click();
      await page.locator('#lcd-status').filter({ hasText: 'Restart to apply' }).waitFor();
      assert.deepEqual(posts, [{ enabled: true, flip: true, backlight_low: false, timeout_min: 10, pins: [10, 11, 12, 13, 14, 21] }]);
      await banner.waitFor({ state: 'visible' });
      /* Undoing the change asks the device whether anything else still needs a restart. */
      const asked = page.waitForRequest('http://esp32.test/api/status');
      needsRestart = false;
      await page.locator('#lcd-save').click();
      await asked;
      refuse = true;
      await page.locator('#lcd-pins').fill('10, , x');
      await page.locator('#lcd-save').click();
      await page.locator('#lcd-status').filter({ hasText: 'Use six different' }).waitFor();
      assert.deepEqual(posts[2].pins, [10, null, null]);
      assert.equal(await page.locator('#lcd-pins').inputValue(), '10, , x');
      assert.equal(await page.locator('#lcd-save').isEnabled(), true);
      const box = await page.locator('#lcd-card').boundingBox();
      assert(box.x >= 0 && box.x + box.width <= width + 1);
      assert.deepEqual(errors, []);
      if (process.env.STATUS_DISPLAY_PREVIEW) await page.locator('#lcd-card').screenshot({ path: `${process.env.STATUS_DISPLAY_PREVIEW}/ui-${width}.png` });
      await context.close();
    }
    console.log('PASS status screen card desktop/mobile: load, save, restart notice, refused pins and layout');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
