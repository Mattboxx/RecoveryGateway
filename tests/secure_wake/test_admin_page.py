"""Browser preview with fictional API data; never contacts a board."""
from pathlib import Path
import json
import unittest
import sys

from PIL import Image
from playwright.sync_api import sync_playwright
import zxingcpp

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / ('build/secure-wake-tests' if (ROOT / 'main/wake_access').is_dir() else 'artifacts')
OUTPUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT / 'tools'))
from prepare_admin_page import assemble


class DashboardPageTests(unittest.TestCase):
    def test_offline_login_enrollment_qr_download_and_revocation(self):
        page_source = assemble()
        grant = {'name': 'Fictional phone', 'client_id': '1' * 32, 'macs': ['02:10:20:30:40:50']}
        enrollment = {
            'format': 'wake-relay-enrollment-1-experimental', 'revision': '1-draft.1',
            'name': 'Fictional phone', 'relay_id': 'fictional-relay',
            'spki_sha256': 'a' * 64, 'token': 'c' * 64, 'macs': grant['macs'],
            'local_endpoint': 'https://192.0.2.1:9443',
            'remote_endpoint': 'https://100.100.10.20:9443',
            'client_id': '2' * 32, 'label_saved': True,
        }
        status = {
            'grants': [grant], 'max_grants': 4,
            'saved_targets': [{'name': 'Fictional desktop', 'mac': grant['macs'][0]}, {'name': 'Fictional laptop', 'mac': '02:AA:BB:CC:DD:EE'}],
            'dashboard_port': 8080,
            'certificate_expires': '2027-11-30T14:40:17Z', 'spki_sha256': 'a' * 64,
            'local_endpoint': enrollment['local_endpoint'], 'remote_endpoint': enrollment['remote_endpoint'],
        }
        paths, errors, issues = [], [], []

        def respond(route):
            path = route.request.url.split('/')[-1]
            if route.request.url == 'https://relay.test/manage':
                route.fulfill(status=200, content_type='text/html', body=page_source,
                    headers={'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})
                return
            paths.append(path)
            data = {'ok': True}
            if path == 'challenge':
                data = {'salt': 'a' * 32, 'nonce': 'b' * 32, 'iterations': 1000, 'context': 'wake-admin-login-v1'}
            elif path == 'status': data = status
            elif path == 'issue':
                issues.append(route.request.post_data_json)
                if len(issues) == 1:
                    route.fulfill(status=403, content_type='application/json', body=json.dumps({'error': 'hold_BOOT_then_create_access'}))
                    return
                enrollment.update(route.request.post_data_json)
                data = enrollment
            route.fulfill(status=200, content_type='application/json', body=json.dumps(data))

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(channel='msedge' if sys.platform == 'win32' else None, headless=True)
            try:
                page = browser.new_page(viewport={'width': 1000, 'height': 850})
                page.on('pageerror', lambda error: errors.append(str(error)))
                page.route('**/*', respond)
                page.goto('https://relay.test/manage')
                page.get_by_label('Password', exact=True).fill('fictional-password')
                page.get_by_role('button', name='Sign in', exact=True).click()
                page.get_by_text('1 of 4 credentials').wait_for()
                self.assertEqual(page.get_by_label('Password', exact=True).input_value(), '')
                # Blank names now show visible inline feedback, without a request.
                page.get_by_role('button', name='Create credential & QR', exact=True).click()
                page.get_by_text('Enter a phone or app name, for example My phone.').first.wait_for()
                self.assertNotIn('issue', paths)
                page.get_by_label('Phone or app name').fill('Fictional phone')
                page.get_by_role('button', name='Create credential & QR', exact=True).click()
                page.get_by_text('Choose at least one PC above, or enter its adapter MAC below.').first.wait_for()
                self.assertNotIn('issue', paths)
                page.get_by_role('checkbox', name='Fictional desktop', exact=False).check()
                page.get_by_role('checkbox', name='Fictional desktop', exact=False).uncheck()
                self.assertEqual(page.locator('#macs').input_value(), '')
                page.get_by_role('checkbox', name='Fictional desktop', exact=False).check()
                page.get_by_role('checkbox', name='Fictional laptop', exact=False).check()
                self.assertEqual(page.locator('#selection-summary').inner_text(), '2 adapters selected')
                page.locator('#manual-adapters summary').click()
                page.locator('#macs').fill('01:10:20:30:40:50')
                page.get_by_role('button', name='Create credential & QR', exact=True).click()
                self.assertIn('Check the manual MAC list', page.locator('#form-message').inner_text())
                self.assertNotIn('issue', paths)
                # Manual duplicates/formats normalize; checkbox state follows the full list.
                page.locator('#macs').fill('02-10-20-30-40-50\n021020304050\n02:AA:BB:CC:DD:EE')
                self.assertTrue(page.get_by_role('checkbox', name='Fictional laptop', exact=False).is_checked())
                page.get_by_role('checkbox', name='Fictional laptop', exact=False).uncheck()
                self.assertEqual(page.locator('#macs').input_value(), '02:10:20:30:40:50')
                page.get_by_role('checkbox', name='Fictional laptop', exact=False).check()
                self.assertEqual(page.locator('#dashboard-link').get_attribute('href'), 'http://relay.test:8080/')
                page.get_by_role('button', name='Create credential & QR', exact=True).click()
                page.locator('#form-message').get_by_text('Hold BOOT on the board', exact=False).wait_for()
                self.assertTrue(page.locator('#export').is_hidden())
                self.assertFalse(page.locator('#issue-button').is_disabled())
                page.get_by_role('button', name='Create credential & QR', exact=True).click()
                page.locator('#qr svg').wait_for()
                self.assertEqual(issues[-1], {'name': 'Fictional phone', 'macs': ['02:10:20:30:40:50', '02:AA:BB:CC:DD:EE']})
                qr_path = OUTPUT / 'wake-admin-fictional-qr.png'
                page.locator('#qr').screenshot(path=str(qr_path))
                decoded = zxingcpp.read_barcodes(Image.open(qr_path))
                self.assertEqual(len(decoded), 1)
                self.assertEqual(json.loads(decoded[0].text), enrollment)
                with page.expect_download() as download:
                    page.get_by_role('button', name='Download enrollment file').click()
                self.assertEqual(json.loads(Path(download.value.path()).read_text()), enrollment)
                page.evaluate('scrollTo(0,0)')
                page.wait_for_timeout(400)
                page.screenshot(path=str(OUTPUT / 'wake-admin-desktop-preview.png'), full_page=True)
                page.set_viewport_size({'width': 360, 'height': 800})
                self.assertFalse(page.evaluate('document.documentElement.scrollWidth > innerWidth'))
                page.screenshot(path=str(OUTPUT / 'wake-admin-mobile-preview.png'), full_page=True)
                page.set_viewport_size({'width': 320, 'height': 800})
                self.assertFalse(page.evaluate('document.documentElement.scrollWidth > innerWidth'))
                self.assertEqual(page.evaluate("getComputedStyle(document.body).fontSize"), '13px')
                self.assertEqual(page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()"), '#1FC97A')
                page.get_by_role('button', name='Hide credential').click()
                self.assertTrue(page.locator('#export').is_hidden())
                page.on('dialog', lambda dialog: dialog.accept())
                page.get_by_role('button', name='Revoke', exact=True).click()
                page.get_by_text('Credential revoked. Other credentials are unchanged.').wait_for()
                self.assertIn('revoke', paths)
                self.assertEqual(paths.count('issue'), 2)
                self.assertFalse(page.evaluate('localStorage.length || sessionStorage.length'))
                self.assertEqual(errors, [])
            finally:
                browser.close()

    def test_edit_scopes_conflict_and_certificate_controls(self):
        page_source = assemble()
        a, b = '02:10:20:30:40:50', '02:AA:BB:CC:DD:EE'
        grant = {'name': 'Test access', 'client_id': '1' * 32, 'macs': [a]}
        status = {'grants': [grant], 'max_grants': 4, 'saved_targets': [
            {'name': 'Desktop', 'mac': a}, {'name': 'Laptop', 'mac': b}],
            'dashboard_port': 80, 'certificate_expires': '2027-12-02T00:00:00Z',
            'spki_sha256': 'a' * 64, 'local_endpoint': 'https://192.0.2.1:9443',
            'remote_endpoint': '', 'automatic_renewal': True, 'renewal_available': True,
            'renewal_clock_ready': True, 'renewal_running': False, 'renewal_result': 'idle'}
        changes, errors = [], []
        physical, conflict, unknown = False, False, False
        def respond(route):
            nonlocal conflict, unknown
            path = route.request.url.split('/')[-1]
            if path == 'manage':
                route.fulfill(status=200, content_type='text/html', body=page_source)
                return
            data, code = {'ok': True}, 200
            if path == 'challenge': data = {'salt': 'a'*32, 'nonce': 'b'*32, 'iterations': 1000, 'context': 'wake-admin-login-v1'}
            elif path == 'status': data = status
            elif path in ('update', 'renewal', 'renew'):
                payload = route.request.post_data_json
                changes.append((path, payload))
                if unknown:
                    unknown = False
                    route.abort('failed')
                    return
                if path == 'update':
                    if conflict:
                        conflict = False
                        code, data = 409, {'error': 'access_changed_refresh_before_editing'}
                    elif set(payload['macs']) - set(grant['macs']) and not physical:
                        code, data = 403, {'error': 'hold_BOOT_to_add_adapters'}
                    else:
                        self.assertEqual(set(payload['expected_macs']), set(grant['macs']))
                        grant.update(name=payload['name'], macs=payload['macs'])
                        data['label_saved'] = True
                elif path == 'renewal': status['automatic_renewal'] = payload['automatic']
                else:
                    self.assertEqual(payload, {})
                    status['renewal_running'] = True
                    code, data = 202, {'ok': True, 'scheduled': True}
            route.fulfill(status=code, content_type='application/json', body=json.dumps(data))
        with sync_playwright() as p:
            browser = p.chromium.launch(channel='msedge' if sys.platform == 'win32' else None, headless=True)
            try:
                page = browser.new_page(viewport={'width': 1000, 'height': 850})
                page.on('pageerror', lambda e: errors.append(str(e)))
                page.route('**/*', respond)
                page.goto('https://relay.test/manage')
                page.get_by_label('Password', exact=True).fill('fictional')
                page.get_by_role('button', name='Sign in', exact=True).click()
                page.get_by_role('button', name='Edit', exact=True).click()
                page.get_by_label('Access name', exact=True).fill('')
                page.get_by_role('button', name='Save changes').click()
                page.get_by_text('Enter a name of up to 48 UTF-8 bytes.').first.wait_for()
                self.assertEqual(changes, [])
                page.get_by_label('Access name', exact=True).fill('Renamed access')
                page.locator('#edit-targets').get_by_role('checkbox', name='Laptop', exact=False).check()
                page.get_by_role('button', name='Save changes').click()
                page.locator('#edit-message').get_by_text('Hold BOOT while saving', exact=False).wait_for()
                self.assertEqual(len(changes), 1)
                self.assertEqual(grant['macs'], [a])
                physical = True
                page.get_by_role('button', name='Save changes').click()
                page.get_by_text('Access updated. Existing app credentials are unchanged.').wait_for()
                self.assertEqual(set(grant['macs']), {a, b})
                physical = False
                page.get_by_role('button', name='Edit', exact=True).click()
                page.locator('#edit-targets').get_by_role('checkbox', name='Desktop', exact=False).uncheck()
                page.get_by_role('button', name='Save changes').click()
                page.locator('#edit-access').wait_for(state='hidden')
                self.assertEqual(grant['macs'], [b])
                page.get_by_role('button', name='Edit', exact=True).click()
                conflict = True
                page.get_by_role('button', name='Save changes').click()
                page.locator('#edit-message').get_by_text('This access changed elsewhere.', exact=False).wait_for()
                self.assertEqual(len(changes), 4)
                page.get_by_role('button', name='Cancel edit').click()
                page.get_by_role('button', name='Edit', exact=True).click()
                page.get_by_label('Access name').fill('<img src=x onerror=alert(1)>')
                page.get_by_role('button', name='Save changes').click()
                page.locator('#edit-access').wait_for(state='hidden')
                self.assertEqual(page.locator('#grants img').count(), 0)
                page.get_by_role('button', name='Edit', exact=True).click()
                unknown = True
                page.get_by_role('button', name='Save changes').click()
                page.locator('#edit-message').get_by_text('Edit result unknown.', exact=False).wait_for()
                self.assertEqual(len(changes), 6)
                page.get_by_role('button', name='Cancel edit').click()
                page.get_by_label('Renew automatically before expiry').uncheck()
                page.get_by_text('Automatic renewal setting saved.').wait_for()
                self.assertFalse(status['automatic_renewal'])
                page.on('dialog', lambda dialog: dialog.accept())
                page.get_by_role('button', name='Renew certificate now').click()
                page.get_by_text('Renewal scheduled.', exact=False).wait_for()
                self.assertEqual(sum(path == 'renew' for path, _ in changes), 1)
                self.assertTrue(page.get_by_role('button', name='Renew certificate now').is_disabled())
                self.assertFalse(page.get_by_role('button', name='Refresh', exact=True).is_disabled())
                self.assertEqual(grant['macs'], [b])
                page.set_viewport_size({'width': 320, 'height': 800})
                self.assertFalse(page.evaluate('document.documentElement.scrollWidth > innerWidth'))
                self.assertFalse(page.evaluate('localStorage.length || sessionStorage.length'))
                self.assertEqual(errors, [])
            finally:
                browser.close()


if __name__ == '__main__':
    unittest.main()
