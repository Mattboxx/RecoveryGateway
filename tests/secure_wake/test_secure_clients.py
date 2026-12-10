"""Offline clients against simulated USB and loopback TLS, never a real relay."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import http.server
import json
import ssl
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
import enroll_secure_wake as enroll
from secure_wake_client import SecureWakeClient


class FakeSerial:
    def __init__(self, mode='ok'):
        self.mode = mode
        self.writes = []

    def write(self, data):
        self.writes.append(data)

    def read_until(self, *args):
        if self.mode == 'silent':
            return b''
        sent = json.loads(self.writes[-1].split(b'@SW1 ')[1])
        result = {'v': 1, 'id': sent['id'], 'ok': self.mode != 'reject', 'result': 0 if self.mode != 'reject' else 5}
        return b'@SW1 ' + json.dumps(result).encode() + b'\n'


class UsbTests(unittest.TestCase):
    def test_single_mutation_and_correlation(self):
        serial = FakeSerial()
        self.assertTrue(enroll.UsbEnrollment(serial).request('revoke', client_id='a' * 32)['ok'])
        self.assertEqual(len(serial.writes), 1)

    def test_rejection_not_retried(self):
        serial = FakeSerial('reject')
        with self.assertRaisesRegex(RuntimeError, r'result 5'):
            enroll.UsbEnrollment(serial).request('issue', macs=['02:10:20:30:40:50'])
        self.assertEqual(len(serial.writes), 1)

    def test_unknown_mutation_result_not_retried(self):
        serial = FakeSerial('silent')
        with patch.object(enroll.time, 'monotonic', side_effect=[0, 1, 13]):
            with self.assertRaises(TimeoutError):
                enroll.UsbEnrollment(serial).request('issue', macs=['02:10:20:30:40:50'])
        self.assertEqual(len(serial.writes), 1)

    def test_duplicate_response_fields_rejected(self):
        with self.assertRaises(ValueError):
            json.loads('{"ok":true,"ok":false}', object_pairs_hook=enroll.unique_object)

    def test_oversize_never_written(self):
        serial = FakeSerial()
        with self.assertRaises(ValueError):
            enroll.UsbEnrollment(serial).request('provision', private_key='x' * 5000)
        self.assertFalse(serial.writes)

    def test_mac_input_is_normalized_and_checked(self):
        self.assertEqual(enroll.normalize_macs(['02-10-20-30-40-ab']), ['02:10:20:30:40:AB'])
        for values in [['00:00:00:00:00:00'], ['01:10:20:30:40:50'], ['invalid'], ['02:10:20:30:40:50'] * 2]:
            with self.assertRaises(ValueError):
                enroll.normalize_macs(values)


class TlsTests(unittest.TestCase):
    def certificate(self, key, expired=False):
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Local test')])
        return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=-1 if expired else 1)).sign(key, hashes.SHA256()))

    def install_certificate(self, expired=False):
        cert = self.certificate(self.key, expired)
        (self.directory / 'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.context.load_cert_chain(self.directory / 'cert.pem', self.directory / 'key.pem')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.key = ec.generate_private_key(ec.SECP256R1())
        (self.directory / 'key.pem').write_bytes(self.key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.install_certificate()
        spki = self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.enrollment = {'spki_sha256': hashlib.sha256(spki).hexdigest(), 'relay_id': 'r' * 32, 'token': '1' * 64}
        self.mode = 'ok'
        self.requests = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, result, status=200):
                data = json.dumps(result).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                owner.requests.append('GET')
                value = {'protocol': 'wake-relay', 'major': 1, 'revision': '1-draft.1', 'relay_id': owner.enrollment['relay_id'], 'features': [], 'target_types': ['mac'], 'max_packet_burst': 3}
                if owner.mode == 'wrong-relay':
                    value['relay_id'] = 'other'
                self.reply(value, 302 if owner.mode == 'redirect' else 200)

            def do_POST(self):
                owner.requests.append('POST')
                value = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if owner.mode == 'drop':
                    self.close_connection = True
                    return
                self.reply({'request_id': value['request_id'], 'result': 'wrong' if owner.mode == 'bad-ack' else 'packet_submitted', 'device_state': 'not_verified'})

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        self.server.socket = self.context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.endpoint = f'https://127.0.0.1:{self.server.server_port}'
        self.client = SecureWakeClient(self.enrollment)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def test_check_does_not_wake(self):
        self.client.check(self.endpoint)
        self.assertEqual(self.requests, ['GET'])

    def test_single_post_after_check(self):
        self.client.wake(self.endpoint, '02:10:20:30:40:50')
        self.assertEqual(self.requests, ['GET', 'POST'])

    def test_wrong_pin_sends_no_http(self):
        self.enrollment['spki_sha256'] = '0' * 64
        with self.assertRaises(ssl.SSLError):
            self.client.check(self.endpoint)
        self.assertFalse(self.requests)

    def test_expired_certificate_sends_no_http(self):
        self.install_certificate(expired=True)
        with self.assertRaises(ssl.SSLError):
            self.client.check(self.endpoint)
        self.assertFalse(self.requests)

    def test_same_key_renewal_keeps_identity(self):
        self.install_certificate()
        self.client.check(self.endpoint)
        self.assertEqual(self.requests, ['GET'])

    def test_redirect_not_followed(self):
        self.mode = 'redirect'
        with self.assertRaises(RuntimeError):
            self.client.check(self.endpoint)
        self.assertEqual(self.requests, ['GET'])

    def test_wrong_relay_id_prevents_post(self):
        self.mode = 'wrong-relay'
        with self.assertRaises(ValueError):
            self.client.wake(self.endpoint, '02:10:20:30:40:50')
        self.assertEqual(self.requests, ['GET'])

    def test_lost_reply_never_replays(self):
        self.mode = 'drop'
        with self.assertRaises(ValueError):
            self.client.wake(self.endpoint, '02:10:20:30:40:50')
        self.assertEqual(self.requests, ['GET', 'POST'])

    def test_bad_ack_never_replays(self):
        self.mode = 'bad-ack'
        with self.assertRaises(ValueError):
            self.client.wake(self.endpoint, '02:10:20:30:40:50')
        self.assertEqual(self.requests, ['GET', 'POST'])

    def test_invalid_mac_never_contacts_relay(self):
        with self.assertRaises(ValueError):
            self.client.wake(self.endpoint, 'invalid')
        self.assertFalse(self.requests)


if __name__ == '__main__':
    unittest.main(verbosity=2)
