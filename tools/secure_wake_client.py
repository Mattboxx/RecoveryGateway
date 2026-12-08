"""Experimental pinned-HTTPS reference client. No redirects or automatic retries."""
from datetime import datetime, timezone
from pathlib import Path
import argparse
import hashlib
import hmac
import ipaddress
import json
import socket
import ssl
import re
import time
import uuid
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from enroll_secure_wake import unique_object, normalize_macs


class SecureWakeClient:
    def __init__(self, enrollment):
        self.enrollment = enrollment

    def request(self, endpoint, path, body=None):
        uri = urlsplit(endpoint)
        if uri.scheme != 'https' or uri.username or uri.password or uri.query or uri.fragment or uri.path not in ('', '/'):
            raise ValueError('Use an HTTPS IPv4 origin without credentials or a path')
        host = str(ipaddress.IPv4Address(uri.hostname))
        port = uri.port or 443
        token = self.enrollment.get('token', '')
        pin = self.enrollment.get('spki_sha256', '')
        if len(token) != 64 or len(pin) != 64 or any(c not in '0123456789abcdef' for c in token + pin):
            raise ValueError('Invalid enrolled credential or identity')
        if path not in ('/wake-relay/v1/info', '/wake-relay/v1/wake') or (body is None) != path.endswith('/info'):
            raise ValueError('Unsupported reference-client operation')
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        # This explicit pin profile verifies the enrolled public key and leaf
        # validity below BEFORE sending any HTTP credentials. It is not PKI
        # hostname validation or a global certificate-bypass configuration.
        context.verify_mode = ssl.CERT_NONE
        deadline = time.monotonic() + (4 if body is None else 6)
        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError('Relay exchange deadline; request not retried')
            return value
        with socket.create_connection((host, port), timeout=4) as raw:
            raw.settimeout(remaining())
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
                now = datetime.now(timezone.utc)
                spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc or not hmac.compare_digest(hashlib.sha256(spki).hexdigest(), pin):
                    raise ssl.SSLError('Relay identity/validity verification failed; no credential sent')
                data = b'' if body is None else json.dumps(body, separators=(',', ':')).encode()
                if len(data) > 1024:
                    raise ValueError('Command too large')
                method = 'GET' if body is None else 'POST'
                request = (f'{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\n'
                    f'Content-Type: application/json\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n').encode() + data
                tls.settimeout(remaining())
                # From here, a POST may have reached the relay. Never replay.
                tls.sendall(request)
                header_bytes = 0
                def line():
                    nonlocal header_bytes
                    value = bytearray()
                    while True:
                        tls.settimeout(remaining())
                        char = tls.recv(1)
                        header_bytes += 1
                        if not char or header_bytes > 8192:
                            raise ValueError('Incomplete/oversized relay headers; not retried')
                        if char == b'\n':
                            return value.rstrip(b'\r').decode('ascii')
                        value.extend(char)
                status = re.fullmatch(r'HTTP/1\.[01] ([0-9]{3})(?: .*)?', line())
                if status is None:
                    raise ValueError('Invalid relay status')
                headers = {}
                while True:
                    value = line()
                    if not value:
                        break
                    key, separator, value = value.partition(':')
                    key = key.lower()
                    if not separator or key in headers:
                        raise ValueError('Invalid/duplicate relay header')
                    headers[key] = value.strip()
                code = int(status[1])
                if code != 200:
                    raise RuntimeError(f'Relay rejected/unconfirmed request (HTTP {code}); not retried')
                if 'transfer-encoding' in headers or 'content-encoding' in headers:
                    raise ValueError('Unsupported relay framing')
                length = int(headers.get('content-length', '-1'))
                if not 0 <= length <= 16384:
                    raise ValueError('Invalid relay length')
                content = bytearray()
                while len(content) < length:
                    tls.settimeout(remaining())
                    chunk = tls.recv(min(4096, length - len(content)))
                    if not chunk:
                        raise ConnectionError('Incomplete relay reply; request not retried')
                    content.extend(chunk)
                result = json.loads(content, object_pairs_hook=unique_object)
                if not isinstance(result, dict):
                    raise ValueError('Invalid relay response')
                return result

    def check(self, endpoint):
        value = self.request(endpoint, '/wake-relay/v1/info')
        if (value.get('protocol'), value.get('major'), value.get('revision'), value.get('relay_id')) != (
                'wake-relay', 1, '1-draft.1', self.enrollment['relay_id']):
            raise ValueError('Unsupported protocol or different relay; no wake sent')
        if type(value.get('major')) is not int or not isinstance(value.get('features'), list) or not all(isinstance(v, str) for v in value['features']) or not isinstance(value.get('target_types'), list) or 'mac' not in value['target_types'] or type(value.get('max_packet_burst')) is not int or not 1 <= value['max_packet_burst'] <= 3:
            raise ValueError('Unsupported relay capabilities; no wake sent')
        return value

    def wake(self, endpoint, mac):
        mac = normalize_macs([mac])[0]
        self.check(endpoint)
        operation = str(uuid.uuid4())
        value = self.request(endpoint, '/wake-relay/v1/wake', {'request_id': operation, 'target': {'mac': mac}})
        if value.get('request_id') != operation or value.get('result') != 'packet_submitted' or value.get('device_state') != 'not_verified':
            raise ValueError('Wake submission unconfirmed; not retried')
        return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--enrollment', type=Path, required=True)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--wake-mac', help='Explicitly send a real wake request; omit for a non-waking check')
    args = parser.parse_args()
    client = SecureWakeClient(json.loads(args.enrollment.read_text(encoding='utf-8')))
    if args.wake_mac:
        client.wake(args.endpoint, args.wake_mac)
        print('Packet submission acknowledged; PC readiness is not verified.')
    else:
        client.check(args.endpoint)
        print('Relay identity, protocol and credential verified; no wake sent.')


if __name__ == '__main__':
    main()
