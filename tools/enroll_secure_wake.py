"""Experimental native USB enrollment. No network login, flashing, or wake request."""
from pathlib import Path
from datetime import datetime, timedelta, timezone
import argparse
import hashlib
import json
import os
import secrets
import time

import serial
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / ('local/secure-wake' if (ROOT / 'firmware/secure-wake').is_dir() else 'secrets/secure-wake')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate response field')
        result[key] = value
    return result


def private_write(path, value):
    # Exclusive creation prevents silently overwriting credentials or identity.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2)


def certificate_identity(pem, require_valid=True):
    cert = x509.load_pem_x509_certificate(pem.encode('ascii'))
    now = datetime.now(timezone.utc)
    if require_valid and not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError('Relay certificate is outside its validity period')
    key = cert.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('Expected an ECDSA P-256 identity')
    spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


def normalize_macs(values):
    normalized = []
    for value in values:
        compact = value.strip().replace(':', '').replace('-', '')
        if len(compact) != 12 or any(c not in '0123456789abcdefABCDEF' for c in compact):
            raise ValueError('Use six-byte physical adapter MAC addresses')
        mac = bytes.fromhex(compact)
        if not any(mac) or mac[0] & 1:
            raise ValueError('Zero/multicast MAC is not a wake target')
        text = ':'.join(f'{b:02X}' for b in mac)
        if text in normalized:
            raise ValueError('Duplicate target MAC')
        normalized.append(text)
    return normalized


class UsbEnrollment:
    def __init__(self, port):
        self.port = port

    def request(self, op, **fields):
        identifier = secrets.token_hex(8)
        body = json.dumps({'v': 1, 'id': identifier, 'op': op, **fields}, separators=(',', ':')).encode()
        if len(body) + 5 > 4096:
            raise ValueError('Enrollment frame too large')
        # Leading LF terminates a stale partial frame. Commands are never retried.
        self.port.write(b'\n@SW1 ' + body + b'\n')
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            line = self.port.read_until(b'\n', 4098)
            if not line.startswith(b'@SW1 ') or not line.endswith(b'\n') or len(line) > 4096:
                continue
            response = json.loads(line[5:], object_pairs_hook=unique_object)
            if response.get('id') != identifier:
                continue
            if response.get('v') != 1 or response.get('ok') is not True or response.get('result') != 0:
                code = response.get('result')
                detail = f' (result {code})' if type(code) is int else ''
                raise RuntimeError(f'Enrollment operation rejected{detail}; no automatic retry')
            return response
        raise TimeoutError('USB result unknown; inspect status/client IDs before another mutation')

    def wait_for_button(self):
        print('Hold the board BOOT button after startup to authorize this operation.', flush=True)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.request('info').get('button_pressed') is True:
                return
            time.sleep(0.2)
        raise TimeoutError('No BOOT confirmation; nothing submitted')


def generate_identity():
    path = LOCAL / 'pending-identity.json'
    if path.exists():
        return json.loads(path.read_text(encoding='utf-8'))
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Experimental wake relay')])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(key, hashes.SHA256()))
    value = {'certificate': cert.public_bytes(serialization.Encoding.PEM).decode(),
        'private_key': key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()}
    certificate_identity(value['certificate'])
    private_write(path, value)
    return value


def renewed_certificate(certificate, private_key, days=365):
    if not 1 <= days <= 365:
        raise ValueError('Renewal validity must be 1–365 days')
    old = x509.load_pem_x509_certificate(certificate.encode('ascii'))
    key = serialization.load_pem_private_key(private_key.encode('ascii'), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('Expected the existing P-256 identity key')
    expected = certificate_identity(certificate, require_valid=False)
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(spki).hexdigest() != expected:
        raise ValueError('Private key does not match enrolled relay identity')
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(key, hashes.SHA256()))
    if cert.not_valid_after_utc <= old.not_valid_after_utc:
        raise ValueError('Renewal must extend the current expiry')
    pem = cert.public_bytes(serialization.Encoding.PEM).decode('ascii')
    if certificate_identity(pem) != expected:
        raise ValueError('Renewal changed the enrolled key')
    return pem


def remember(info, require_valid=True):
    if info.get('provisioned') is not True:
        raise RuntimeError('Relay has no enrolled identity')
    relay_id = info.get('relay_id', '')
    if len(relay_id) != 32 or any(c not in '0123456789abcdef' for c in relay_id):
        raise ValueError('Invalid relay ID')
    value = {'relay_id': relay_id, 'spki_sha256': certificate_identity(info['certificate'], require_valid),
        'certificate': info['certificate'], 'source': 'native USB physical enrollment'}
    path = LOCAL / 'relay.json'
    if path.exists():
        saved = json.loads(path.read_text(encoding='utf-8'))
        if saved['relay_id'] != value['relay_id'] or saved['spki_sha256'] != value['spki_sha256']:
            raise RuntimeError('USB relay differs from saved identity; deliberate re-enrollment required')
        if saved.get('certificate') != value['certificate']:
            temporary = LOCAL / f'relay-{secrets.token_hex(8)}.tmp'
            private_write(temporary, value)
            os.replace(temporary, path)
    else:
        private_write(path, value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=['status', 'provision', 'issue', 'revoke', 'activate', 'renew'])
    parser.add_argument('--port', required=True, help='Native ESP32 USB Serial/JTAG port, not UART bridge')
    parser.add_argument('--mac', action='append', default=[])
    parser.add_argument('--client-id')
    parser.add_argument('--identity-key-file', type=Path, help='Trusted retained identity JSON; used only locally for renewal')
    args = parser.parse_args()
    LOCAL.mkdir(parents=True, exist_ok=True)
    port = serial.Serial(port=None, baudrate=115200, timeout=0.5, write_timeout=3)
    port.dtr = port.rts = False
    port.port = args.port
    port.open()
    with port:
        usb = UsbEnrollment(port)
        info = usb.request('info')
        if args.operation == 'status':
            if info.get('provisioned'):
                identity = remember(info, require_valid=False)
                print('Relay identity:', identity['relay_id'])
                print('SPKI SHA-256:', identity['spki_sha256'])
                print('Client IDs:', ', '.join(info.get('client_ids', [])))
                cert = x509.load_pem_x509_certificate(info['certificate'].encode('ascii'))
                print('Certificate expires (UTC):', cert.not_valid_after_utc.isoformat())
            else:
                print('Relay is unprovisioned.')
            return
        if args.operation == 'provision':
            if info.get('provisioned'):
                remember(info)
                print('Existing identity retained; no replacement performed.')
                return
            value = generate_identity()
            usb.wait_for_button()
            usb.request('provision', **value)
            remembered = remember(usb.request('info'))
            if remembered['spki_sha256'] != certificate_identity(value['certificate']):
                raise RuntimeError('Persisted identity differs from provisioned key')
            print('Relay identity:', remembered['relay_id'])
            print('SPKI SHA-256:', remembered['spki_sha256'])
            print('Persistent relay identity enrolled. Release BOOT.')
            return
        if args.operation == 'renew':
            identity = remember(info, require_valid=False)
            pending = LOCAL / 'pending-renewal.json'
            if pending.exists():
                renewal = json.loads(pending.read_text(encoding='utf-8'))
                if renewal['relay_id'] != identity['relay_id'] or certificate_identity(renewal['certificate']) != identity['spki_sha256']:
                    raise RuntimeError('Pending renewal differs from enrolled identity; inspect before proceeding')
            else:
                key_file = args.identity_key_file or LOCAL / 'pending-identity.json'
                key = json.loads(key_file.read_text(encoding='utf-8'))['private_key']
                pem = renewed_certificate(info['certificate'], key)
                renewal = {'relay_id': identity['relay_id'], 'certificate': pem}
                private_write(pending, renewal)
            if info['certificate'] != renewal['certificate']:
                previous_cert = x509.load_pem_x509_certificate(info['certificate'].encode('ascii'))
                candidate = x509.load_pem_x509_certificate(renewal['certificate'].encode('ascii'))
                if candidate.not_valid_after_utc <= previous_cert.not_valid_after_utc:
                    raise RuntimeError('Pending renewal would shorten current validity; inspect it before proceeding')
                usb.wait_for_button()
                usb.request('renew', certificate=renewal['certificate'])
            current = usb.request('info')
            if current.get('certificate') != renewal['certificate'] or current.get('client_ids') != info.get('client_ids'):
                raise RuntimeError('Renewal readback mismatch; retain pending record and inspect')
            remember(current)
            os.replace(pending, LOCAL / f'completed-renewal-{time.time_ns()}.json')
            print('Same-key certificate renewal persisted; client grants retained. Release BOOT, then restart the relay to apply TLS material.')
            return
        identity = remember(info)
        if args.operation == 'issue':
            if not 1 <= len(args.mac) <= 12:
                parser.error('Provide 1–12 --mac values')
            args.mac = normalize_macs(args.mac)
            pending = LOCAL / 'pending-issue.json'
            if pending.exists():
                raise RuntimeError('Unresolved previous issuance; inspect/revoke its client ID before clearing the private pending record')
            usb.wait_for_button()
            private_write(pending, {'before_client_ids': info.get('client_ids', []), 'macs': args.mac})
            issued = usb.request('issue', macs=args.mac)
            client_id, token = issued.get('client_id', ''), issued.get('token', '')
            if len(client_id) != 32 or len(token) != 64 or any(c not in '0123456789abcdef' for c in client_id + token):
                raise ValueError('Invalid issuance result; retain pending record')
            value = {'format': 'wake-relay-enrollment-1-experimental', 'revision': '1-draft.1',
                **identity, 'client_id': client_id, 'token': token, 'macs': args.mac}
            destination = LOCAL / f'client-{client_id}.json'
            private_write(destination, value)
            pending.unlink()
            print('Wake-only credential saved locally; token not printed. Client ID:', client_id)
        elif args.operation == 'revoke':
            if not args.client_id or len(args.client_id) != 32 or any(c not in '0123456789abcdef' for c in args.client_id):
                parser.error('Provide the 32-character --client-id')
            usb.wait_for_button()
            usb.request('revoke', client_id=args.client_id)
            print('Client revoked; relay identity and other clients retained.')
        else:
            usb.wait_for_button()
            usb.request('activate')
            print('HTTPS service started. Release BOOT.')


if __name__ == '__main__':
    main()
