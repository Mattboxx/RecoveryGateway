"""Offline same-key renewal generation; no hardware or local owner files."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from enroll_secure_wake import renewed_certificate, certificate_identity


class RenewalTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pem_key = self.key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode('ascii')

    def certificate(self, expired=False):
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Offline test')])
        return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=40))
            .not_valid_after(now + timedelta(days=-1 if expired else 30))
            .sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode('ascii'))

    def test_renewal_is_same_key_valid_self_signed_server_certificate(self):
        old = self.certificate()
        pem = renewed_certificate(old, self.pem_key)
        self.assertEqual(certificate_identity(old), certificate_identity(pem))
        a, b = x509.load_pem_x509_certificate(old.encode()), x509.load_pem_x509_certificate(pem.encode())
        self.assertNotEqual(a.serial_number, b.serial_number)
        self.assertGreater(b.not_valid_after_utc, a.not_valid_after_utc)
        self.assertEqual(b.subject, a.subject)
        b.public_key().verify(b.signature, b.tbs_certificate_bytes, ec.ECDSA(b.signature_hash_algorithm))
        self.assertNotIn('PRIVATE KEY', pem)

    def test_expired_identity_can_be_recovered_without_accepting_expired_tls(self):
        old = self.certificate(expired=True)
        with self.assertRaises(ValueError): certificate_identity(old)
        pem = renewed_certificate(old, self.pem_key)
        self.assertEqual(certificate_identity(old, require_valid=False), certificate_identity(pem))

    def test_different_private_key_rejected(self):
        other = ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode('ascii')
        with self.assertRaises(ValueError): renewed_certificate(self.certificate(), other)

    def test_shortening_or_excessive_lifetime_rejected(self):
        for days in [0, 1, 366]:
            with self.assertRaises(ValueError): renewed_certificate(self.certificate(), self.pem_key, days)


if __name__ == '__main__': unittest.main(verbosity=2)
