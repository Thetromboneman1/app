#!/usr/bin/env python3
"""Tests for cloud/scripts/adhoc_signing.py with a throwaway certificate and a fake `op`."""
from __future__ import annotations

import base64
import datetime as dt
import plistlib
import subprocess
import sys
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cloud/scripts"))
import adhoc_signing as adhoc  # noqa: E402
from asc_signing import ProfileInfo, SetupError, Vault  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)


def make_p12(name: str = "Apple Distribution: Test (TEAM)", password: bytes = b"right") -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(NOW - dt.timedelta(days=2)).not_valid_after(NOW + dt.timedelta(days=2))
            .sign(key, hashes.SHA256()))
    return pkcs12.serialize_key_and_certificates(b"x", key, cert, None, serialization.BestAvailableEncryption(password))


def profile(name: str, certificate: bytes, devices: int = 1, debug: bool = False, app_id: str = "*") -> ProfileInfo:
    content = b"cms" + plistlib.dumps({
        "DeveloperCertificates": [certificate], "ProvisionedDevices": [f"device-{i}" for i in range(devices)],
        "Entitlements": {"application-identifier": "TEAM.*", "get-task-allow": debug}}) + b"cms"
    return ProfileInfo("id", name, "uuid", "ACTIVE", NOW + dt.timedelta(days=9), "b", app_id,
                       content=base64.b64encode(content).decode())


class CertificateTests(unittest.TestCase):
    def item(self, *values: str) -> dict:
        return {"id": "i", "title": "Cert", "vault": {"id": "v"}, "files": [{"id": "f", "name": "dist.p12"}],
                "fields": [{"label": "x", "value": value} for value in values]}

    def test_reads_the_attachment_as_bytes_and_finds_the_password(self) -> None:
        data = make_p12()

        def op(command: list[str], **_: object) -> subprocess.CompletedProcess:
            self.assertEqual((command[1], command[-1]), ("read", "op://v/i/f"))
            Path(command[command.index("--out-file") + 1]).write_bytes(data)
            return subprocess.CompletedProcess(command, 0, "", "")

        item = self.item("a note", "right\n")
        cert = adhoc.open_p12(adhoc.read_p12(Vault("v", op), item), item)
        adhoc.check_certificate(cert)
        self.assertIn(b"PRIVATE KEY", cert.private_key_pem)

    def test_reads_base64_text_and_names_the_fields_when_there_is_no_p12(self) -> None:
        data = make_p12()
        item = self.item("right", base64.encodebytes(data).decode()) | {"files": []}
        self.assertEqual(adhoc.read_p12(Vault("v"), item), data)
        with self.assertRaisesRegex(SetupError, "0 attachment.*fields: x\\.") as caught:
            adhoc.read_p12(Vault("v"), self.item("hidden-value") | {"files": []})
        self.assertNotIn("hidden-value", str(caught.exception))

    def test_needs_exactly_one_certificate_item(self) -> None:
        class Fake:
            titles = ["Apple Distribution certificate X", "Other"]

            def list_titles(self) -> list[str]:
                return self.titles

            def get(self, title: str) -> dict:
                return {"title": title}

        vault = Fake()
        self.assertEqual(adhoc.find_item(vault, adhoc.CERT_ITEM)["title"], "Apple Distribution certificate X")
        for titles in (["Other"], ["Apple Distribution certificate 1", "Apple Distribution certificate 2"]):
            vault.titles = titles
            with self.assertRaisesRegex(SetupError, "exactly one"):
                adhoc.find_item(vault, adhoc.CERT_ITEM)

    def test_refuses_a_missing_password_and_a_development_certificate(self) -> None:
        with self.assertRaisesRegex(SetupError, "No field"):
            adhoc.open_p12(make_p12(), self.item("wrong"))
        cert = adhoc.open_p12(make_p12("Apple Development: Test"), self.item("right"))
        with self.assertRaisesRegex(SetupError, "isn't an Apple Distribution"):
            adhoc.check_certificate(cert)


class ProfileTests(unittest.TestCase):
    def test_takes_the_matching_profile_with_the_most_devices(self) -> None:
        profiles = [profile("other cert", b"other", 9), profile("debug", b"mine", 9, debug=True),
                    profile("explicit", b"mine", 9, app_id="com.example.app"),
                    profile("small", b"mine", 2), profile("big", b"mine", 7)]
        chosen, plist = adhoc.choose_profile(profiles, "com.example.app", b"mine")
        self.assertEqual((chosen.name, len(plist["ProvisionedDevices"])), ("big", 7))
        with self.assertRaisesRegex(SetupError, "No active wildcard"):
            adhoc.choose_profile(profiles[:3], "com.example.app", b"mine")


if __name__ == "__main__":
    unittest.main()
