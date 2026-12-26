import hashlib
import importlib.util
import json
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "relay_trust", Path(__file__).resolve().parents[1] / "relay-trust.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class RelayTrustTests(unittest.TestCase):
    def test_reviewed_keys_receive_a_seven_day_validity_window(self):
        pins = ["a" * 64, "b" * 64]
        manifest = MODULE.build_manifest({"host": "relay.lpm.fyi", "spki_sha256": pins}, 1000)
        self.assertEqual(manifest["expires_at"] - manifest["issued_at"], 604800)
        self.assertEqual(manifest["spki_sha256"], pins)

    def test_wrong_host_empty_duplicate_and_malformed_keys_are_rejected(self):
        for host, pins in [
            ("attacker.example", ["a" * 64]),
            ("relay.lpm.fyi", []),
            ("relay.lpm.fyi", ["a" * 64] * 2),
            ("relay.lpm.fyi", ["A" * 64]),
            ("relay.lpm.fyi", ["invalid"]),
        ]:
            with self.subTest(host=host, pins=pins), self.assertRaises(ValueError):
                MODULE.build_manifest({"host": host, "spki_sha256": pins}, 1000)

    def test_a_key_the_relay_serves_that_is_not_approved_is_reported_with_its_address(self):
        approved = {"host": "relay.lpm.fyi", "spki_sha256": ["a" * 64, "b" * 64]}
        self.assertEqual(MODULE.unapproved_keys(approved, {"192.0.2.1": "a" * 64}), {})
        self.assertEqual(
            MODULE.unapproved_keys(approved, {"192.0.2.1": "a" * 64, "192.0.2.2": "c" * 64}),
            {"192.0.2.2": "c" * 64},
        )

    def test_a_check_that_reached_no_relay_address_is_an_error(self):
        approved = {"host": "relay.lpm.fyi", "spki_sha256": ["a" * 64]}
        with self.assertRaises(ValueError):
            MODULE.unapproved_keys(approved, {})

    def test_the_certificate_key_hash_matches_the_hash_of_its_public_key(self):
        with tempfile.TemporaryDirectory() as directory:
            key, certificate = f"{directory}/key.pem", f"{directory}/certificate.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"]
                + ["-subj", "/CN=relay.test", "-keyout", key, "-out", certificate],
                check=True,
                capture_output=True,
            )
            public_key = subprocess.run(
                ["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                check=True,
                capture_output=True,
            ).stdout
            der = ssl.PEM_cert_to_DER_cert(Path(certificate).read_text())
            self.assertEqual(MODULE.spki_sha256(der), hashlib.sha256(public_key).hexdigest())

    def test_the_reviewed_key_file_is_publishable(self):
        approved = json.loads(
            (Path(__file__).resolve().parents[2] / "security" / "relay-pins.json").read_text()
        )
        MODULE.build_manifest(approved, 1000)
