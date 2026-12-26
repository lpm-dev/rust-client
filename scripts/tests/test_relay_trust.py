import contextlib
import hashlib
import importlib.util
import io
import json
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def check_live(self, probes):
        """Run the live check with each address's probes: a key, or an error to raise."""
        approved = {"host": "relay.lpm.fyi", "spki_sha256": ["a" * 64, "b" * 64]}
        probes = {address: iter(results) for address, results in probes.items()}

        def probe(host, address):
            result = next(probes[address])
            if isinstance(result, Exception):
                raise result
            return result

        output = io.StringIO()
        with (
            mock.patch.object(MODULE, "relay_addresses", return_value=list(probes)),
            mock.patch.object(MODULE, "live_key", side_effect=probe),
            mock.patch.object(MODULE.time, "sleep"),
            contextlib.redirect_stdout(output),
        ):
            status = MODULE.check_live(approved)
        return status, output.getvalue().splitlines()

    def test_the_live_check_passes_when_every_address_serves_an_approved_key(self):
        status, lines = self.check_live({"192.0.2.1": ["a" * 64], "192.0.2.2": ["b" * 64]})
        self.assertEqual(status, 0)
        self.assertEqual(lines, ["All 2 IPv4 addresses of relay.lpm.fyi serve an approved key."])

    def test_an_unapproved_live_key_fails_the_check_and_names_the_address_and_key(self):
        status, lines = self.check_live({"192.0.2.1": ["a" * 64], "192.0.2.2": ["c" * 64]})
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], "^::error::Unapproved key: .*192[.]0[.]2[.]2.*" + "c" * 64)

    def test_an_unreachable_address_does_not_hide_an_unapproved_key(self):
        down = [TimeoutError("timed out")] * MODULE.ATTEMPTS
        for probes in (
            {"192.0.2.1": down, "192.0.2.2": ["c" * 64]},
            {"192.0.2.1": ["c" * 64], "192.0.2.2": down},
        ):
            with self.subTest(probes=list(probes.items())[0]):
                status, lines = self.check_live(probes)
                self.assertEqual(status, 1)
                self.assertEqual(sum("Unapproved key" in line for line in lines), 1)
                self.assertEqual(sum("Could not check" in line for line in lines), 1)

    def test_an_address_that_stays_unreachable_fails_as_not_checked(self):
        status, lines = self.check_live(
            {"192.0.2.1": ["a" * 64], "192.0.2.2": [TimeoutError("timed out")] * MODULE.ATTEMPTS}
        )
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], "^::error::Could not check .*192[.]0[.]2[.]2.*timed out")

    def test_a_connection_error_that_clears_up_does_not_fail_the_check(self):
        status, _ = self.check_live({"192.0.2.1": [ConnectionResetError("reset"), "a" * 64]})
        self.assertEqual(status, 0)

    def test_an_invalid_certificate_is_reported_at_once_as_an_outage(self):
        status, lines = self.check_live(
            {"192.0.2.1": [ssl.SSLCertVerificationError("certificate has expired")]}
        )
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], "^::error::Invalid certificate: .*192[.]0[.]2[.]1.*expired")

    def test_a_failed_live_check_gives_the_command_a_failing_exit_code(self):
        root = Path(__file__).resolve().parents[2]
        run = (
            "import runpy, socket, sys\n"
            "socket.getaddrinfo = lambda *args, **kwargs: []\n"
            "sys.argv = ['relay-trust.py', 'security/relay-pins.json', '--check-live']\n"
            "runpy.run_path('scripts/relay-trust.py', run_name='__main__')\n"
        )
        result = subprocess.run([sys.executable, "-c", run], cwd=root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("::error::Could not check", result.stdout)

    def test_a_relay_without_an_address_fails_the_check(self):
        status, lines = self.check_live({})
        self.assertEqual(status, 1)
        self.assertRegex(lines[0], "^::error::Could not check")

    def test_the_certificate_key_hash_matches_the_hash_of_its_public_key(self):
        for algorithm in (["rsa:2048"], ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]):
            with self.subTest(algorithm=algorithm), tempfile.TemporaryDirectory() as directory:
                key, certificate = f"{directory}/key.pem", f"{directory}/certificate.pem"
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", *algorithm, "-nodes", "-days", "1"]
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
