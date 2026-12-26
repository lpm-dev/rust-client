"""Build a short-lived relay key list from operator-reviewed keys, or check the live relay against them."""

import argparse
import base64
import hashlib
import json
import re
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path


def build_manifest(approved, issued_at):
    if set(approved) != {"host", "spki_sha256"}:
        raise ValueError("The approved key file has unsupported fields.")
    pins = approved["spki_sha256"]
    if approved["host"] != "relay.lpm.fyi":
        raise ValueError("The approved key file must name relay.lpm.fyi.")
    if (
        not isinstance(pins, list)
        or not 1 <= len(pins) <= 16
        or any(not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin) for pin in pins)
        or len(set(pins)) != len(pins)
    ):
        raise ValueError("The approved key file must contain 1 to 16 distinct SPKI SHA-256 hashes.")
    return {
        "schema_version": 1,
        "host": "relay.lpm.fyi",
        "issued_at": issued_at,
        "expires_at": issued_at + 7 * 24 * 60 * 60,
        "spki_sha256": pins,
    }


def spki_sha256(certificate):
    public_key = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-pubkey"],
        input=certificate,
        check=True,
        capture_output=True,
    ).stdout.decode()
    body = "".join(line for line in public_key.splitlines() if not line.startswith("-----"))
    return hashlib.sha256(base64.b64decode(body)).hexdigest()


def live_keys(host):
    context = ssl.create_default_context()
    addresses = {info[4][0] for info in socket.getaddrinfo(host, 443, socket.AF_INET)}
    keys = {}
    for address in sorted(addresses):
        with (
            socket.create_connection((address, 443), timeout=20) as connection,
            context.wrap_socket(connection, server_hostname=host) as relay,
        ):
            keys[address] = spki_sha256(relay.getpeercert(binary_form=True))
    return keys


def unapproved_keys(approved, keys):
    if not keys:
        raise ValueError("No relay address was checked.")
    return {address: key for address, key in keys.items() if key not in approved["spki_sha256"]}


def check_live(approved):
    keys = live_keys(approved["host"])
    unapproved = unapproved_keys(approved, keys)
    for address, key in unapproved.items():
        print(
            f"::error::{approved['host']} at {address} serves the key {key}, which "
            "security/relay-pins.json does not approve. Every tunnel to it fails. "
            "Follow docs/relay-key-rotation.md."
        )
    if not unapproved:
        print(f"All {len(keys)} addresses of {approved['host']} serve an approved key.")
    return 1 if unapproved else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("approved", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("output", type=Path, nargs="?")
    mode.add_argument("--check-live", action="store_true")
    args = parser.parse_args()
    approved = json.loads(args.approved.read_text())
    manifest = build_manifest(approved, int(time.time()))
    if args.check_live:
        return check_live(approved)
    args.output.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
