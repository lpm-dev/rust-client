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

ATTEMPTS = 3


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


def relay_addresses(host):
    # GitHub's runners have no IPv6.
    return sorted({info[4][0] for info in socket.getaddrinfo(host, 443, socket.AF_INET)})


def live_key(host, address):
    context = ssl.create_default_context()
    with (
        socket.create_connection((address, 443), timeout=15) as connection,
        context.wrap_socket(connection, server_hostname=host) as relay,
    ):
        return spki_sha256(relay.getpeercert(binary_form=True))


def with_retries(probe):
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return probe()
        except ssl.SSLCertVerificationError:
            raise
        except OSError:
            if attempt == ATTEMPTS:
                raise
            time.sleep(5)


def check_live(approved):
    host = approved["host"]
    problems = []
    try:
        addresses = with_retries(lambda: relay_addresses(host))
        if not addresses:
            problems.append(f"Could not check {host}: it has no IPv4 address.")
    except OSError as error:
        addresses = []
        problems.append(f"Could not check {host}: {error}.")
    for address in addresses:
        try:
            key = with_retries(lambda: live_key(host, address))
        except ssl.SSLCertVerificationError as error:
            problems.append(f"Invalid certificate: {host} at {address}: {error}. Tunnels to it fail.")
            continue
        except OSError as error:
            problems.append(f"Could not check {host} at {address}: {error}.")
            continue
        if key not in approved["spki_sha256"]:
            problems.append(
                f"Unapproved key: {host} at {address} serves {key}, which is not in "
                "security/relay-pins.json. Tunnels to it fail. Follow docs/relay-key-rotation.md."
            )
    for problem in problems:
        print(f"::error::{problem}")
    if not problems:
        print(f"All {len(addresses)} IPv4 addresses of {host} serve an approved key.")
    return 1 if problems else 0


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
