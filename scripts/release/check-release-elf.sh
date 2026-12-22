#!/usr/bin/env bash
# Refuses a Linux release binary that still has its symbol table, or lacks the
# hardening LPM ships: full RELRO, a non-executable stack, and no segment both
# writable and executable.
#
# Usage:
#   bash scripts/release/check-release-elf.sh <binary>
set -euo pipefail

[[ $# -eq 1 ]] || { echo "usage: $0 <binary>" >&2; exit 2; }
bin="$1"

fail() {
	echo "ERROR: $*" >&2
	exit 1
}

phdrs="$(readelf -lW "$bin")" || fail "couldn't read the program headers of $bin"
dynamic="$(readelf -dW "$bin")" || fail "couldn't read the dynamic section of $bin"
sections="$(readelf -SW "$bin")" || fail "couldn't read the section headers of $bin"

if ! printf '%s\n' "$phdrs" | awk '$1 == "GNU_RELRO" { found = 1 } END { exit(found ? 0 : 1) }'; then
	fail "missing GNU_RELRO program header: $bin"
fi
if ! printf '%s\n' "$dynamic" | grep -Eq '\(BIND_NOW\)|\(FLAGS\).*BIND_NOW|\(FLAGS_1\).*\bNOW\b'; then
	fail "missing BIND_NOW dynamic flag: $bin"
fi
if ! printf '%s\n' "$phdrs" | awk '$1 == "GNU_STACK" && index($0, "RWE") == 0 && index($0, " E ") == 0 { found = 1 } END { exit(found ? 0 : 1) }'; then
	fail "missing non-executable GNU_STACK header: $bin"
fi
if printf '%s\n' "$phdrs" | awk '$1 == "LOAD" && index($0, "RWE") > 0 { found = 1 } END { exit(found ? 0 : 1) }'; then
	fail "writable and executable (RWE) LOAD segment: $bin"
fi
if printf '%s\n' "$sections" | grep -Eq '[[:space:]]\.symtab[[:space:]]'; then
	fail "symbol table was not stripped: $bin"
fi
echo "Hardened and stripped: $bin"
