#!/usr/bin/env bash
# Refuses a Linux release binary that still has its symbol table, or lacks the
# hardening LPM ships: full RELRO, a non-executable stack, and no segment both
# writable and executable.
#
# Usage:
#   bash scripts/release/check-release-elf.sh [--static] <binary>
set -euo pipefail

static_mode=false
if [[ $# -eq 2 && "$1" == "--static" ]]; then
	static_mode=true
	bin="$2"
elif [[ $# -eq 1 && "$1" != "--static" ]]; then
	bin="$1"
else
	echo "usage: $0 [--static] <binary>" >&2
	exit 2
fi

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
if ! printf '%s\n' "$dynamic" | awk '/\(BIND_NOW\)/ || /\(FLAGS\).*BIND_NOW/ || /\(FLAGS_1\).*[[:space:]]NOW([[:space:]]|$)/ { found = 1 } END { exit(found ? 0 : 1) }'; then
	fail "missing BIND_NOW dynamic flag: $bin"
fi
if ! printf '%s\n' "$phdrs" | awk '$1 == "GNU_STACK" && index($0, "RWE") == 0 && index($0, " E ") == 0 { found = 1 } END { exit(found ? 0 : 1) }'; then
	fail "missing non-executable GNU_STACK header: $bin"
fi
if printf '%s\n' "$phdrs" | awk '$1 == "LOAD" && index($0, "RWE") > 0 { found = 1 } END { exit(found ? 0 : 1) }'; then
	fail "writable and executable (RWE) LOAD segment: $bin"
fi
if printf '%s\n' "$sections" | awk '/[[:space:]]\.symtab[[:space:]]/ { found = 1 } END { exit(found ? 0 : 1) }'; then
	fail "symbol table was not stripped: $bin"
fi
if [[ "$static_mode" == true ]]; then
	ehdr="$(readelf -hW "$bin")" || fail "couldn't read the ELF header of $bin"
	if ! printf '%s\n' "$ehdr" | awk '$1 == "Type:" && $2 == "DYN" { found = 1 } END { exit(found ? 0 : 1) }'; then
		fail "static binary is not PIE (expected Type: DYN): $bin"
	fi
	if printf '%s\n' "$phdrs" | awk '$1 == "INTERP" { found = 1 } END { exit(found ? 0 : 1) }'; then
		fail "static binary requires a runtime ELF interpreter (INTERP): $bin"
	fi
	if printf '%s\n' "$dynamic" | awk '/\(NEEDED\)/ { found = 1 } END { exit(found ? 0 : 1) }'; then
		fail "static binary has dynamic library dependencies (NEEDED): $bin"
	fi
fi
echo "Hardened and stripped: $bin"
