#!/usr/bin/env node

// Records the stripped release binary size and refuses unexpected multi-MiB
// regressions (such as broken symbol stripping, accidental O3 codegen on cold
// crates, or cross-crate async monomorphization duplication).
//
// Usage:
//   node scripts/release/check-release-size.mjs --target <triple> --binary <path>

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const MIB = 1024 * 1024;

// Per-target ceilings in MiB for the stripped release binary.
// Leave generous headroom above current PGO/non-PGO builds for normal feature
// growth while catching multi-MiB codegen or stripping regressions.
export const MAX_BINARY_MIB_BY_TARGET = Object.freeze({
  "aarch64-apple-darwin": 85,
  "x86_64-apple-darwin": 90,
  "aarch64-unknown-linux-gnu": 85,
  "x86_64-unknown-linux-gnu": 125,
  "x86_64-unknown-linux-musl": 100,
  "x86_64-pc-windows-msvc": 125,
  "aarch64-pc-windows-msvc": 100,
});

export function checkReleaseBinarySize({ target, binaryPath, maxMibOverride = null }) {
  const ceilingMib =
    maxMibOverride !== null ? maxMibOverride : MAX_BINARY_MIB_BY_TARGET[target];
  if (!Number.isFinite(ceilingMib) || ceilingMib <= 0) {
    throw new Error(`No release binary size budget is configured for target: ${target}`);
  }
  const stat = fs.statSync(binaryPath);
  if (!stat.isFile()) {
    throw new Error(`Release binary path is not a regular file: ${binaryPath}`);
  }
  const bytes = stat.size;
  const maxBytes = Math.round(ceilingMib * MIB);
  const actualMib = bytes / MIB;
  if (bytes > maxBytes) {
    throw new Error(
      `Release binary for ${target} exceeds its ${ceilingMib} MiB budget: ` +
        `${actualMib.toFixed(2)} MiB (${bytes} bytes > ${maxBytes} bytes) at ${binaryPath}`,
    );
  }
  return { target, binaryPath, bytes, actualMib, ceilingMib, maxBytes };
}

function parseArgs(argv) {
  let target = null;
  let binaryPath = null;
  let maxMibOverride = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--target") {
      target = argv[++i] ?? null;
    } else if (arg === "--binary") {
      binaryPath = argv[++i] ?? null;
    } else if (arg === "--max-mib") {
      const parsed = Number(argv[++i]);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        throw new Error("--max-mib must be a positive number");
      }
      maxMibOverride = parsed;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!target || !binaryPath) {
    throw new Error(
      "Usage: node scripts/release/check-release-size.mjs --target <triple> --binary <path> [--max-mib <n>]",
    );
  }
  return { target, binaryPath, maxMibOverride };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  try {
    const args = parseArgs(process.argv.slice(2));
    const report = checkReleaseBinarySize(args);
    const summaryLine =
      `Release binary size OK for ${report.target}: ` +
      `${report.actualMib.toFixed(2)} MiB (${report.bytes} bytes; budget ${report.ceilingMib} MiB)`;
    console.log(summaryLine);
    if (process.env.GITHUB_STEP_SUMMARY) {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `- ${summaryLine}\n`);
    }
  } catch (error) {
    console.error(`ERROR: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
