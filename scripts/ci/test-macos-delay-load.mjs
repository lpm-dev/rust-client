#!/usr/bin/env node

// Compiles small programs that load a framework's value, and runs each with the
// framework loaded normally and delayed. Whenever the two differ, the release's
// check must refuse the delayed one.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CHECK = fileURLToPath(new URL('../release/check-macos-delay-load.mjs', import.meta.url));
const HEADER = `
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <arm_neon.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#define NOINLINE __attribute__((noinline))
NOINLINE void touch(void *p) { __asm__ volatile("" :: "r"(p) : "memory"); }
`;
const range = (count, line) => Array.from({ length: count }, (_, index) => line(index)).join('\n');

const PROGRAMS = {
  'the branch that loads the value saves nothing': `
NOINLINE long next(long x) { touch((void *)x); return x * 2; }
NOINLINE const void *load(int x) {
  if (__builtin_expect(x != 0, 1)) { next(x); return (void *)next(x + 1); }
  return kSecClass;
}
int main(int c, char **v) { alarm(1); printf("%d", load(c - 1) != 0); }`,

  'a switch loads the value next to a call that never returns': `
NOINLINE __attribute__((noreturn)) void die(int x) { fprintf(stderr, "%d", x); abort(); }
NOINLINE const void *load(int kind, int *x) {
  switch (__builtin_expect(kind, 0)) {
    case 0: die(*x);
    case 1: *x += 1; return "a";
    case 2: *x *= 3; return kSecAttrAccount;
    case 3: *x ^= 9; return "c";
    case 4: *x -= 8; return x;
    case 5: *x *= 7; return 0;
    case 6: *x /= 7; return x + 1;
    default: return 0;
  }
}
int main(int c, char **v) { alarm(1); int x = c; printf("%d", load(c + 1, &x) != 0); }`,

  'more values than registers are kept across the load': `
NOINLINE unsigned long load(unsigned *p, const void **out) {
  touch(p);
  ${range(30, (i) => `unsigned a${i} = p[${i}];`)}
  for (unsigned r = 0; r < p[40]; r++) { ${range(30, (i) => `a${i} = (a${i} + a${(i + 1) % 30}) ^ (a${(i + 7) % 30} >> 3);`)} }
  *out = kSecClass;
  for (unsigned r = 0; r < p[41]; r++) { ${range(30, (i) => `a${i} = (a${i} * 3 + a${(i + 5) % 30}) ^ (a${(i + 11) % 30} >> 5);`)} }
  unsigned long h = 0;
  ${range(30, (i) => `h = h * 31 + a${i}; p[${i}] = a${i};`)}
  touch(p);
  return h;
}
int main(int c, char **v) {
  alarm(1); unsigned p[42]; const void *out;
  for (int i = 0; i < 40; i++) p[i] = i * 7; p[40] = p[41] = 3;
  printf("%lx", load(p, &out));
}`,

  'a comparison is read after the load': `
__asm__(".text\\n.p2align 2\\n_load:\\n cmp x0, #3\\n adrp x8, _kSecClass@GOTPAGE\\n ldr x8, [x8, _kSecClass@GOTPAGEOFF]\\n cset w0, gt\\n ret");
long load(long);
int main(int c, char **v) { alarm(1); printf("%ld", load(41 + c)); }`,

  'a value is kept below the stack pointer': `
__asm__(".text\\n.p2align 2\\n_load:\\n stur x0, [sp, #-8]\\n adrp x8, _kSecClass@GOTPAGE\\n ldr x8, [x8, _kSecClass@GOTPAGEOFF]\\n ldur x0, [sp, #-8]\\n ret");
long load(long);
int main(int c, char **v) { alarm(1); printf("%ld", load(41 + c)); }`,

  'whole vectors are kept across the load and a thread-local': `
static __thread long counter;
NOINLINE void load(uint64x2_t *p, const void **out) {
  touch(p);
  ${range(26, (i) => `uint64x2_t a${i} = p[${i}];`)}
  *out = kSecClass;
  counter += 1;
  ${range(26, (i) => `p[${i}] = vaddq_u64(a${i}, a${(i + 1) % 26});`)}
  touch(p);
}
int main(int c, char **v) {
  alarm(1); uint64x2_t p[26]; const void *out;
  for (int i = 0; i < 26; i++) p[i] = vdupq_n_u64(i * 77);
  load(p, &out);
  unsigned long h = 0; for (int i = 0; i < 26; i++) h = h * 31 + p[i][0] + 7 * p[i][1];
  printf("%lx %ld", h, counter);
}`,

  'cleanup code loads a value after a call that threw': `
NOINLINE void mayThrow(int x) { touch(&x); if (x == 1) throw 5; }
struct Cleanup {
  uint32x4_t *p; const void **out;
  __attribute__((always_inline)) ~Cleanup() {
    ${range(28, (i) => `uint32x4_t a${i} = p[${i}];`)}
    *out = kCFBooleanTrue;
    ${range(28, (i) => `p[${i}] = vaddq_u32(a${i}, a${(i + 3) % 28});`)}
    touch(p);
  }
};
NOINLINE void load(int x, uint32x4_t *p, const void **out) {
  Cleanup cleanup{p, out};
  mayThrow(x);
  CFRetain(kCFBooleanFalse);
  if (x == 77) abort();
  touch(p);
}
int main(int c, char **v) {
  alarm(1); uint32x4_t p[28]; const void *out;
  for (int i = 0; i < 28; i++) p[i] = vdupq_n_u32(i * 77777);
  try { load(c, p, &out); } catch (int) {}
  unsigned long h = 0; for (int i = 0; i < 28; i++) h = h * 31 + p[i][0] + 7 * p[i][3];
  printf("%lx", h);
}`,

  'a plain function loads several values': `
NOINLINE const void *load(int x) {
  const void *values[] = {kSecClass, kSecAttrAccount, kSecValueData};
  touch(values);
  return values[x % 3];
}
int main(int c, char **v) { alarm(1); printf("%d", load(c) != 0); }`,

  'a switch that loads values ends with a call through a pointer': `
typedef void (*sink)(const void *, int);
NOINLINE void show(const void *value, int n) { printf("%d %d", value != 0, n); }
NOINLINE void load(int kind, sink to) {
  const void *value; touch(&kind);
  switch (kind) {
    case 0: value = kSecClass; touch(&value); break;
    case 1: value = kSecAttrAccount; break;
    case 2: value = kSecValueData; touch(&kind); break;
    case 3: value = kSecAttrService; break;
    case 4: value = kSecReturnData; touch(&value); break;
    default: value = 0;
  }
  to(value, kind);
}
int main(int c, char **v) { alarm(1); load(c, show); }`,
};
const ALWAYS_SAFE = 'a plain function loads several values';
// These don't depend on how the compiler arranges a function.
const ALWAYS_BREAK = new Set([
  'a comparison is read after the load',
  'a value is kept below the stack pointer',
]);

const linker = spawnSync('xcrun', ['ld', '-v'], { encoding: 'utf8' }).stderr ?? '';
const version = Number(/PROJECT:ld-(\d+)/.exec(linker)?.[1]);
if (process.platform !== 'darwin' || process.arch !== 'arm64' || !(version >= 27000)) {
  assert.ok(!process.env.CI, `needs Xcode 27 on Apple silicon, found ${linker.split('\n', 1)[0]}`);
  console.log('skipped: needs Xcode 27 or later on Apple silicon');
  process.exit(0);
}

// A program the check can't read must never count as safe.
function refusesUnreadablePrograms(safe) {
  const check = (program) => spawnSync(process.execPath, [CHECK, program], { encoding: 'utf8' });
  assert.equal(check(safe).status, 0);
  const stripped = `${safe}-stripped`;
  assert.equal(spawnSync('strip', ['-o', stripped, safe]).status, 0);
  assert.match(check(stripped).stderr, /check the program before its symbols are stripped/);
  assert.equal(check(stripped).status, 1);
  const damaged = `${safe}-damaged`;
  fs.writeFileSync(damaged, 'not a program');
  assert.notEqual(check(damaged).status, 0);
  assert.notEqual(check(`${safe}-missing`).status, 0);
  // otool may print part of a program and fail.
  const failing = `${safe}-otool`;
  fs.writeFileSync(failing, '#!/bin/bash\notool "$@"\n[[ "$*" != *"$FAILS_FOR"* ]]\n', { mode: 0o755 });
  const withOtool = (failsFor) =>
    spawnSync(process.execPath, [CHECK, safe], {
      env: { ...process.env, LPM_OTOOL_BIN: failing, FAILS_FOR: failsFor },
      encoding: 'utf8',
    }).status;
  assert.equal(withOtool('nothing'), 0);
  for (const call of ['-lv', '__delay_helper', '__delay_stubs', '-tvVj']) {
    assert.notEqual(withOtool(call), 0, `the check must not trust a failed otool ${call}`);
  }

  const source = `${safe}.s`;
  fs.writeFileSync(source, '.section __TEXT,__cold,regular,pure_instructions\n.globl _main\n.p2align 2\n_main:\n adrp x8, _kSecClass@GOTPAGE\n ldr x8, [x8, _kSecClass@GOTPAGEOFF]\n mov w0, #0\n ret\n');
  const elsewhere = `${safe}-elsewhere`;
  const options = ['-arch', 'arm64', '-mmacosx-version-min=15.0', '-framework', 'Security', '-Wl,-delay_framework,Security'];
  assert.equal(spawnSync('clang', [source, '-o', elsewhere, ...options]).status, 0);
  assert.match(check(elsewhere).stderr, /__cold: code outside the sections this reads/);
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-delay-load-'));
try {
  for (const [index, [description, source]] of Object.entries(PROGRAMS).entries()) {
    const cxx = source.includes('throw');
    const file = path.join(work, `${index}.${cxx ? 'cc' : 'c'}`);
    fs.writeFileSync(file, HEADER + source);
    let broken = 0;
    for (const level of ['-O1', '-O2', '-Os', '-Oz']) {
      const build = (name, ...options) => {
        const program = path.join(work, `${index}${level}-${name}`);
        const result = spawnSync(
          cxx ? 'clang++' : 'clang',
          ['-w', level, '-arch', 'arm64', '-mmacosx-version-min=15.0', file, '-o', program, '-framework', 'CoreFoundation', '-framework', 'Security', ...options],
          { encoding: 'utf8' },
        );
        assert.equal(result.status, 0, `${description} ${level}: ${result.stderr}`);
        return program;
      };
      const run = (program) => {
        const { status, signal, stdout } = spawnSync(program, { encoding: 'utf8', timeout: 20_000 });
        return `${signal ?? status} ${stdout}`;
      };
      const expected = run(build('normal'));
      assert.match(expected, /^0 /, `${description} ${level} must work when loaded normally`);
      const delayed = build('delayed', '-Wl,-delay_framework,CoreFoundation', '-Wl,-delay_framework,Security');
      const works = run(delayed) === expected;
      const check = spawnSync(process.execPath, [CHECK, delayed], { encoding: 'utf8' });
      if (works) {
        assert.ok(description !== ALWAYS_SAFE || check.status === 0, `${description} ${level} works, but: ${check.stderr}`);
      } else {
        broken += 1;
        assert.equal(check.status, 1, `${description} ${level} breaks, but the check says: ${check.stderr}`);
      }
    }
    console.log(`${broken} of 4 builds break when ${description}`);
    if (description === ALWAYS_SAFE) {
      refusesUnreadablePrograms(path.join(work, `${index}-Oz-delayed`));
    }
    assert.ok(!ALWAYS_BREAK.has(description) || broken === 4, description);
    assert.ok(description !== ALWAYS_SAFE || broken === 0, description);
  }
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
console.log('The check refuses every program that delaying a framework breaks');
