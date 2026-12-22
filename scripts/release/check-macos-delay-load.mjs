#!/usr/bin/env node

// Apple's linker delays a framework by turning each load of one of its values
// into a call to a helper that opens the framework first. The compiler laid the
// code out for a plain load, so the call can break it: the helper takes the
// return address register, and its first call loses the condition flags and most
// vector registers. The linker only looks for an earlier save of the return
// address, not whether it is still saved, so a function that saves it on one
// branch and loads the value on another never returns.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const INSTRUCTION = /^([0-9a-f]{16})\t(\S+)(?:\t(.*))?$/;
const READS_FLAGS =
  /^(?:b\.|bc\.|csel$|cset$|csetm$|csinc$|csinv$|csneg$|cinc$|cinv$|cneg$|fcsel$|f?ccmpe?$|ccmn$|adcs?$|sbcs?$|ngcs?$|cfinv$)/;
const WRITES_FLAGS =
  /^(?:cmp|cmn|tst|fcmpe?|f?ccmpe?|ccmn|adds|subs|ands|bics|negs|adcs|sbcs|ngcs)$/;
const UPDATES_ITS_TARGET = /^(?:ins|mov\.[bhsd]$|f?ml[as]|bit|bif|bsl|tbx|aes|sha|sli|sri|\w+(?:al|sl|aba)2?\.)/;
const LEAVES_THE_FUNCTION = /^(?:ret|br|brk|udf)$/;

const isHelperCall = ({ op, args }) => (op === 'bl' || op === 'b') && args.includes('$loadHelper');

function branchTarget({ op, args }) {
  if (!/^(?:b|b\..+|bc\..+|cbn?z|tbn?z)$/.test(op) || args.includes('$loadHelper')) {
    return undefined;
  }
  return args.match(/0x([0-9a-f]+)$/)?.[1].padStart(16, '0');
}

function successors(body, indexByAddress, index) {
  const { op, args } = body[index];
  if (LEAVES_THE_FUNCTION.test(op)) {
    return [];
  }
  const target = branchTarget(body[index]);
  const next = [];
  if (indexByAddress.has(target)) {
    next.push(indexByAddress.get(target));
  }
  if ((op !== 'b' || args.includes('$loadHelper')) && index + 1 < body.length) {
    next.push(index + 1);
  }
  return next;
}

function sitesWithoutSavedReturnAddress(body, indexByAddress) {
  const unsafe = new Set();
  const visited = new Set();
  const statesAtIndirectBranches = new Set();
  const walk = (start, startSaved) => {
    const pending = [[start, startSaved]];
    while (pending.length > 0) {
      const [index, savedBefore] = pending.pop();
      const key = index * 2 + Number(savedBefore);
      if (visited.has(key)) {
        continue;
      }
      visited.add(key);
      const { op, args } = body[index];
      let saved = savedBefore;
      if (op === 'br') {
        statesAtIndirectBranches.add(saved);
      } else if (op === 'bl' && isHelperCall(body[index]) && !saved) {
        unsafe.add(index);
      } else if (/^(?:st|ld)[rp]$/.test(op) && /\bx30\b/.test(args.split('[')[0])) {
        saved = op.startsWith('st');
      }
      for (const next of successors(body, indexByAddress, index)) {
        pending.push([next, saved]);
      }
    }
  };
  walk(0, false);
  for (let index = 0; index < body.length; index += 1) {
    if (!visited.has(index * 2) && !visited.has(index * 2 + 1)) {
      // Only a jump table or an unwinding call leads here, and a call that can
      // unwind has saved the return address.
      for (const saved of new Set([true, ...statesAtIndirectBranches])) {
        walk(index, saved);
      }
    }
  }
  return unsafe;
}

function vectorRegisters(operand) {
  return [...operand.matchAll(/\b([vqdshb])(\d+)\b/g)].map(([, kind, number]) => ({
    kind,
    number: Number(number),
  }));
}

function lostValueRead(body, indexByAddress, site) {
  // A call keeps only the low halves of v8–v15, and the helper keeps v0–v7.
  const lostVectors = Array.from({ length: 24 }, (_, offset) => offset + 8);
  const pending = successors(body, indexByAddress, site).map((index) => [
    index,
    new Set(['flags', ...lostVectors]),
  ]);
  const visited = new Set();
  while (pending.length > 0) {
    const [index, before] = pending.pop();
    const key = `${index}:${[...before].join()}`;
    if (before.size === 0 || visited.has(key)) {
      continue;
    }
    visited.add(key);
    const { op, args } = body[index];
    if (before.has('flags') && READS_FLAGS.test(op)) {
      return 'condition flags';
    }
    if (op === 'bl' || op === 'blr') {
      continue;
    }
    const lost = new Set(before);
    if (WRITES_FLAGS.test(op)) {
      lost.delete('flags');
    }
    const operands = args.split('[')[0].split(',');
    const targets = op.startsWith('st') || WRITES_FLAGS.test(op) ? 0 : /^ldn?p$/.test(op) ? 2 : 1;
    const written = [];
    for (const [position, operand] of operands.entries()) {
      for (const { kind, number } of vectorRegisters(operand)) {
        if (position < targets && !UPDATES_ITS_TARGET.test(op)) {
          written.push(number);
        } else if (lost.has(number) && (number >= 16 || kind === 'q' || kind === 'v')) {
          return `v${number}`;
        }
      }
    }
    for (const number of written) {
      lost.delete(number);
    }
    for (const next of successors(body, indexByAddress, index)) {
      pending.push([next, lost]);
    }
  }
  return undefined;
}

function checkFunction(name, body) {
  const sites = body.flatMap((instruction, index) => (isHelperCall(instruction) ? [index] : []));
  if (sites.length === 0) {
    return { sites: 0, problems: [] };
  }
  const indexByAddress = new Map(body.map(({ address }, index) => [address, index]));
  const withoutReturnAddress = sitesWithoutSavedReturnAddress(body, indexByAddress);
  const problems = [];
  for (const site of sites) {
    const { address, args } = body[site];
    const where = `${name} at 0x${address.replace(/^0+/, '')} (${args.replace(/\$loadHelper.*/, '').replace(/^"/, '')})`;
    if (withoutReturnAddress.has(site)) {
      problems.push(`${where} never returns: its return address isn't saved`);
    }
    const lost = lostValueRead(body, indexByAddress, site);
    if (lost) {
      problems.push(`${where} reads ${lost} the call may have changed`);
    }
  }
  return { sites: sites.length, problems };
}

async function checkDisassembly(lines) {
  let sites = 0;
  const problems = [];
  let name = '';
  let body = [];
  const finish = () => {
    const result = checkFunction(name, body);
    sites += result.sites;
    problems.push(...result.problems);
  };
  for await (const line of lines) {
    const instruction = INSTRUCTION.exec(line);
    if (instruction) {
      const [, address, op, args = ''] = instruction;
      body.push({ address, op, args: args.split(' ; ')[0] });
    } else if (line.endsWith(':')) {
      finish();
      name = line.slice(0, -1);
      body = [];
    }
  }
  finish();
  return { sites, problems };
}

async function checkExecutable(executable) {
  const otool = spawn(process.env.LPM_OTOOL_BIN || 'otool', ['-tvV', executable], {
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const exited = new Promise((resolve, reject) => {
    otool.once('error', reject);
    otool.once('close', resolve);
  });
  const lines = readline.createInterface({ input: otool.stdout, crlfDelay: Infinity });
  const [{ sites, problems }, status] = await Promise.all([checkDisassembly(lines), exited]);
  if (status !== 0) {
    throw new Error(`otool exited with ${status}`);
  }
  if (sites === 0) {
    throw new Error(`${executable} names no delayed value; check it before its symbols are stripped`);
  }
  for (const problem of problems) {
    console.error(`error: ${problem}`);
  }
  if (problems.length > 0) {
    console.error(
      `error: delaying frameworks breaks ${problems.length} of the ${sites} places ${executable} reads their values`,
    );
    return 1;
  }
  console.error(`All ${sites} places that read a delayed framework's values are safe in ${executable}`);
  return 0;
}

function disassembly(name, ...instructions) {
  return [
    `${name}:`,
    ...instructions.map(
      (instruction, index) =>
        `${(0x100000000 + index * 4).toString(16).padStart(16, '0')}\t${instruction.replace(' ', '\t')}`,
    ),
  ];
}

async function selfTest() {
  const helper = 'bl _kSecClass$loadHelper_x8';
  const leafHelper = 'b "_kSecClass$loadHelper_x8$for$_f+0"';
  const save = 'stp x29, x30, [sp, #-0x10]!';
  const restore = 'ldp x29, x30, [sp], #0x10';
  const cases = [
    ['a load inside the frame', [save, helper, 'ldr x8, [x8]', restore, 'ret'], []],
    ['a load in a function without a frame', [leafHelper, 'ldr x8, [x8]', 'ret'], []],
    [
      'a load on the branch that saves nothing',
      ['cbz w0, 0x100000014', save, 'bl _g', restore, 'ret', helper, 'ldr x8, [x8]', 'ret'],
      [/never returns/],
    ],
    ['a load after the frame is gone', [save, 'bl _g', restore, helper, 'ret'], [/never returns/]],
    [
      'a load that only a jump table reaches, before the frame',
      ['br x9', save, 'bl _g', restore, 'ret', helper, 'ret'],
      [/never returns/],
    ],
    [
      'a load that only an unwinding call reaches',
      [save, 'bl _g', restore, 'ret', helper, 'bl __Unwind_Resume'],
      [],
    ],
    [
      'a comparison read after the load',
      ['cmp w0, #0x3', leafHelper, 'ldr x8, [x8]', 'csel x0, x8, x1, gt', 'ret'],
      [/reads condition flags/],
    ],
    [
      'a comparison made after the load',
      [leafHelper, 'ldr x8, [x8]', 'cmp w0, #0x3', 'csel x0, x8, x1, gt', 'ret'],
      [],
    ],
    [
      'a vector kept across the load',
      [save, helper, 'str q16, [sp, #0x20]', restore, 'ret'],
      [/reads v16/],
    ],
    ['the low half of v8 kept across the load', [save, helper, 'fmov x0, d8', restore, 'ret'], []],
    [
      'the whole of v8 kept across the load',
      [save, helper, 'mov.16b v0, v8', restore, 'ret'],
      [/reads v8/],
    ],
    [
      'a vector written after the load',
      [save, helper, 'ldp q16, q17, [x8]', 'stp q16, q17, [x0]', restore, 'ret'],
      [],
    ],
  ];
  for (const [description, instructions, expected] of cases) {
    const { sites, problems } = await checkDisassembly([
      ...disassembly('_before', 'ret'),
      ...disassembly('_f', ...instructions),
      ...disassembly('_after', 'ret'),
    ]);
    assert.equal(sites, 1, description);
    assert.equal(problems.length, expected.length, `${description}: ${problems.join('; ')}`);
    expected.forEach((pattern, index) => assert.match(problems[index], pattern, description));
  }
  console.log('check-macos-delay-load self-test passed');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  if (process.argv.length !== 3) {
    console.error('usage: check-macos-delay-load.mjs <executable | --self-test>');
    process.exit(2);
  }
  if (process.argv[2] === '--self-test') {
    await selfTest();
  } else {
    process.exit(await checkExecutable(process.argv[2]));
  }
}
