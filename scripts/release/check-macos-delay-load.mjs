#!/usr/bin/env node

// Apple's linker delays a framework by turning each load of one of its values
// into a call to a helper that opens the framework first. The compiler laid the
// code out for a plain load, so the call can break it: every one takes the
// return address register, and one that has to open the framework loses the
// condition flags, most vector registers and memory below the stack pointer.
// The linker doesn't check for any of that, and the result is a function that
// never returns or a wrong value.
//
// This accepts only functions plain enough to be sure about. The release links
// normally when it refuses one, so refusing a safe function costs a slower
// start, and accepting an unsafe one would ship a broken program.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import readline from 'node:readline';

const INSTRUCTION = /^([0-9a-f]{16})\t([0-9a-f]{8})\t(\S+)(?:\t(.*))?$/;
const MEMORY_OPERAND = /\[(?:x\d+|sp)\b[^\]]*\]!?/g;
const BELOW_THE_STACK = /\[sp, #-0x[0-9a-f]+\](?!!)/;
const CONDITIONAL_BRANCH = /^(?:b\..+|bc\..+|cbn?z|tbn?z)$/;
const LEAVES = /^(?:b|br|ret|brk|udf)$/;
const READS_FLAGS =
  /^(?:b\..+|bc\..+|csel|csetm?|csinc|csinv|csneg|cinc|cinv|cneg|fcsel|f?ccmpe?|ccmn|adcs?|sbcs?|ngcs?|cfinv|axflag|xaflag)$/;
const WRITES_FLAGS = /^(?:cmp|cmn|tst|fcmpe?|f?ccmpe?|ccmn|adds|subs|ands|bics|negs|adcs|sbcs|ngcs)$/;
// Instructions that replace a whole vector register. Any other instruction
// that names a register counts as reading it.
const REPLACES_ITS_TARGET =
  /^(?:ldn?p|ldu?r|ld[1-4]r?\.\w+|movi|mvni|fmov|dup|mov\.(?:8b|16b)|add|sub|mul|and|eor3?|orr|orn|cm(?:eq|hi|hs|gt|ge|tst|lt|le)|shl|ushr|sshr|ushl|sshl|[us]hll2?|[us]xtl2?|shrn|xtn|ext|zip[12]|uzp[12]|trn[12]|tbl|rev\d+|[us](?:max|min)[pv]?|addp|addv|cnt|not|mvn|neg|abs|[us]?mull2?|pmull2?|[us]addl2?|f(?:add|sub|mul|div|neg|abs|sqrt|max|min)|[us]cvtf|fcvt[a-z]*)(?:\.\w+)?$/;
const CODE_SECTIONS = new Set([
  '__text',
  '__stubs',
  '__stub_helper',
  '__auth_stubs',
  '__objc_stubs',
  '__delay_stubs',
  '__delay_helper',
]);

// The value or function that a helper loads or a stub calls.
const DELAYED_SYMBOL = /^"?(\S+?)\$(?:loadHelper|delayInitStub)/;

const callsHelper = ({ op, args }) => (op === 'bl' || op === 'b') && args.includes('$loadHelper');
const isOutlined = (name) => name.startsWith('_OUTLINED_FUNCTION_');
const registersIn = (args) =>
  args
    .replace(MEMORY_OPERAND, '')
    .split(',')
    .map((operand) => operand.trim());
const savesReturnAddress = ({ op, args }) => /^st[rp]$/.test(op) && registersIn(args).includes('x30');
const restoresReturnAddress = ({ op, args }) => /^ld[rp]$/.test(op) && registersIn(args).includes('x30');

// Where a `b` or `bl` leads. Names don't tell: each object file numbers its own
// outlined functions, so many share one.
function branchAddress({ address, code }) {
  const words = (parseInt(code, 16) << 6) >> 6;
  return (parseInt(address, 16) + words * 4).toString(16).padStart(16, '0');
}
const outlinedCallee = (instruction) =>
  (instruction.op === 'bl' || instruction.op === 'b') && isOutlined(instruction.args)
    ? branchAddress(instruction)
    : undefined;

// System functions known to return. Any other might not.
const RETURNING = new Set(
  ['malloc', 'calloc', 'realloc', 'free', 'posix_memalign', 'memcpy', 'memmove', 'memset', 'bzero', 'memcmp', 'strlen'].map(
    (name) => `_${name}`,
  ),
);

// Whether a call returns, judged by the code of the function it reaches.
function returnsWith(functions) {
  const known = new Map();
  const functionReturns = (address) => {
    if (!known.has(address)) {
      known.set(address, false);
      const { returns, jumps } = functions.get(address) ?? { returns: false, jumps: [] };
      known.set(address, returns || jumps.some(callReturns));
    }
    return known.get(address);
  };
  const callReturns = (instruction) => {
    if (instruction.op !== 'bl' && instruction.op !== 'b') {
      return false;
    }
    if (DELAYED_SYMBOL.test(instruction.args)) {
      return true;
    }
    return instruction.stub ? RETURNING.has(instruction.stub) : functionReturns(branchAddress(instruction));
  };
  return callReturns;
}

function targetIndex({ op, args }, indexByAddress) {
  if ((op !== 'b' && !CONDITIONAL_BRANCH.test(op)) || args.includes('$loadHelper')) {
    return undefined;
  }
  return indexByAddress.get(args.match(/0x([0-9a-f]+)$/)?.[1].padStart(16, '0'));
}

// Why the return address may not be saved at every helper call, if so. In a
// function this accepts, the save runs before any branch, and nothing but the
// end of the function follows a restore.
function returnAddressProblem(body, indexByAddress) {
  const calls = body.flatMap((instruction, index) =>
    instruction.op === 'bl' && callsHelper(instruction) ? [index] : [],
  );
  if (calls.length === 0) {
    return undefined;
  }
  const save = body.findIndex(savesReturnAddress);
  if (
    save === -1 ||
    calls[0] < save ||
    body.slice(0, save).some(({ op }) => CONDITIONAL_BRANCH.test(op) || LEAVES.test(op))
  ) {
    return 'its return address may not be saved';
  }
  let restored = false;
  for (const instruction of body.slice(save + 1)) {
    const { op, args } = instruction;
    if (restored) {
      if (LEAVES.test(op)) {
        if (targetIndex(instruction, indexByAddress) !== undefined) {
          return 'its return address may be restored already';
        }
        restored = false;
      } else if (callsHelper(instruction) || CONDITIONAL_BRANCH.test(op)) {
        return 'its return address may be restored already';
      }
    } else if (restoresReturnAddress(instruction)) {
      restored = true;
    } else if (/\b[wx]30\b/.test(args) && !savesReturnAddress(instruction)) {
      return 'its return address register may hold a value';
    }
  }
  return undefined;
}

function controlFlow(body, indexByAddress) {
  let restored = false;
  return body.map((instruction, index) => {
    const { op } = instruction;
    const leaves = LEAVES.test(op) && !callsHelper(instruction);
    // After the frame is gone, a jump through a register is a tail call. Any
    // other is a jump table, whose targets aren't known, so assume all of them.
    if (op === 'br' && !restored) {
      return [...body.keys()];
    }
    restored = !leaves && (restored || restoresReturnAddress(instruction));
    const target = targetIndex(instruction, indexByAddress);
    const next = target === undefined ? [] : [target];
    if (!leaves && index + 1 < body.length) {
      next.push(index + 1);
    }
    return next;
  });
}

// What `instruction` reads of the lost values, or the values still lost after it.
function afterInstruction({ op, args }, lost) {
  if (lost.has('flags') && (READS_FLAGS.test(op) || (op === 'mrs' && /nzcv/i.test(args)))) {
    return { read: 'condition flags' };
  }
  const left = new Set(lost);
  if (WRITES_FLAGS.test(op)) {
    left.delete('flags');
  }
  const operands = registersIn(args);
  const replaces =
    REPLACES_ITS_TARGET.test(op) &&
    !/^(?:v\d+|\{[^}]*\}\s*)\[/.test(args) &&
    // With a constant these change only some bits of the target.
    !(/^(?:and|orr|bic)/.test(op) && args.includes('#'));
  const targets = !replaces ? 0 : /^ld[1-4]/.test(op) ? operands.length : /^ldn?p$/.test(op) ? 2 : 1;
  const written = [];
  for (const [position, operand] of operands.entries()) {
    for (const [, kind, number] of operand.matchAll(/\b([vqdshb])(\d+)\b/g)) {
      const name = `v${number}`;
      if (position < targets) {
        written.push(name);
      } else if (lost.has(name) && (Number(number) >= 16 || kind === 'q' || kind === 'v')) {
        return { read: name };
      }
    }
  }
  written.forEach((name) => left.delete(name));
  return { lost: left };
}

// Outlined functions are pieces of their callers, which know every register
// they touch, so a value can live across one or pass into it.
function afterOutlinedFunction(address, outlined, lost, depth = 0) {
  const body = outlined.get(address);
  if (!body || depth > 8) {
    return { read: 'values in an outlined function' };
  }
  let left = lost;
  for (const instruction of body) {
    const { op } = instruction;
    if (CONDITIONAL_BRANCH.test(op)) {
      return { read: 'values in an outlined function' };
    }
    const callee = outlinedCallee(instruction);
    const result = callee
      ? afterOutlinedFunction(callee, outlined, left, depth + 1)
      : afterInstruction(instruction, left);
    if (result.read) {
      return result;
    }
    left = result.lost;
    if (LEAVES.test(op) && !callsHelper(instruction)) {
      break;
    }
  }
  return { lost: left };
}

function lostValueRead(body, successors, call, outlined) {
  // A call keeps only the low halves of v8–v15, and the helper keeps v0–v7.
  const lostAtCall = ['flags', ...Array.from({ length: 24 }, (_, offset) => `v${offset + 8}`)];
  const pending = successors[call].map((index) => [index, new Set(lostAtCall)]);
  const visited = new Set();
  while (pending.length > 0) {
    const [index, before] = pending.pop();
    const key = `${index}:${[...before].join()}`;
    if (before.size === 0 || visited.has(key)) {
      continue;
    }
    visited.add(key);
    const callee = outlinedCallee(body[index]);
    const { read, lost } = callee
      ? afterOutlinedFunction(callee, outlined, before)
      : afterInstruction(body[index], before);
    if (read) {
      return read;
    }
    successors[index].forEach((next) => pending.push([next, lost]));
  }
  return undefined;
}

// The frameworks that are open whichever way `body` got to each instruction.
// Both a load of a framework's value and a call into it open it. The compiler
// puts cleanup code right behind calls that never return, and an earlier call
// that threw leads there, so nothing counts as open behind a call that may not.
function openFrameworks(body, successors, openedBy, callReturns) {
  const open = new Array(body.length);
  for (const start of body.keys()) {
    // Only an unwinding call leads to code that nothing above reached.
    const pending = open[start] === undefined ? [[start, new Set()]] : [];
    while (pending.length > 0) {
      const [index, arriving] = pending.pop();
      const before = open[index];
      const now = new Set([...arriving].filter((framework) => before?.has(framework) ?? true));
      if (now.size === before?.size) {
        continue;
      }
      open[index] = now;
      const after =
        /^blr?$/.test(body[index].op) && !callReturns(body[index])
          ? new Set()
          : new Set([...now, ...openedBy(body[index])]);
      successors[index].forEach((next) => pending.push([next, after]));
    }
  }
  return open;
}

function problemsIn({ name, body }, outlined, opening, frameworkOf, callReturns) {
  const calls = body.flatMap((instruction, index) =>
    callsHelper(instruction) || opening.has(outlinedCallee(instruction)) ? [index] : [],
  );
  const indexByAddress = new Map(body.map(({ address }, index) => [address, index]));
  const successors = controlFlow(body, indexByAddress);
  const openedBy = (instruction) => {
    const symbol = DELAYED_SYMBOL.exec(instruction.args)?.[1];
    return symbol ? [frameworkOf.get(symbol) ?? symbol] : [...(opening.get(outlinedCallee(instruction)) ?? [])];
  };
  const open = openFrameworks(body, successors, openedBy, callReturns);
  const problems = new Set([returnAddressProblem(body, indexByAddress)]);
  if (body.some(({ args }) => BELOW_THE_STACK.test(args))) {
    problems.add('it uses memory below the stack pointer');
  }
  for (const call of calls) {
    if (openedBy(body[call]).every((framework) => open[call].has(framework))) {
      continue;
    }
    const read = lostValueRead(body, successors, call, outlined);
    problems.add(read && `it may read ${read} that opening a framework changed`);
  }
  problems.delete(undefined);
  return [...problems].map((problem) => `${name}: ${problem}`);
}

function parse(lines) {
  return lines.flatMap((line) => {
    const instruction = INSTRUCTION.exec(line);
    if (!instruction) {
      return [];
    }
    const [, address, code, op, args = ''] = instruction;
    const stub = /; symbol stub for: (\S+)/.exec(args)?.[1];
    return [{ address, code, op, stub, args: args.split(' ; ')[0].trim() }];
  });
}

// The functions that `matters` picks by their label or one of their lines.
async function* functionsIn(lines, matters) {
  let name = '';
  let body = [];
  let picked = false;
  for await (const line of lines) {
    if (line.endsWith(':') && !line.includes('\t')) {
      if (picked) {
        yield { name, body: parse(body) };
      }
      name = line.slice(0, -1);
      body = [];
      picked = matters(line);
    } else {
      body.push(line);
      picked ||= matters(line);
    }
  }
  if (picked) {
    yield { name, body: parse(body) };
  }
}

// What the check needs to know about every function: whether it has a `ret`,
// where it may jump at its end, and the code of the outlined ones.
async function survey(lines) {
  const functions = new Map();
  const outlined = new Map();
  let name = '';
  let current;
  const finish = () => {
    if (current?.first) {
      const [{ address }] = parse([current.first]);
      const jumps = parse(current.jumps).filter(({ stub, args }) => stub || !args.startsWith('0x'));
      functions.set(address, { returns: current.returns, jumps });
      if (isOutlined(name)) {
        outlined.set(address, parse(current.lines));
      }
    }
  };
  for await (const line of lines) {
    if (line.endsWith(':') && !line.includes('\t')) {
      finish();
      name = line.slice(0, -1);
      current = { first: undefined, returns: false, jumps: [], lines: [] };
    } else if (current) {
      current.first ??= INSTRUCTION.test(line) ? line : undefined;
      current.returns ||= line.endsWith('\tret');
      if (line.includes('\tb\t')) {
        current.jumps.push(line);
      }
      if (isOutlined(name)) {
        current.lines.push(line);
      }
    }
  }
  finish();
  return { functions, outlined };
}

async function checkDisassembly(disassemble, frameworkOf) {
  const { functions, outlined } = await survey(disassemble());
  const callReturns = returnsWith(functions);
  // The outlined functions that open a framework, and which. They are straight
  // code, so each opens all of them.
  const opening = new Map();
  for (let grew = true; grew; ) {
    grew = false;
    for (const [address, body] of outlined) {
      const frameworks = new Set(
        body.flatMap((instruction) =>
          callsHelper(instruction)
            ? [frameworkOf.get(DELAYED_SYMBOL.exec(instruction.args)[1]) ?? instruction.args]
            : [...(opening.get(outlinedCallee(instruction)) ?? [])],
        ),
      );
      if (frameworks.size > (opening.get(address)?.size ?? 0)) {
        opening.set(address, frameworks);
        grew = true;
      }
    }
  }
  const opens = (line) =>
    line.includes('$loadHelper') ||
    (line.includes('\t_OUTLINED_FUNCTION_') && opening.has(outlinedCallee(parse([line])[0])));
  let loads = 0;
  const problems = [];
  for await (const found of functionsIn(disassemble(), opens)) {
    loads += found.body.filter(callsHelper).length;
    problems.push(...problemsIn(found, outlined, opening, frameworkOf, callReturns));
  }
  return { loads, problems };
}

// Which framework the linker's helper for a value, or stub for a function, opens.
async function frameworksOf(lines) {
  const frameworkOf = new Map();
  for await (const { name, body } of functionsIn(lines, () => true)) {
    const symbol = DELAYED_SYMBOL.exec(name)?.[1];
    const opened = body.map(({ args }) => /^_dlopenHelper\$(\S+)$/.exec(args)?.[1]).find(Boolean);
    if (symbol && opened) {
      frameworkOf.set(symbol, opened);
    }
  }
  return frameworkOf;
}

// The rules above rely on what the linker's helpers keep. Around the call that
// opens the framework, they may only use instructions that leave the flags alone.
async function helperProblems(lines) {
  const kept = [
    ...Array.from({ length: 18 }, (_, number) => `x${number}`),
    ...Array.from({ length: 8 }, (_, number) => `q${number}`),
    'x29',
    'x30',
  ];
  const problems = [];
  let openers = 0;
  for await (const { name, body } of functionsIn(lines, () => true)) {
    const loaded = /\$loadHelper_x(\d+)/.exec(name)?.[1];
    if (name.startsWith('_dlopenHelper$')) {
      openers += 1;
      const call = body.findIndex(({ op }) => op === 'bl');
      const saved = new Set(
        body.slice(0, Math.max(call, 0)).flatMap(({ op, args }) => (op === 'stp' ? registersIn(args) : [])),
      );
      const lost = kept.filter((register) => !saved.has(register));
      if (lost.length > 0) {
        problems.push(`${name}: it doesn't keep ${lost.join(', ')}`);
      }
    } else if (loaded) {
      const allowed = new Set([loaded, '29', '30']);
      if (body.some(({ op }) => !/^(?:adrp|add|ldar|cbnz|stp|bl|ldp|b|ret)$/.test(op))) {
        problems.push(`${name}: it does more than open a framework and load a value`);
      }
      if (body.some(({ args }) => [...args.matchAll(/\b[wxvqdshb](\d+)\b/g)].some(([, number]) => !allowed.has(number)))) {
        problems.push(`${name}: it uses more registers than the one it loads`);
      }
    }
  }
  return openers > 0 ? problems : [NO_HELPER];
}

function uncheckedCodeSections(loadCommands) {
  return loadCommands
    .split('sectname ')
    .slice(1)
    .filter((section) => /^\s*attributes .*SOME_INSTRUCTIONS/m.test(section))
    .map((section) => section.split(/\s/, 1)[0])
    .filter((section) => !CODE_SECTIONS.has(section));
}

const NO_HELPER = 'no helper that opens a framework is named; check the program before its symbols are stripped';
const OTOOL = process.env.LPM_OTOOL_BIN || 'otool';

function otool(...args) {
  const result = spawnSync(OTOOL, args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  if (result.status !== 0) {
    throw new Error(`otool ${args.join(' ')} failed: ${result.stderr || result.error}`);
  }
  return result.stdout;
}

async function* disassemble(executable) {
  const child = spawn(OTOOL, ['-tvVj', executable], { stdio: ['ignore', 'pipe', 'inherit'] });
  const exited = new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', resolve);
  });
  exited.catch(() => {});
  yield* readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  const status = await exited;
  if (status !== 0) {
    throw new Error(`otool exited with ${status}`);
  }
}

async function check(executable) {
  const unchecked = uncheckedCodeSections(otool('-lv', executable));
  const helpers = otool('-s', '__TEXT', '__delay_helper', '-vVj', executable).split('\n');
  const stubs = otool('-s', '__TEXT', '__delay_stubs', '-vVj', executable).split('\n');
  const problems = await helperProblems(helpers);
  // Without names, the whole program would read as one function.
  const named = !problems.includes(NO_HELPER);
  const result = named
    ? await checkDisassembly(() => disassemble(executable), await frameworksOf([...helpers, ...stubs]))
    : { loads: 0, problems: [] };
  const { loads } = result;
  problems.push(...result.problems);
  if (unchecked.length > 0) {
    problems.push(`${unchecked.join(', ')}: code outside the sections this reads`);
  }
  if (named && loads === 0) {
    problems.push('no load of a delayed value was found');
  }
  if (problems.length > 0) {
    console.error(`Delaying frameworks may not be safe in ${executable}:`);
    problems.forEach((problem) => console.error(`  ${problem}`));
    return 1;
  }
  console.error(`All ${loads} loads of a delayed framework's values are safe in ${executable}`);
  return 0;
}

// Prints functions the way otool does. A `~` tells apart two that share a name.
function disassembly(functions) {
  const base = (index) => 0x100000000 + index * 0x1000;
  const names = Object.keys(functions);
  return names.flatMap((name, position) => [
    `${name.replace('~', '')}:`,
    ...functions[name].map((instruction, index) => {
      const address = base(position) + index * 4;
      const [op, ...args] = instruction.split(' ');
      const callee = names.indexOf(args.join(' '));
      const words = callee === -1 ? 0 : (base(callee) - address) / 4;
      const code = ((0x94000000 | (words & 0x3ffffff)) >>> 0).toString(16);
      const operands = args.length > 0 ? `\t${args.join(' ').replace('~', '')}` : '';
      return `${address.toString(16).padStart(16, '0')}\t${code}\t${op}${operands}`;
    }),
  ]);
}

async function selfTest() {
  const load = 'bl _kSecClass$loadHelper_x8';
  const frameless = 'b "_kSecClass$loadHelper_x8$for$_f+0"';
  const save = 'stp x29, x30, [sp, #-0x10]!';
  const restore = 'ldp x29, x30, [sp], #0x10';
  const notSaved = /its return address may not be saved/;
  const restored = /its return address may be restored already/;
  const holdsValue = /its return address register may hold a value/;
  const flags = /it may read condition flags/;
  const v16 = /it may read v16/;
  const frameworkOf = new Map([
    ['_kSecClass', 'Security'],
    ['_SecItemAdd', 'Security'],
    ['_CFRetain', 'CoreFoundation'],
    ['_kCFBooleanTrue', 'CoreFoundation'],
  ]);
  const cases = [
    ['a load inside the frame', [save, load, 'ldr x8, [x8]', restore, 'ret']],
    ['a load without a frame', [frameless, 'ldr x8, [x8]', 'ret']],
    ['a frame that shared code sets up', ['mov x6, x30', 'bl _OUTLINED_FUNCTION_0', 'mov x30, x6', 'str x30, [sp, #0x8]', load, 'ldr x30, [sp, #0x8]', 'ret'], undefined, { _OUTLINED_FUNCTION_0: ['sub sp, sp, #0x20', 'ret'] }],
    ['a jump table and an indirect tail call inside the frame', [save, 'br x9', load, 'b 0x100000010', restore, 'br x2']],
    ['a branch before the frame', ['cbz w0, 0x100000014', save, 'bl _g', restore, 'ret', load, 'ret'], notSaved],
    ['a jump table before the frame', ['br x9', save, 'bl _g', restore, 'ret', load, 'ret'], notSaved],
    ['a loop whose first pass opened the framework', [save, load, 'cmp x20, x21', load, 'b.ne 0x100000008', restore, 'ret']],
    ['a loop that calls into the framework before it loads', [save, 'bl _SecItemAdd$delayInitStub', 'cmp x20, x21', load, 'b.ne 0x100000004', restore, 'ret']],
    ['a loop with calls that return', [save, load, 'bl _g', 'bl 0x100000800 ; symbol stub for: _free', 'cmp x20, x21', load, 'b.ne 0x100000008', restore, 'ret'], undefined, { _g: ['b _h'], _h: ['cbz x0, 0x100002008', 'brk #0x1', 'ret'] }],
    ['cleanup code behind a function that never returns', [save, 'bl _may_throw', load, 'bl _die', 'cmp x20, x21', load, 'cset w0, eq', restore, 'ret'], flags, { _may_throw: ['ret'], _die: ['bl _g', 'brk #0x1'], _g: ['ret'] }],
    ['cleanup code behind a function that ends in one that never returns', [save, load, 'bl _die', 'cmp x20, x21', load, 'cset w0, eq', restore, 'ret'], flags, { _die: ['b _panic'], _panic: ['bl 0x100000800 ; symbol stub for: _abort'] }],
    ['cleanup code behind a system function', [save, load, 'bl 0x100000800 ; symbol stub for: _abort', 'cmp x20, x21', load, 'cset w0, eq', restore, 'ret'], flags],
    ['cleanup code behind a call through a register', [save, load, 'blr x8', 'cmp x20, x21', load, 'cset w0, eq', restore, 'ret'], flags],
    ['cleanup code behind outlined code that never returns', [save, load, 'bl _OUTLINED_FUNCTION_0', 'cmp x20, x21', load, 'cset w0, eq', restore, 'ret'], flags, { _OUTLINED_FUNCTION_0: ['b 0x100000800 ; symbol stub for: _abort'] }],
    ['a call into another framework before the load', [save, 'bl _CFRetain$delayInitStub', 'cmp x20, x21', load, 'b.ne 0x100000004', restore, 'ret'], flags],
    ['a framework that only one of two branches opened', [save, 'cbz x0, 0x10000000c', load, 'cmp x20, x21', load, 'b.ne 0x100000004', restore, 'ret'], flags],
    ['a framework opened only on the way to an unwinding call', [save, load, restore, 'ret', 'cmp x20, x21', load, 'b.ne 0x100000010', 'bl __Unwind_Resume'], flags],
    ['a jump table that skips the load that opens the framework', [save, 'br x9', load, 'cmp x20, x21', load, 'cset w0, eq', restore, 'ret'], flags],
    ['an outlined load of a framework that is open', [save, load, 'cmp x20, x21', 'bl _OUTLINED_FUNCTION_0', 'cset w0, eq', restore, 'ret'], undefined, { _OUTLINED_FUNCTION_0: [frameless, 'ret'] }],
    ['a nested outlined load of a framework that is open', [save, load, 'cmp x20, x21', 'bl _OUTLINED_FUNCTION_0', 'cset w0, eq', restore, 'ret'], undefined, { _OUTLINED_FUNCTION_0: [save, 'bl _OUTLINED_FUNCTION_1', restore, 'ret'], _OUTLINED_FUNCTION_1: [frameless, 'ret'] }],
    ['an outlined load of two frameworks when one is open', [save, load, 'cmp x20, x21', 'bl _OUTLINED_FUNCTION_0', 'cset w0, eq', restore, 'ret'], flags, { _OUTLINED_FUNCTION_0: [frameless, 'b "_kCFBooleanTrue$loadHelper_x9$for$_f+0"', 'ret'] }],
    ['outlined loads three levels deep, the last of another framework', [save, load, 'cmp x20, x21', 'bl _OUTLINED_FUNCTION_0', 'cset w0, eq', restore, 'ret'], flags, { _OUTLINED_FUNCTION_0: [save, frameless, 'bl _OUTLINED_FUNCTION_1', restore, 'ret'], _OUTLINED_FUNCTION_1: [save, frameless, 'bl _OUTLINED_FUNCTION_2', restore, 'ret'], _OUTLINED_FUNCTION_2: ['b "_kCFBooleanTrue$loadHelper_x9$for$_f+0"', 'ret'] }],
    ['a load after an outlined one opened the framework', [save, 'bl _OUTLINED_FUNCTION_0', 'cmp x20, x21', load, 'cset w0, eq', restore, 'ret'], undefined, { _OUTLINED_FUNCTION_0: [frameless, 'ret'] }],
    ['a load before the frame', [load, save, 'bl _g', restore, 'ret'], notSaved],
    ['no frame at all', [load, 'ret'], notSaved],
    ['a load after the frame is gone', [save, 'bl _g', restore, load, 'ret'], restored],
    ['a branch after the frame is gone', [save, load, restore, 'cbz x0, 0x100000004', 'ret'], restored],
    ['a jump back into the function after the frame is gone', [save, load, restore, 'b 0x100000004'], restored],
    ['a value in the return address register', [save, 'mov w30, w0', load, 'mov w0, w30', restore, 'ret'], holdsValue],
    ['a comparison read after the load', ['cmp w0, #0x3', frameless, 'csel x0, x8, x1, gt', 'ret'], flags],
    ['a loop that compares before the load and branches after it', [save, 'cmp x20, x21', load, 'b.ne 0x100000004', restore, 'ret'], flags],
    ['a comparison read on the branch taken after the load', [save, 'cmp x20, x21', load, 'cbz x8, 0x100000014', 'b 0x100000018', 'cset w0, eq', restore, 'ret'], flags],
    ['a comparison read when the branch after the load is not taken', [save, 'cmp x20, x21', load, 'cbz x8, 0x100000014', 'cset w0, eq', restore, 'ret'], flags],
    ['a comparison read after jumping back from the load', [save, 'cset w0, eq', 'cmp x20, x21', load, 'cbnz x8, 0x100000004', restore, 'ret'], flags],
    ['a vector that a jump table keeps for a case the one above falls into', [save, load, 'br x9', 'ldr q16, [x0]', 'str q16, [x1]', restore, 'ret'], v16],
    ['a comparison read behind a jump table', [save, load, 'br x9', 'cset w0, eq', restore, 'ret'], flags],
    ['a comparison made after the load', [frameless, 'cmp w0, #0x3', 'csel x0, x8, x1, gt', 'ret']],
    ['flags copied to a register', [frameless, 'mrs x0, NZCV', 'ret'], flags],
    ['a system register read after the load', [save, load, 'mrs x0, TPIDRRO_EL0', restore, 'ret']],
    ['a vector kept across the load', [save, load, 'str q16, [sp, #0x20]', restore, 'ret'], v16],
    ['a vector kept across the load and a call', [save, load, 'blr x8', 'str q16, [sp, #0x20]', restore, 'ret'], v16],
    ['a lane set in a kept vector', [save, load, 'mov.d v16[1], x0', restore, 'ret'], v16],
    ['a lane loaded into a kept vector', [save, load, 'ld1.d { v16 }[1], [x8]', restore, 'ret'], v16],
    ['a constant combined with a kept vector', [save, load, 'orr.4s v16, #0x1', restore, 'ret'], v16],
    ['a shifted constant combined with a kept vector', [save, load, 'orr.4s v16, #0x1, lsl #8', restore, 'ret'], v16],
    ['a sum added to a kept vector', [save, load, 'mla.4s v16, v0, v1', restore, 'ret'], v16],
    ['a lane copied from a kept vector', [save, load, 'mov.d v0[1], v16[0]', restore, 'ret'], v16],
    ['the whole of v8 kept across the load', [save, load, 'mov.16b v0, v8', restore, 'ret'], /it may read v8/],
    ['the low half of v8 kept across the load', [save, load, 'fmov x0, d8', restore, 'ret']],
    ['vectors written after the load', [save, load, 'ldp q16, q17, [x8]', 'ld1.16b { v18, v19 }, [x8]', 'add.4s v20, v16, v18', 'stp q19, q20, [x0]', restore, 'ret']],
    ['a value below the stack pointer', ['stur x0, [sp, #-0x8]', frameless, 'ldur x0, [sp, #-0x8]', 'ret'], /below the stack pointer/],
    ['a comparison kept across an outlined load', [save, 'cmp x0, #0x2b', 'bl _OUTLINED_FUNCTION_0', 'cset w0, eq', restore, 'ret'], flags, { _OUTLINED_FUNCTION_0: [frameless, 'ldr x8, [x8]', 'ret'] }],
    ['a comparison kept across a load outlined twice', [save, 'cmp x0, #0x2b', 'bl _OUTLINED_FUNCTION_0', 'cset w0, eq', restore, 'ret'], flags, { _OUTLINED_FUNCTION_0: [save, 'bl _OUTLINED_FUNCTION_1', restore, 'ret'], _OUTLINED_FUNCTION_1: [frameless, 'ret'] }],
    ['outlined code that branches', [save, load, 'bl _OUTLINED_FUNCTION_0', restore, 'ret'], /values in an outlined function/, { _OUTLINED_FUNCTION_0: ['cbz x0, 0x100001000', 'ret'] }],
    ['outlined code that is missing', [save, load, 'bl _OUTLINED_FUNCTION_9', restore, 'ret'], /values in an outlined function/],
    ['a kept vector that outlined code reads', [save, load, 'bl _OUTLINED_FUNCTION_0', restore, 'ret'], v16, { _OUTLINED_FUNCTION_0: ['fmov x0, d16', 'ret'] }],
    ['a kept vector that a second outlined function with the same name reads', [save, load, 'bl _OUTLINED_FUNCTION_0~', restore, 'ret'], v16, { _OUTLINED_FUNCTION_0: ['ret'], '_OUTLINED_FUNCTION_0~': ['fmov x0, d16', 'ret'] }],
    ['an unrelated outlined function that shares its name with one that reads vectors', [save, load, 'bl _OUTLINED_FUNCTION_0~', restore, 'ret'], undefined, { _OUTLINED_FUNCTION_0: ['fmov x0, d16', 'ret'], '_OUTLINED_FUNCTION_0~': ['ret'] }],
    ['a frame that shared code takes down', [save, load, restore, 'mov x1, x30', 'bl _OUTLINED_FUNCTION_0', 'mov x30, x1', 'b _g'], undefined, { _OUTLINED_FUNCTION_0: ['ldp x20, x19, [sp], #0x10', 'ret'] }],
    ['a vector that outlined code writes after the load', [save, load, 'bl _OUTLINED_FUNCTION_0', 'str q16, [x0]', restore, 'ret'], undefined, { _OUTLINED_FUNCTION_0: ['ldr q16, [x8]', 'ret'] }],
  ];
  for (const [description, instructions, expected, outlined = {}] of cases) {
    const lines = disassembly({ _f: instructions, ...outlined, _after: ['ret'] });
    const { loads, problems } = await checkDisassembly(() => lines, frameworkOf);
    assert.equal(loads, lines.filter((line) => line.includes('$loadHelper')).length, description);
    if (expected) {
      assert.equal(problems.length, 1, `${description}: ${problems.join('; ')}`);
      assert.match(problems[0], expected, description);
    } else {
      assert.deepEqual(problems, [], description);
    }
  }

  const branch = (code) => branchAddress({ address: '0000000100001000', code });
  assert.equal(branch('94000400'), '0000000100002000');
  assert.equal(branch('97fffc00'), '0000000100000000');

  const saves = [
    ...Array.from({ length: 9 }, (_, pair) => `stp x${pair * 2 + 1}, x${pair * 2}, [sp, #0x10]`),
    ...Array.from({ length: 4 }, (_, pair) => `stp q${pair * 2 + 1}, q${pair * 2}, [sp, #0x90]`),
    'stp x29, x30, [sp, #0x110]',
  ];
  const opener = (instructions) => disassembly({ _dlopenHelper$Security: [...instructions, 'bl 0x100000860', 'ret'] });
  assert.deepEqual(await helperProblems(opener(saves)), []);
  assert.match((await helperProblems(opener(saves.slice(1))))[0], /doesn't keep x0, x1$/);
  assert.match((await helperProblems(disassembly({ _f: ['ret'] })))[0], /no helper/);
  assert.match(
    (await helperProblems([...opener(saves), ...disassembly({ _kSecClass$loadHelper_x8: ['adrp x9, 8', 'ret'] })]))[0],
    /uses more registers/,
  );

  assert.match(
    (await helperProblems([...opener(saves), ...disassembly({ _kSecClass$loadHelper_x8: ['cmp x8, #0x0', 'ret'] })]))[0],
    /does more than open a framework/,
  );
  assert.deepEqual(
    [...(await frameworksOf(disassembly({
      _kSecClass$loadHelper_x8: ['cbnz x8, 0x100000008', 'bl _dlopenHelper$Security', 'ret'],
      _CFRetain$delayInitStub: ['bl _dlopenHelper$CoreFoundation', 'br x16'],
    })))],
    [['_kSecClass', 'Security'], ['_CFRetain', 'CoreFoundation']],
  );

  const section = (name, attributes) => `Section\n  sectname ${name}\n   segname __TEXT\n attributes ${attributes}\n`;
  const code = 'PURE_INSTRUCTIONS SOME_INSTRUCTIONS';
  assert.deepEqual(
    uncheckedCodeSections(section('__text', code) + section('__const', '(none)') + section('__cold', code)),
    ['__cold'],
  );
  console.log('check-macos-delay-load self-test passed');
}

if (process.argv.length !== 3) {
  console.error('usage: check-macos-delay-load.mjs <executable | --self-test>');
  process.exit(2);
}
if (process.argv[2] === '--self-test') {
  await selfTest();
} else {
  process.exit(await check(process.argv[2]));
}
