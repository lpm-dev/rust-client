# oxc_parser 0.164.0, patched

This is `oxc_parser` 0.164.0 from crates.io (oxc commit
`949033f39bff1314a434fd988df05c039f16fd1a`, `crates/oxc_parser`), MIT
licensed (see `LICENSE`), with three kinds of change: the parser can stop
at a stack floor instead of overflowing its thread's stack, it can stop at
a budget for the work it spends on speculative parses, and the inputs that
made upstream's parse quadratic without speculating take it linear time.
The workspace uses it through `[patch.crates-io]` in the root
`Cargo.toml`.

## Why

oxc's parser is recursive descent and has no depth limit. Source nested
deeply enough, such as 20,000 `[` in a row, overflows the stack, and Rust
aborts the whole process on a stack overflow. `lpm-security` parses the
code of every package it analyzes, including packages written to attack it,
so a crafted package could abort `lpm audit`, an install's analysis, or a
registry's release scan.

The parser also speculates. In TypeScript, a `<` that may open a generic
arrow function or type arguments is parsed one way and, when that fails,
rewound and parsed again the other way, with everything nested in it. The
arguments of an `async(…)` that mention `await` are parsed again as
parameters when `=>` follows. Nested speculation can make a parse take time
quadratic in the source's length: `x=<T>(a=<T>(a=…0)));` and
`x=async(a=async(a=…await 0)=>0)=>0;` read each level again for every level
around it.

Some upstream work grows with what was parsed before it while reading
little or nothing again, so no budget on bytes read again bounds it. In
release builds:

- closing a parenthesis walked every parenthesis inside it to find where
  the expression innermost in them starts: 80,000 nested levels took 4 s;
- parsing the arguments of an `async(…)` again walked every entry recorded
  for a literal ending in a spread and a comma (`[...a,]`) before them: a
  4 MiB file of those and `async(await)=>0` would have taken about 25 s;
- each local export searched every import entry for its name: 40,000 of
  each took 3 s, and a 4 MiB module would take about half an hour;
- each `/*#__PURE__*/` before nested parentheses walked every parenthesis
  inside it to find its call: 40,000 levels took 1.1 s;
- a source whose module syntax is found late parses its statements with
  `await` as an identifier again, and then, for each shorthand initializer
  left to report (`({a = 1})`), searched every stretch of source parsed
  again: 40,000 of each took 0.4 s, and a 4 MiB file of them would take
  about 9 s.

## What changed

`lpm-stack-floor.patch` is the whole change against the published crate.

Stack floor:

- `ParseOptions::stack_floor`: the lowest stack address the parser may use.
  The default, `0`, never stops, so every other user of the parser behaves
  exactly as upstream.
- Before moving to each token, the parser compares the stack pointer with
  the lexer's `stop_below`: in `advance`, the JSX variants, and
  `advance_to`, which moves to a token the lexer has already read.
  `stop_below` starts at the floor and goes past every address once either
  limit is reached, so one comparison per token checks both. Every level of
  nesting in the source reads at least one token, so the parser can't go
  deeper than the frames between two tokens past the floor. There it
  records a fatal error, which moves the lexer to the end of the source, so
  every caller unwinds without reading more.
- Recursions that run over nodes already parsed and read no token check
  the floor once per level themselves, because their frames per level can
  be larger than those of the parse that built the nodes:
  - the cover grammar that turns an expression into a destructuring
    assignment target (`AssignmentTarget::cover` in `js/grammar.rs`, and
    `SimpleAssignmentTarget::cover`, which nested parentheses recurse
    through on their own);
  - the conversions that turn the elements of a parenthesized list into
    arrow parameters once `=>` follows it
    (`cover_expression_to_binding_pattern` and
    `cover_assignment_target_to_binding_pattern`), which stop with the
    same fatal error;
  - the checks that decide whether those elements can be parameters
    (`check_cover_binding` and `check_cover_binding_target`). They borrow
    the parser, so they record the stop in a `Cell` and fail; the parse
    then stops at the next token it reads, and reports the stop even if it
    reads none;
  - `comment_attachment::Walker`, which walks AST nodes containing
    unassigned comments after list elements and at the end of the program.
    A left-deep chain read in a loop with a comment inside it (such as
    `a/*c*/.b.b…`, `a/*c*/+b+b…`, `A/*c*/.B.B…`, `import('m').A/*c*/.B…`,
    `<a/*c*/.b.b…/>`, or `namespace A/*c*/.B…`) would otherwise recurse
    once per link; `Walker` prunes and guards all recursive AST cycles
    (`TSQualifiedName`/`TSTypeName`, `JSXMemberExpression`/
    `JSXMemberExpressionObject`, `TSImportTypeQualifiedName`/
    `TSImportTypeQualifier`, `TSNamespaceDeclaration`/
    `TSNamespaceDeclarationBody`, and `decorator_before_statement`)
    against `stack_floor` and reports `stack_exhausted` through
    `stop_at_stack_floor`.
- Two recursions over a member chain, which the parser reads in a loop
  and so without using stack per member, are loops instead:
  `jsx_member_expression_eq`, which compares `<a.b.c…>` with its closing
  tag; and `Expression::is_decorator_member_expression` from `oxc_ast`,
  which the check of a JavaScript decorator `@a.b.c…` calls, replaced by
  the parser's own `is_decorator_member_expression`. (Upstream converted
  `set_pure_on_call_or_new_expr` to a loop in 0.164.0.) A debug build
  overflowed its stack on 200,000 members; a release build relied on the
  optimizer turning the tail calls into loops.
- The debug-only `check_parser_return` and `check_expression` pointer
  checks skip parses that set `stack_floor`, because the generated visitor
  recurses through left-deep chains (`a.b.c…`, `X[][]…`, `A.B.C…`,
  `<a.b.c…/>`) that the parser reads in a loop. `parse_expression_impl`
  mirrors `parse_impl`'s sticky limit check.
- Once the floor is reached, every later token read records the fatal error
  again. A speculative parse rewinds the fatal error away, and the parser
  then reads the other interpretation. If only reads below the floor
  stopped, each nested speculation would read back down to the floor.
- `ParserReturn::stack_exhausted` reports it. It stays set even when a
  speculative parse rewinds the fatal error away, because the speculation's
  outcome, and so the AST, may then differ from a parse with more stack.
  Callers discard a parse that reports it.

Speculation budget:

- `ParseOptions::speculation_budget`: how much work the parser may spend
  on speculative parses. The lexer counts the bytes it moves back over in
  every rewind, the parser's and its own lookaheads', and the bytes it
  skips without reading when a fatal error moves it to the end of the
  source. Resuming the first parse of top-level statements after parsing
  some of them again as a module moves it both ways, and it counts those
  moves the same way. Their difference is what it has read beyond its
  position, so in all it has read at most its position plus that. While
  top-level statements are parsed again, the source between the position
  and where the first parse resumes (`resume_frontier`) is subtracted too:
  going back to a statement parsed again, or to put the first parse back,
  reads none of what lies between again, and charging it stopped valid
  files of a little over 32 KiB that start with `await(0);`. What is read
  again below the frontier is checked after each statement parsed again,
  at each move forward to the next one, at rewinds, and when the first
  parse resumes and the frontier is cleared, so the parse goes past the
  budget by at most one statement before it stops.
- Discarded error-recovery subtrees that unassign inner comments
  (`discard_comments` and `unassign_discarded_comments`, such as invalid
  `extends` / `implements` clauses, invalid `this` parameters, and invalid
  decorators) charge their byte span against `speculation_budget` via
  `Lexer::charge_speculation_budget`. That bounds nested error-recovery
  discards that would otherwise repeatedly unassign and re-walk inner
  bodies. Once `fatal_error`, `stack_exhausted`, or
  `speculation_budget_exhausted` is set, comment attachment and discard
  hooks return early so unwinding frames do not repeat comment work before
  `attach_comments_to_program` takes over.
- A parse that reaches either limit stops at the next token it reads.
  `parse_impl` stops one that reads no token after, as when the first
  parse of top-level statements is put back at its end, so
  `stack_exhausted` and `speculation_budget_exhausted` always come with
  `fatal_error`. The counts change only in
  rewinds and skips, and the lexer compares them with the budget at every
  rewind, so a parse pays nothing for them per token. Going past the budget
  stops the parse at the next token it reads, the same way the floor does,
  sticky across later rewinds, and
  `ParserReturn::speculation_budget_exhausted` reports it. A parse that
  reached the floor reports only that, so it can still be retried on a
  larger stack. The default, `0`, never stops.

Linear time:

- `ParserState::last_parenthesized` keeps the start of the
  `ParenthesizedExpression` built last and of the expression innermost in
  its parentheses. Each place that builds one records it, and closing a
  chain of parentheses reads the innermost start from there.
- `ParserState::cover_initialized_name` and `trailing_commas` are ordered
  maps, so parsing the arguments of `async(…)` again drops the entries
  inside them with `split_off`. Parsing top-level statements again as a
  module (`top_level_await.rs`) also takes, drops and checks the entries
  from a position on with `split_off` and `range`.
- `ModuleRecordBuilder::resolve_export_entries` looks local exports up in
  an index of the import entries by local name once there are more than 16
  of them and a local export to look up, keeping the first entry for each
  name as the search did.
- `ParserState::pure_walks` caches results keyed by `(address, in_primary)`.
  Entries with `in_primary == false` are recorded only when `primary ==
  Address::DUMMY` (so member accesses are allowed throughout); entries with
  `in_primary == true` are recorded at `primary` once reached (so the
  answer depends only on the subtree inside `primary`). That preserves
  upstream's primary-expression boundary while keeping nested
  `/*#__PURE__*/(`, `/*#__PURE__*/(...)!`, and `/*#__PURE__*/<T>` linear.
- `ParserState::no_inline_walks` keeps where each walk for a
  `/*#__NOINLINE__*/` comment before parentheses started and the target
  call start offset it found, so nested `/*#__NOINLINE__*/(` takes linear
  time.
- `TriviaBuilder` keeps a lazy three-level hierarchical bitset index
  (`CommentIndex`: `unassigned`, `assigned_ordinary`,
  `assigned_annotations` using inline `[u64; 2]`, heap words, 64-way
  `summary` words, and 64-way `summary_l2` words covering 262,144 comments
  per bit) that is only allocated once cumulative non-matching linear scans
  exceed `COMMENT_INDEX_WASTED_SCAN_BASE + 4 * comments.len()` (256 + 4C).
  Real-world files stay unindexed with linear total scan work, while
  adversarial nested statements, class bodies, and switch cases promote to
  hierarchical bitset queries that skip empty spans in constant time.
  `attach_list_element_comments`, `leading_comments_start`, and
  `unassign_comments_in` find range bounds via backward-gallop search
  (`rfind_comment_start`) for L1 locality on short spans and O(log N)
  worst-case bounds.
- Cover-grammar conversions in `js/grammar.rs` (`ArrayAssignmentTarget`,
  `ObjectAssignmentTarget`, `cover_expression_to_binding_pattern`, and
  `cover_expression_to_binding_element`) unassign only the direct gaps
  around replaced wrapper nodes (brackets, commas, `=`, `:`, `...`, and
  unwrapped parentheses) plus any comments provisionally attached by
  `attach_parenthesized_target_comments` inside the converted span (each
  unassigned at most once). Comment ownership inside unchanged default
  initializers, computed property keys, and kept targets is preserved, so
  nested destructuring defaults with commented bodies stay linear while
  matching upstream's comment attachment.
- `reparse_top_level_awaits` puts back the shorthand initializers of the
  first parse that lie outside the source it parsed again in one pass:
  both are in source order, and the stretches parsed again don't overlap.
- Neither cache can answer for the wrong node. `last_parenthesized` is
  keyed by where a `ParenthesizedExpression` starts, and only a parse of
  the same source can build another one there, which records its own.
  `pure_walks` is keyed by a node's address: the arena never frees or
  reuses a node, rewinds included, and no node on a walked path changes
  after its walk. The parser rewrites no node after building it; it only
  moves finished nodes under new parents, which leaves them as they were.

`lpm-security`'s `behavioral/syntax.rs` sets the floor from the stack its
thread has left, retries a source that runs out on a 64 MiB stack, and
reads one that runs out of that too without parsing it. It gives each
parse a speculation budget of twice the source's length, and at least
64 KiB, and reads a source that exceeds it without parsing it. Across
real-world JavaScript and TypeScript files (`lib.dom.d.ts`, `_tsc.js`,
`lib.es5.d.ts`, `lodash.js`, `react-dom-client.development.js`, `fs.d.ts`),
release parse times are within ~0.5–3% of the published 0.164.0 crate.

## Upgrading oxc

1. Copy the new `oxc_parser` release over this directory, without its
   `.cargo_vcs_info.json` and `Cargo.lock`, keeping `LICENSE`, this file
   and the patch.
2. `patch -p1 < lpm-stack-floor.patch`, and resolve any rejects by hand.
3. Regenerate the patch from a pristine copy of the release:
   `diff -ruN <pristine> . -x LICENSE -x LPM-PATCH.md -x lpm-stack-floor.patch
   -x .cargo_vcs_info.json -x Cargo.lock`, with `a/` and `b/` file headers.
4. Look for every place the parser moves to a new token, and for new
   recursion that reads no token, such as conversions between AST shapes
   after a parse, and give them floor checks like the ones above. Look for
   walks over nodes already built that run once per level of nesting, and
   for work that grows with what was parsed before it, not with the bytes
   read again, like the walks listed under "Why". Time nested and repeated
   shapes in a release build, doubling their size.
   `lpm-security`'s
   `parenthesized_lists_parsed_just_above_the_floor_become_parameters_or_expressions_without_overflowing`
   test parses each shape it lists to the deepest nesting that fits, and
   its `syntax.rs` timing tests cover the walks above. If the release
   changes how the parser speculates or takes checkpoints, measure again
   how much speculative work real code takes, against
   `PARSE_SPECULATION_PER_BYTE` in `lpm-security`'s `behavioral/syntax.rs`,
   and check that the sources its budget tests nest still speculate.
5. Bump every `oxc_*` dependency in the workspace to the same release:
   `lpm-cli`, `lpm-runner` and `lpm-security` pin them exactly, the crates
   share AST types, and the patch replaces `oxc_parser` for all of them.
   Dependabot proposes them together, in its `oxc` group. Then run
   `cargo test -p lpm-security`, whose deep-nesting tests cover the parser,
   the AST visitors and semantic analysis, and whose rule tests catch AST
   changes that still compile, such as a new variant for keys the rules
   match.

If oxc gains a depth or stack limit of its own, switch to it and drop this
directory and the `[patch.crates-io]` entry.
