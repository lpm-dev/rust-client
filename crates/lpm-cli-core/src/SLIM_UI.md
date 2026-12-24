# Slim UI conventions

The contract every non-interactive `lpm` command should follow. The
worked reference implementation is the install pipeline:
[`install_ui.rs`](../../lpm-cli-ui/src/install_ui.rs) + the call sites in
[`commands/install/mod.rs`](./commands/install/mod.rs).

Read this before rewriting human output for any command.

## When to use slim UI vs cliclack

| Command shape                                                                                                          | Use                                 |
| ---------------------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| Non-interactive: prints progress / status, never prompts (`install`, `audit`, `outdated`, `doctor list`, `publish`)    | **Slim UI** (this doc)              |
| Interactive: confirms an action, multi-selects, masked input (`login`, `approve-scripts`, `init`, `add` source picker) | **cliclack** via `crate::output::*` |

A command that does both (interactive intro + long progress phase)
should mix: cliclack for the prompt, slim UI for the progress.

## Stream contract

Every line written by the slim UI goes to **stderr** (`eprintln!`).
**Rationale:** stdout is reserved for `--json` envelopes and for output
piped to another tool (e.g. `lpm outdated | jq`). Mixing progress
chatter into stdout breaks both.

## Glyph + color palette

These are project-wide. Don't introduce new glyphs or color choices in
a single command — bring it up for design alignment first so the whole
CLI stays coherent.

| Glyph | Color  | Meaning                                                 | Helper               |
| ----- | ------ | ------------------------------------------------------- | -------------------- |
| `›`   | blue   | Phase line — animates as a spinner while the step runs, settles to `›` (see Spinner lifecycle) | `install_ui::phase` / `install_ui::spin` |
| `✓`   | green  | Success terminus or per-item verified                   | `install_ui::done`   |
| `✗`   | red    | Failure terminus                                        | `install_ui::failed` |
| `!`   | yellow | Advisory / warning (informational, never fails the cmd) | `install_ui::warn`   |
| `+`   | green  | Diff entry (added / changed)                            | `install_ui::plus`   |
| `-`   | red    | Diff entry (removed)                                    | `install_ui::minus`  |
| `●`   | green / dim | Status bullet: active/healthy/listening or inactive | `install_ui::bullet` |

Within message bodies:

| Element                                | Style                                      |
| -------------------------------------- | ------------------------------------------ |
| Section header                         | yellow + bold (`install_ui::section`)      |
| Subject / tool / acted-on target       | yellow (`install_ui::yellow`)              |
| Path / scope / identifier / key / flag | cyan (`install_ui::cyan`)                  |
| URL                                    | blue (`install_ui::url`)                   |
| Status value / terminus count          | green (`install_ui::status_ok` / `green`)  |
| Vulnerability / failure count when > 0 | red (`install_ui::red`)                    |
| Shell keyword                          | magenta (`install_ui::magenta`)            |
| Hints, suffix metadata, parentheticals | dimmed (`install_ui::dim`)                 |
| Plain text                             | unstyled                                   |

## Spinner lifecycle

A phase that represents in-progress work renders as an animated braille
spinner (blue) at the glyph position while the work runs, then **settles**:

- to `›` (blue) if it is an informational phase that persists in the
  transcript, or
- to `✓` / `✗` / `!` if it is the terminus that reports the outcome.

The same line is a spinner while busy and a static glyph once done —
matching the design captures (`⠦ Using Oxfmt 0.83.0` live → `› Using Oxfmt
0.83.0` settled).

**TTY-gated — this preserves the piping guarantee.** Animate only when
stderr is an interactive TTY with color enabled. When piped, redirected,
`NO_COLOR`, `--color=never`, non-TTY, or under `--json`: do **not** animate —
print the static `›`/`✓` line immediately, byte-identical to the
non-spinner output. The spinner uses carriage-return + clear-line on
**stderr only**; it never emits cursor / escape codes into a pipe and never
touches stdout. Instantaneous steps (<~100 ms, e.g. "Auto-detected Vitest")
may skip animation and print static immediately.

## Reusable helpers in `install_ui`

These transfer directly to other commands — use them, don't
reimplement:

- `phase(msg)` / `done(msg)` / `failed(msg)` / `warn(msg)` — the five
  line shapes.
- `plus(name, version, hint)` / `minus(name, version, hint)` — the diff entry shapes.
- `bold` / `dim` / `green` / `red` / `yellow` / `section` / `cyan` /
  `url` / `status_ok` / `bullet` / `magenta` — color helpers that honor
  `NO_COLOR` / `--color` via `lpm_common::color`.
- `format_duration(Duration)` — sub-second → `"Xms"`, else `"X.XXs"`.
- `packages_word(count)` — pluralization for "package(s)".
- `Table` — aligned columns for any list of rows. Each column is as wide
  as its widest cell measured in screen columns, so styled and plain
  cells line up and a long name widens its column instead of breaking the
  row. `print_stdout` / `print_stderr` fit a row to the terminal by moving
  its last cell to the next line. Use it instead of hard-coded widths such
  as `{:<24}`, which break on the first name longer than the guess.
- `detail_names(names)` — the names a warning is about, as one row: as
  many as fit on the line, then "and N more". Never join a list of
  unknown length into a warning.

Install-specific helpers (`format_audit_advisory`,
`short_registry_host`) live in `install_ui` for now but will move into
the install module once a second command graduates the slim-UI
treatment and the install pipeline isn't the only consumer.

## How to add a new command's UI

1. Add a sibling module `commands/<command>_ui.rs` (or inline a small
   section inside the command file if it only needs the five core
   line shapes).
2. **Don't** reimplement the glyphs / colors. Either:

- Call `install_ui::phase` / `done` / `failed` / `warn` / `plus` / `minus`
  directly, or
- Re-export them from your `<command>_ui` module with
  command-specific helpers layered on top.

3. Keep every existing `if !json_output { ... }` gate in place. The
   slim UI is the **interior** of those gates; never the gate itself.
4. After: rebuild `lpm-rs` and smoke-test the human output in a temp
   project. Confirm `--json` output is byte-identical to before.

## JSON mode contract

The slim UI never inspects `--json`. The caller is responsible for
`if json_output { /* envelope */ } else { /* slim UI */ }`. When a
command needs to attach a slim-UI signal to its JSON envelope (e.g.
install's `audit_summary` field), compute the data once and feed both
surfaces from it — never re-derive in two places.

## Common pitfalls — what NOT to do

- **Don't leave cliclack-style narrate-every-step chatter.** If the
  diff / done / advisory at the end already conveys the state, the
  per-step "Adding X to Y", "Resolved in Nms", "Linked in Nms" lines
  are noise. The slim-UI rewrite of install dropped 8 of those.
- **Spinners animate on a TTY, never leak into pipes.** In-progress phases
  spin (braille, blue) and settle to `›`/`✓` (see *Spinner lifecycle*).
  Don't reach for `cliclack::spinner()` — its box gutter is wrong here; use
  the `install_ui` spinner primitive, which degrades to a static line when
  stderr isn't an interactive TTY, so piped output is unchanged.
- **Don't print to stdout** — that stream is for `--json` and pipes.
- **Don't add per-item progress lines** ("Downloaded ms@2.1.3",
  "Linked react@18", "...") for items in a large set. Aggregate at
  the end with one terminus line. If the operation is genuinely slow
  (10s+) and silence is worse than chatter, surface a phase line for
  the bucket ("Installing 247 packages"), not per item.
- **Don't introduce a new color or glyph** without bringing it up for
  design alignment. Drifting palettes are how every CLI's UX
  eventually rots.
- **Don't pad text after coloring it.** `Painted` returns a `String`
  with its escape sequences inside, and `{:<8}` counts them, so the
  column comes out short and only colored terminals show it. Pad first
  and color the padded text, or pad a `TerminalFragment`, which pads by
  the columns it takes on screen. `styled_padding_guard` in the
  integration tests fails on a width applied to `Painted` output.
- **Let defaults recede.** In a list of settings, dim the rows that hold
  built-in defaults and highlight the values something set, so the
  rows a reader came for stand out.

## Reference implementation

Read the install pipeline as the worked example:

- [`install_ui.rs`](../../lpm-cli-ui/src/install_ui.rs) — the module + module-doc that
  spells out the design contract again at the source.
- [`commands/install/mod.rs`](./commands/install/mod.rs) — search for
  `install_ui::` to see every call site in context.

The progression of the install command's output across the rewrite —
which lines were dropped, which were renamed, which got color — is
the most informative thing to skim before writing a new command's UI.
