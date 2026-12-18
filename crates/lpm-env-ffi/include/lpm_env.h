#ifndef LPM_ENV_H
#define LPM_ENV_H
#include <stddef.h>
#include <stdint.h>

#define LPM_ENV_ABI_VERSION 2
#define LPM_ENV_INPUT_LIMIT (2 * 1024 * 1024)
#define LPM_ENV_OUTPUT_LIMIT (8 * 1024 * 1024)
#define LPM_ENV_SEAL_INPUT_LIMIT (64 * 1024)
#define LPM_ENV_BACKUP_FILE_LIMIT (64 * 1024 * 1024)
#define LPM_ENV_BACKUP_PASSPHRASE_LIMIT (4 * 1024)
#define LPM_ENV_BACKUP_RESTORE_PLAN_INPUT_LIMIT (8 * 1024 * 1024)
#define LPM_ENV_HISTORY_INPUT_LIMIT (4 * 1024 * 1024)
#define LPM_ENV_OVERRIDES_INPUT_LIMIT (16 * 1024 * 1024)

typedef struct LPMEnvSnapshot LPMEnvSnapshot;
typedef struct {
    uint32_t status;
    uint8_t *data;
    size_t length;
    LPMEnvSnapshot *snapshot;
} LPMEnvResult;

uint32_t lpm_env_abi_version(void);
/* Input and folder pointers must reference valid UTF-8 byte ranges during the call.
 * status: 0=resolved, 1=invalid schema/source, 2=invalid input, 3=panic, 4=output limit,
 * 5=refused (the LPM home and project files).
 * Every returned result must be released exactly once, including failures.
 * The result and snapshot cannot be used after release. */
/* Validate a flat schema without filesystem access. Authored imports require resolve. */
LPMEnvResult lpm_env_validate(const uint8_t *input, size_t input_length);
LPMEnvResult lpm_env_resolve(const uint8_t *input, size_t input_length,
                           const uint8_t *folder, size_t folder_length);
/* 0=unchanged, 1=changed, 2=null snapshot, 3=panic. Retains no new ownership. */
uint32_t lpm_env_verify(const LPMEnvSnapshot *snapshot);
/* Check stored values against a flat schema, such as the "effective" schema that
 * lpm_env_resolve returns, the way the runner evaluates them at runtime, without
 * project files or the process environment. Both ranges must be valid UTF-8 JSON.
 * Input: {"environments":{"<name>":{"<KEY>":"<value>"}}}.
 * Output per environment: readsDefaultEnvironment (it has no values of its own, so
 * "default"'s values were checked), problems [{key, code, format?, constraint?,
 * group?, mode?}], defaults {KEY: schema default that fills it}, and ignored keys the
 * runner never passes to a process. Output never contains stored values.
 * With overrides: {vaultId, marker?, record?, hasValues: bool}, an object whose
 * optional fields are left out, never null (the marker and
 * the personal overrides record as read in the same lock, standard base64: this
 * function takes stored values as JSON, as it takes environments, and decodes
 * the record once per call), each environment given is checked as a run on this
 * computer gets it: its own overrides applied over the values it selects, even
 * when it reads "default"'s. hasValues, which every check with overrides
 * states, is false when the project's values item is absent: overrides live
 * beside values, so after the marker's refusals none apply. A problem an
 * override caused has personalOverride: true (the key is left out otherwise),
 * and appliedOverrides lists the overrides that change the environment, the ones
 * a run's notice counts; it's left out when none do. Neither shows a value. An
 * environment that has overrides but no values must be given, empty, to be
 * checked.
 * At most 256 environments and 262144 work units are checked. Each environment
 * costs one unit per declaration, enum member, enum UTF-8 byte, group, group member,
 * selected stored value (including fallback values) and override, plus one.
 * Larger inputs fail before evaluation.
 * status: 0=checked, 1=invalid schema, names differing only in case where the host
 * ignores case, or overrides that can't be applied (code overrides.damaged,
 * overrides.unsupported or overrides.needs_resume), 2=invalid input (an invalid
 * overrides vaultId included), 3=panic, 4=work or output limit. */
LPMEnvResult lpm_env_check(const uint8_t *schema, size_t schema_length,
                         const uint8_t *input, size_t input_length);
/* Preview a proposed batch of edits to one canonical environment against a flat
 * schema without mutating stored values or persisting defaults.
 * Input: {
 *   "environment": "<canonical>",
 *   "environments": {"<name>": {"<KEY>": "<value>"}},
 *   "edits": [{"key": "<KEY>", "op": "set"|"remove", "value"?: "<value>"}],
 *   "brokeredKeys"?: ["<KEY>"],
 *   "defaultBrokeredKeys"?: ["<KEY>"],
 *   "stage"?: "development"|"build"|"runtime"|"ci"|"test",
 *   "service"?: "<name>"
 * }
 * Output: {abiVersion, environment, readsDefaultEnvironmentBefore,
 * readsDefaultEnvironmentAfter, fallbackDroppedKeys, blocking: [Problem],
 * unrelated: [Problem], ignored: [KEY], shadowedBrokered: [KEY]}.
 * Output never contains stored or submitted values.
 * status: 0=previewed, 1=invalid schema or ambiguous casing, 2=invalid input,
 * 3=panic, 4=work or output limit. */
LPMEnvResult lpm_env_preview_write(const uint8_t *schema, size_t schema_length,
                                   const uint8_t *input, size_t input_length);
/* Characters in values that are hard to see or change how text reads, flagged
 * exactly as the CLI flags them; no schema is needed. A value is never changed
 * unless lpm_env_fix_characters is called for it. Kinds: "leading_whitespace",
 * "trailing_whitespace", "invisible", "direction", "space", "line_break",
 * "control". Positions count characters (Unicode scalar values) from 1. */
/* Input: {"environments":{"<name>":{"<KEY>":"<value>"}}}, at most
 * LPM_ENV_INPUT_LIMIT bytes. Output: {abiVersion, environments: {name: {KEY:
 * {characters: [{kind, codePoint ("U+200B") | null, escape ("\u{200b}", "\t")
 * | null, name, group: null | "tags" | "variation_selectors" | "unassigned",
 * count, runs: [{position, count}]}], more, removable, trimmable}}}}: every
 * environment given, with only its flagged values. A group stands for
 * characters that can spell out hidden text, so they aren't told apart; its
 * codePoint and escape are null. At most 8 characters are listed per value,
 * more counts the others, and at most 8 runs per character, count counting
 * all. removable: lpm_env_fix_characters with fix 1 changes the value;
 * trimmable: with fix 2. Output never contains values.
 * status: 0=checked, 2=invalid input, 3=panic, 4=output limit. */
LPMEnvResult lpm_env_check_characters(const uint8_t *input, size_t input_length);
/* One UTF-8 value with each flagged character written as its escape, for
 * showing someone who sees the value: {abiVersion, text, marks: [[start,
 * length]]}, each mark an escape's place in text in UTF-16 code units. The
 * pointer may be null only when the length is 0; at most LPM_ENV_INPUT_LIMIT.
 * status: 0=shown, 2=invalid input, 3=panic, 4=output limit. */
LPMEnvResult lpm_env_show_characters(const uint8_t *value, size_t value_length);
/* One UTF-8 value fixed as a person chose, output as UTF-8 (not JSON).
 * fix 1 removes each flagged character other than whitespace at an end, makes
 * a space other than U+0020 or a tab a plain space, a line break other than
 * \n a \n, and drops the carriage return of each \r\n. fix 2 removes the
 * whitespace flagged at either end, keeping a multiline value's single final
 * line break. The pointer may be null only when the length is 0; at most
 * LPM_ENV_INPUT_LIMIT. status: 0=fixed, 2=invalid input, 3=panic. */
LPMEnvResult lpm_env_fix_characters(const uint8_t *value, size_t value_length, uint32_t fix);
/* Encrypt plaintext as a libsodium sealed box (crypto_box_seal) to a 32-byte
 * Curve25519 public key, the form GitHub requires for an Actions secret. Output:
 * the ephemeral public key then the box, plaintext_length + 48 bytes. plaintext
 * may be null only when plaintext_length is 0; at most LPM_ENV_SEAL_INPUT_LIMIT.
 * A low-order key, which libsodium refuses to open a box for, is invalid input.
 * status: 0=sealed, 2=invalid input, 3=failure or panic. */
LPMEnvResult lpm_env_seal_box(const uint8_t *public_key, size_t public_key_length,
                            const uint8_t *plaintext, size_t plaintext_length);
/* The LPM home and project files, kept as the CLI keeps them. Every path is an
 * absolute UTF-8 path of at most 32 KiB.
 * Status 5 refuses with {code, message} and, for a secret file, path and, where
 * git tracks it, untrack: the commands that untrack it, each quoted in backticks. */
/* Where the LPM home at `home` is once links are followed, whether it is the
 * default home (`.lpm` in `user_home`), and the suffix the CLI appends to its
 * credential-store service names there: {identity, isDefault, scope}, scope null
 * for the default home, else 16 hex digits, used as "<service>:<scope>". identity
 * is canonical as far as the path exists, with the rest appended.
 * status: 0=described, 2=invalid input, 3=panic. */
LPMEnvResult lpm_env_describe_home(const uint8_t *home, size_t home_length,
                                 const uint8_t *user_home, size_t user_home_length);
/* Create the LPM home owner-only where it is missing and keep it out of git with
 * a .gitignore that ignores everything, as the CLI does before it writes login or
 * env state there. Output {exposed}: null, or {reason, atRepositoryRoot} where a
 * git repository around the home could commit what it holds, so nothing secret
 * may be written there; only another home keeps a repository's root out.
 * status: 0=prepared, 2=invalid input, 3=panic, 5=could not create the home. */
LPMEnvResult lpm_env_prepare_home(const uint8_t *home, size_t home_length);
/* The project the CLI's env commands act on for `folder`: the nearest directory at
 * or above it with a package.json or lpm.json, stopping before `user_home`, else
 * `folder`. Output {root, isProject, stateIsHome}; stateIsHome means the project's
 * .lpm is an LPM home, where project state must not be kept: the one at `home`, or
 * the default one in `user_home` while no project lives there.
 * status: 0=found, 2=invalid input, 3=panic. */
LPMEnvResult lpm_env_project_root(const uint8_t *folder, size_t folder_length,
                                const uint8_t *user_home, size_t user_home_length,
                                const uint8_t *home, size_t home_length);
/* Open the .lpm of the open project directory `project`, at `display`, as the CLI
 * does: created owner-only where missing, never through a link, kept from group
 * and other access and from inherited macOS access lists where the user owns it,
 * and with a .gitignore that ignores everything. A project whose .lpm would be the
 * LPM home at `home` is refused. On success *state receives a new descriptor for
 * .lpm that the caller closes. status: 0=opened, 2=invalid input, 3=panic,
 * 5=refused: code env.project_state_is_home, env.project_state_link (.lpm is a
 * link or not a directory), or env.project_state. */
LPMEnvResult lpm_env_open_project_state(int32_t project, const uint8_t *display,
                                      size_t display_length, const uint8_t *home,
                                      size_t home_length, int32_t *state);
/* Ready `path` for a file of secrets that the caller then writes, as `lpm env
 * export` readies one for the project at `project`: git is made to ignore it, by a
 * rule in the .gitignore of the project or of the repository that holds it, and a
 * file git tracks is refused, as is one git can't be run for where a repository
 * holds it. Runs git. Output {ignore: {kind, files}, warnings}, kind one of
 * outsideProject, alreadyIgnored, added, noRepository, unverified (git can't run
 * and no repository holds it), failed. status: 0=ready, 2=invalid input,
 * 3=panic, 5=refused: code env.secret_tracked, env.secret_unverified,
 * env.secret_ignore, or env.secret_write. */
LPMEnvResult lpm_env_prepare_secret_file(const uint8_t *project, size_t project_length,
                                       const uint8_t *path, size_t path_length);
/* Backup files: env projects in one file protected by a passphrase, in the
 * lpm-env-backup format the CLI shares. Passphrases are UTF-8 of at most
 * LPM_ENV_BACKUP_PASSPHRASE_LIMIT bytes, used in Unicode NFC (at most 1 KiB) and
 * otherwise exactly as typed. A file is at most LPM_ENV_BACKUP_FILE_LIMIT bytes.
 * Sealing and opening derive a key with Argon2id over 256 MiB of memory, one
 * derivation at a time, so call them off the main thread.
 * Status 5 refuses with {code} and, where noted, more fields:
 *   backup.passphrase_empty, backup.passphrase_not_utf8, backup.passphrase_too_long;
 *   backup.passphrase_weak {guessesLog10};
 *   backup.too_large; backup.not_a_backup; backup.newer_format {formatVersion};
 *   backup.damaged; backup.wrong_passphrase (or the file was changed);
 *   backup.invalid_contents {reason, offset?}, never quoting the contents; offset
 *   is the payload byte where the problem was found.
 * Status 3 is a panic, backup.random_failed, or backup.out_of_memory.
 * A pointer may be null only when its length is 0; a length over its limit is
 * refused before the pointer is read. Every output buffer is zeroed when released,
 * and the engine zeroes all memory it frees.
 * The format records no platform logins; sync keys travel only through
 * lpm_env_backup_open_split's records. */
/* zxcvbn's estimate for a passphrase, of at most its first 100 characters:
 * {acceptable, guessesLog10, minimumGuessesLog10}; acceptable means a backup can be
 * sealed with it. The first call loads zxcvbn's dictionaries; an estimate can then
 * take a quarter of a second for symbol-heavy text, so run it off the main thread
 * and keep only the latest. Only the first 100 characters, once normalized, count.
 * status: 0=checked, 2=invalid input, 3=panic, 5=refused. */
LPMEnvResult lpm_env_backup_check_passphrase(const uint8_t *passphrase, size_t length);
/* Six words drawn uniformly from the EFF large wordlist, separated by spaces, as
 * UTF-8 bytes (not JSON); always acceptable. status: 0=generated, 3=failure. */
LPMEnvResult lpm_env_backup_generate_passphrase(void);
/* Check a payload (described in lpm-env-backup's payload module) and the
 * passphrase's strength, then encrypt the payload into a backup file, the output.
 * status: 0=sealed, 2=invalid input, 3=failure, 5=refused. */
LPMEnvResult lpm_env_backup_seal(const uint8_t *payload, size_t payload_length,
                               const uint8_t *passphrase, size_t passphrase_length);
/* Read a file's header without the passphrase: {formatVersion}.
 * status: 0=a backup this engine reads, 2=invalid input, 3=panic, 5=refused. */
LPMEnvResult lpm_env_backup_inspect(const uint8_t *file, size_t length);
/* Decrypt a backup file and check its payload. The output is the whole decrypted
 * plaintext, so the payload isn't copied: on success *payload_offset and
 * *payload_length say where the payload is in it. The file's header is checked
 * before the key is derived, and strength isn't checked again.
 * status: 0=opened, 2=invalid input, 3=failure, 5=refused. */
LPMEnvResult lpm_env_backup_open(const uint8_t *file, size_t file_length,
                               const uint8_t *passphrase, size_t passphrase_length,
                               size_t *payload_offset, size_t *payload_length);
/* Open as lpm_env_backup_open does, and take the payload's keys out of it, so
 * keys never reach a JSON parser as text: *payload_offset and *payload_length say
 * where the payload, without its keys member, is in the output, and *keys_offset
 * and *keys_length where the keys' records are, right after it. Records follow
 * one another, each a kind byte, then:
 *   1 personal root key: account digest (32 bytes), key as 64 lowercase hex digits;
 *   2 live sharing key, 3 pending sharing key: account digest (32 bytes), key as
 *     44 standard base64 digits;
 *   4 legacy wrapping key: key as 64 lowercase hex digits;
 *   5 key floor: name digest (32 bytes), version as a big-endian uint32;
 *   6 broker credential (format v2, up to 1024 entries): vault_id length
 *     (big-endian uint16), vault_id bytes, binding_id length (big-endian
 *     uint16), binding_id bytes, credential length (big-endian uint32),
 *     canonical standard base64 credential bytes.
 * Keys and floors are written as their stores keep them; an account digest's hex
 * is its store account (sharing keys under "__x25519_private_key__." and its
 * ".pending" form), and a floor's is its file name after
 * ".env-project-key-floor-". With no keys, *keys_length is 0.
 * status: 0=opened, 2=invalid input, 3=failure, 5=refused. */
LPMEnvResult lpm_env_backup_open_split(const uint8_t *file, size_t file_length,
                                     const uint8_t *passphrase, size_t passphrase_length,
                                     size_t *payload_offset, size_t *payload_length,
                                     size_t *keys_offset, size_t *keys_length);
/* Validate a backup restore against local project protection/conversion states
 * on this Mac and return the mandatory four-stage restore order. Stage 1
 * (`protectionAndMarker`) writes the active `protected` marker first and then
 * the protection record directly (never staged or replaced via
 * `marker.restore`).
 * Input {backupProjects: [{vaultId, hasRawValues, rawKeys?: {env: [KEY]},
 * hasBrokerItems, hasProtection, backupGeneration?}], localProjects:
 * [{vaultId, exists, isProtected, isConverted, convertedKeys?: {env: [KEY]},
 * stateUnknown, localGeneration?}]}, at most LPM_ENV_BACKUP_RESTORE_PLAN_INPUT_LIMIT
 * bytes (at most 10000 projects per list and 100000 total keys). Every backup
 * project must have an explicit localProjects entry (pass exists: false when
 * absent from this Mac) or planning fails closed with backup.unknown_local_state;
 * each protected side requires a non-zero generation (backupGeneration when
 * hasProtection is true, localGeneration when exists and locally protected),
 * and writeGenerations[vaultId] returns max(local, backup) + 1.
 * Output {stages: ["protectionAndMarker", "stageDisabledBrokerItems",
 * "writeValues", "activateBrokerItems"], projects: [vaultId], writeGenerations:
 * {vaultId: generation}}. Status 2 refuses malformed JSON, missing required
 * fields, or invalid vault/env/key/generation values without echoing input.
 * Status 5 refuses with backup.too_large, backup.too_many_projects,
 * backup.duplicate_project {vaultId}, backup.inconsistent_project {vaultId},
 * backup.unknown_local_state {vaultId}, backup.protected_project_downgrade
 * {vaultId}, or backup.converted_project_raw_values {vaultId}.
 * status: 0=planned, 2=invalid input, 3=panic, 5=refused. */
LPMEnvResult lpm_env_backup_plan_restore(const uint8_t *input, size_t length);
/* Companion storage: records kept next to an env project's values item in the
 * shared credential store, with a feature marker, decided exactly as the CLI
 * decides them. Nothing here reads or writes a store. Each function takes one
 * UTF-8 JSON request of at most LPM_ENV_INPUT_LIMIT bytes; stored bytes travel
 * as standard base64 strings, and account names as text. Status 2 is invalid
 * input {code}: companion.invalid_input, or as noted. Status 3 is a panic.
 * Status 5 refuses with {code: "companion.refused", message}. */
/* Describe account names. Input {names: [name]}. Output {accounts: [one per name:
 * null outside the companion namespace; {valid: false} for a name in it spelled
 * any other way than its one spelling; else {valid: true, role: "marker" |
 * "record" | "staged", vaultId, kind, part, access: "open" | "followsValues"},
 * kind and part null where they don't apply]}. status: 0=described. */
LPMEnvResult lpm_env_companion_accounts(const uint8_t *input, size_t input_length);
/* Spell account names. Input {accounts: [{role, vaultId, kind?, part?}]}, a
 * marker without kind or part, a record or staged record with a kind. Output
 * {names: [name]}, in order. status: 0=spelled, 2=companion.invalid_account. */
LPMEnvResult lpm_env_companion_account_names(const uint8_t *input, size_t input_length);
/* What one project's state allows, from what the caller saw of it in one lock
 * scope. Input {vaultId, marker: bytes | null (absent), inventory?: [names] from a
 * names-only listing in the same scope (other projects' names are ignored),
 * overrides?: {bytes: bytes | null} when the overrides record was read, found or
 * not, protection?: {bytes: bytes | null} when the protection record was read,
 * found or not, brokered?: {bytes: bytes | null} when the brokered mirror record
 * was read, found or not, accessDamage?: why access was found damaged,
 * unfinished?: why a resume found the interrupted step can never be finished,
 * hasValues?: whether the values item exists, which a caller that reads neither
 * overrides nor protection may leave out, as unknown}. Output {marker: "absent" |
 * "invalid" | "valid", state, restorePhase, needsResume, level: "ignore" |
 * "readOnly" | "refuse" (null unless valid), unsupported: {feature, version,
 * level} | null, features: [{name, version, ifUnsupported, kinds, state,
 * supported}], damage: [{code: "invalidMarker" | "missingRecord" |
 * "invalidRecord" | "unlistedRecord" | "access" | "unfinishedChange", kind?,
 * reason?, repair:
 * {action: "discardProject" | "removeFeature" | "removeUnlisted", feature?} |
 * null}], repairs: [{action, feature?}], allows: {readExcludingOverrides,
 * readApplyingOverrides, write}, readsOverrides, readsProtection, readsBrokered}.
 * readsOverrides says whether the client reads the overrides record, with the
 * values' approval, and assesses again with it: only when the record's contents
 * decide part of the assessment, inventory shows the record, hasValues is true,
 * and neither accessDamage nor unfinished is given. readsProtection says the same
 * for the protection record (which follows values), only when protected is active
 * at a supported schema version. readsBrokered says the same for the brokered
 * mirror record (open access), when protected is active at a supported schema
 * version and inventory shows the brokered record. A record given otherwise is
 * ignored, so its contents never count.
 * repairs lists what sets every damage right, each once in the order found: a
 * discardProject alone when any damage needs one, none for damaged access.
 * allows applies the operation matrix to the marker and to every damage listed,
 * so damage only a listing finds counts when inventory is given. Maintenance is
 * always allowed; with needsResume nothing else is until a resume plan has run.
 * An overrides feature of a version this engine doesn't support is never judged
 * as damage. Reasons never quote record contents. historyDamage?: [{kind,
 * reason}] passes on the damage lpm_env_history_check found, so history damage
 * is judged, and repaired, as the CLI judges it. status: 0=assessed. */
LPMEnvResult lpm_env_companion_assess(const uint8_t *input, size_t input_length);
/* Plan a lifecycle operation as transactions to commit in order, each
 * atomically. Input {action, vaultId, marker: bytes | null, inventory: [names]
 * from a names-only listing in the same lock scope, ownOperations?, feature?}:
 *   resume: finish an interrupted step of a valid marker;
 *   delete: the project's records, with ownOperations (at most 31) of the
 *     caller's own, its values item and metadata, committed in the first
 *     transaction;
 *   discard: every record, keeping the values;
 *   removeFeature: one feature of a valid marker and the records only it lists;
 *   removeUnlisted: the records a valid marker doesn't list;
 *   historyOff: turn local history off, deleting its key (unless another
 *     feature lists it), head and every part, and leaving "history-off" in the
 *     marker, which is created when needed; works when history is damaged or
 *     newer than this engine, but not on an invalid marker;
 *   historyOn: remove "history-off" from a valid marker, deleting the marker
 *     when nothing else is left.
 * Output {transactions: [{deletes: [name], moves: [{staged, live}],
 * writesMarker: bytes | null, deletesMarker}], result: the marker left, bytes |
 * null, notice: {kind: "deletion" | "discard" | "restoreUndone" | "restore" |
 * "featureRemoval", features} | null (resume only)}. A move writes the staged
 * record's bytes to live and deletes staged, once lpm_env_companion_check_move
 * admits them. Each transaction holds at most 32 operations and, with records
 * of at most 100 KiB, 1 MiB of writes. A refused resume can never be finished.
 * status: 0=planned, 5=refused. */
LPMEnvResult lpm_env_companion_plan(const uint8_t *input, size_t input_length);
/* Check the staged record a move activates, just after reading it. Input
 * {staged: a staged record's name, length: its byte count | null (missing)}.
 * Output {unfinishable: why the move, and so the step that makes it, can never
 * be finished | null}. status: 0=checked. */
LPMEnvResult lpm_env_companion_check_move(const uint8_t *input, size_t input_length);
/* Check one transaction before committing it, and again when its committed
 * journal is replayed: both apply the same rules, so a journal a commit accepts
 * always replays. Input {changes: [{account, bytes: bytes | null (a deletion)}],
 * markers: {vaultId: bytes | null}, names?: [names]}. Only a marker's bytes are
 * read, so other writes may send "". markers holds each touched project's marker
 * as the store holds it now; a project whose changes only delete records needs
 * none. names, a names-only listing, is needed when a transaction changes a
 * marker the store still holds, which must leave no record that marker listed
 * without a feature. Accounts outside the companion namespace are skipped.
 * status: 0=passes, 2=companion.missing_marker or companion.missing_names,
 * 5=refused. */
LPMEnvResult lpm_env_companion_check_transaction(const uint8_t *input, size_t input_length);
/* Level-3 brokered credential engine helpers. Each function takes one UTF-8 JSON
 * document of at most LPM_ENV_INPUT_LIMIT bytes; stored records travel as
 * standard base64 strings. Nothing here reads or writes a store. Common status
 * codes: 0=ok, 2=invalid input ({abiVersion, code: "brokered.invalid_input" |
 * "brokered.invalid_account"}), 3=engine panic ("env.engine_panic"), 4=output
 * budget exceeded ("env.output_budget"), 5=refused ({abiVersion, code:
 * "brokered.<reason>", message}).
 *
 * Spell and parse broker-group Keychain accounts (bindings:<b64url>,
 * credentials:<b64url>, protection:<b64url>, session-log).
 * Input {spell?: [{role: "bindings" | "credentials" | "protection" |
 * "sessionLog", vaultId?}], parse?: [name]}.
 * Output {abiVersion, spelled: [name], parsed: [{role, vaultId?} | null]}. */
LPMEnvResult lpm_env_brokered_accounts(const uint8_t *input, size_t input_length);
/* Validate ProjectBindingsRecord bytes (PostgreSQL and HTTP binding kinds),
 * derive canonical shared brokered mirror bytes, and optionally verify an
 * existing mirror and all values-item invariants.
 * Input {vaultId, bindings: bytes, existingMirror?: bytes, checkInvariants?:
 * {valuesItemExists: bool, rawKeys?: {env: [key]}, overrideKeys?: {env: [key]},
 * protection?: bytes, hasCloudSync?: bool}}.
 * Output {abiVersion, hasExposedBindings: bool, invariantsChecked: bool,
 * mirror: bytes}.
 * Refusal codes: "brokered.invalid_bindings", "brokered.mirror_mismatch",
 * "brokered.invalid_protection", "brokered.invalid_mirror",
 * "brokered.values_item_missing", "brokered.raw_value_shadows_brokered_key",
 * "brokered.override_shadows_brokered_key",
 * "brokered.brokered_key_in_public_list", "brokered.invalid_brokered_key_name",
 * "brokered.cloud_sync_incompatible_with_brokered". */
LPMEnvResult lpm_env_brokered_validate_bindings(const uint8_t *input, size_t input_length);
/* Validate ProjectCredentialsRecord bytes against ProjectBindingsRecord bytes
 * (schema, project parity, missing/orphan bindings, HTTP control-char,
 * whitespace, and admin-class key policy).
 * Framed ("LPMF", version 1, same wire format as local history) so secret
 * credential bytes never enter JSON or base64 in the caller:
 *   Field 0 JSON: {vaultId, bindings: blobIndex, credentials: blobIndex}.
 *   Blobs: raw ProjectBindingsRecord UTF-8 JSON bytes and canonical unescaped
 *   ProjectCredentialsRecord UTF-8 JSON bytes (no `\` escapes).
 * Output on status 0 is an "LPMF" frame with field 0 {abiVersion,
 * credentialCount}; errors return UTF-8 JSON {abiVersion, code, message?}.
 * Refusal codes: "brokered.invalid_bindings", "brokered.invalid_credentials". */
LPMEnvResult lpm_env_brokered_validate_credentials(const uint8_t *input, size_t input_length);
/* Validate and canonically encode a ProjectCredentialsRecord from raw secret
 * blobs so Rust remains the single authoritative serializer (no `\` escapes).
 * Framed ("LPMF", version 1):
 *   Field 0 JSON: {vaultId, generation, bindings: blobIndex,
 *     entries: [{bindingId, secret: blobIndex}]}.
 *   Blobs: raw ProjectBindingsRecord bytes and each entry's raw secret bytes.
 * Output on status 0 is an "LPMF" frame with field 0 {abiVersion,
 * credentials: 1, credentialCount} and blob 1 holding canonical unescaped
 * ProjectCredentialsRecord UTF-8 JSON bytes (wiped when lpm_env_release frees
 * the result). Refusal codes: "brokered.invalid_bindings",
 * "brokered.invalid_credentials". */
LPMEnvResult lpm_env_brokered_encode_credentials(const uint8_t *input, size_t input_length);
/* Plan crash-safe marker and brokered mirror transactions for enabling/updating
 * or disabling Level-3 brokered credentials on one project.
 * Input {action: "enable" | "disable", vaultId, marker: bytes, mirror?: bytes
 * (required for enable, forbidden for disable), inventory?: [name] (disable
 * only; malformed companion-namespace names fail with status 2)}.
 * Output {abiVersion, transactions: [{writes: [{account, bytes}], deletes:
 * [account]}]}.
 * Refusal codes: "brokered.invalid_marker", "brokered.invalid_mirror",
 * "brokered.plan_refused". */
LPMEnvResult lpm_env_brokered_plan(const uint8_t *input, size_t input_length);
/* Local history: an encrypted record, on this Mac, of how a project's values
 * changed, decided exactly as the CLI decides it. Nothing here reads or writes
 * a store. Every function takes one frame of at most LPM_ENV_HISTORY_INPUT_LIMIT
 * bytes and returns one:
 *   "LPMF", version 1 (one byte), a big-endian uint32 field count, then each
 *   field as a big-endian uint32 length and its bytes.
 * Field 0 is UTF-8 JSON with everything that isn't secret; the other fields are
 * blobs that JSON names by index (the first blob is 1), at most 64 in an input;
 * an output carries as many as it needs. Values, values payloads
 * and the key record only ever travel as blobs. A values payload is the stored
 * {"environments":{name:{KEY:VALUE}}}. Outputs list records to write as
 * writes: [{account, blob}]; with journal true they commit as one journal
 * transaction, otherwise each is a verified replacement in order (a rollover's
 * head before its part). Status 2 is {code: "history.invalid_input"}, 3 a panic,
 * 5 a refusal {code: "history.<reason>", message?}. Every output is wiped when
 * released.
 *
 * Most functions read history: {vaultId, head, key, values?, parts: [{part,
 * blob?}]}, every part the head lists, blob omitted when its account is absent.
 * With partial: true, parts lists only the parts read so far, newest first as
 * they were asked for, and a part the call reaches that parts doesn't list
 * answers {needsParts: [part]} instead: read it, add it, and call again. A
 * reveal or rollback near the newest change then reads only the parts it needs.
 *
 * Plan recording a change. Input {vaultId, change: {id (32 hex), time (ms),
 * action, detail?: {fileName?, pasted?, remote?: "personal" | {org},
 * remoteVersion?, platform?, related?: {id, side, time}}, renames?:
 * [{environment: {from, to}} | {key: {environment, from, to}}]}, before, after
 * (payload blobs), and create: {marker?, approval: "automatic" | "protected" |
 * "fileStore", ringLimit} when no history exists, or append: {marker, head,
 * key, tail?, previous?, growth: "unasked" | "allowed" | "refused"}}, with the
 * marker read in the same lock. Output {result:
 * "noKeyChanges" | "unchanged" | "alreadyRecorded" | "needsPrevious" (read
 * part, pass it as previous, call again) | "needsGrowthAdmission" (ask
 * lpm_env_history_admission with this vaultId and head, call again; asked when
 * a ring below its limit would grow, at a rollover of a ring shrunk below a
 * full one, and at every 64th entry of a sliding ring) | "write" |
 * "notRecorded" (reason: "damaged" | "needsMaintenance" | "tooManyValues" |
 * "random", or what the marker says when it doesn't allow the step: "off" |
 * "newerVersion" | "removing" | "exists" (creating) | "noHistory" (appending)),
 * writes, journal, entry, gap, valuesKept, shape?: "steady" | "slid"
 * | "rollover" | "recovered"}. When admission's trims include this project's
 * own ring, read its head and tail again before calling again. */
LPMEnvResult lpm_env_history_record(const uint8_t *input, size_t input_length);
/* The timeline, newest first, names and kinds only. Input: reading fields,
 * values (for the live gap), filter?: {environment?, exactKey?, keyContains?,
 * source?: "app" | "cli" | "import" | "restore" | "pull" | "rollback" |
 * "outside", limit?}. environment and exactKey name them as they are now (or as
 * a deleted environment was named), and follow them back through renames.
 * Output {rows: [entry | {unreadable: true, part, after, before}], liveGap,
 * readable, counts: {group: n}, oldest, damagedTail, unreadableParts,
 * environments: [{name, deletedAt}], keyGeneration}. environments lists current
 * and deleted environments, never a name an environment had before a rename. */
LPMEnvResult lpm_env_history_timeline(const uint8_t *input, size_t input_length);
/* Entries with their values. Input: reading fields, ids: [32 hex]. Output
 * {entries: [entry with values: [[{before: blob | null, after: blob | null}]],
 * one list per environment, in its keys' order]}. */
LPMEnvResult lpm_env_history_reveal(const uint8_t *input, size_t input_length);
/* Plan a rollback, or apply one. Input: reading fields with values, rollback:
 * {kind: "environment" (environment, entry, side) | "key" (environment, key,
 * entry: back to its value before it) | "undo" (entry, environment?: only that
 * environment), environmentNamed?:
 * "now" | "atPoint" (the default for an environment rollback; "now" for a
 * key)}, and to apply, apply: {fingerprint, skipped?: [[environment, row]],
 * keepEmpty?: [environment]}. A plan's output {plan: {kind, point, generation,
 * fingerprint, environments: [{current, target, recreates, offersDeletion,
 * renames, unnamedKeys: reason | null (keys it had then that an oversized
 * change hid), rows: [{key, change: "changed" | "added" | "removed" |
 * "unknown", changes, reason?, current: blob?, target: blob?, gaps, pulled?,
 * changedAgain?, linked: [key]}]}]}}. linked rows are one renamed key's: they
 * apply together, and skipping one skips the others. A rollback that would
 * give an environment a name another holds now refuses with
 * history.name_taken. Apply plans again and refuses with
 * history.changed_since_review unless the fingerprint and the values match;
 * output {writes: [{name, renamedFrom, values: [{key, value: blob}] | null
 * (delete)}]}. Apply the writes as one values write: remove every renamedFrom
 * and every deleted name first, then store each write's values. */
LPMEnvResult lpm_env_history_rollback(const uint8_t *input, size_t input_length);
/* Review removing one value, then start it. Input: reading fields with values,
 * and chosen: {entry, environment, key, side}, or start: {review (as returned),
 * selection: [place index], approval, fingerprint (the review's)}; a review
 * that isn't the one returned refuses with history.changed_since_review. Review output {review: {value,
 * generation, keyId (the history's key, so a review never applies to a
 * history turned off and on since), places: [{environment, key, renamedFrom, group: "thisKey" |
 * "otherKey", current, occurrences, digests, renamedEnvironments}],
 * defaultSelection, fingerprint}}. A place is current, and can't be checked, when any name
 * it had holds the value now. Start output
 * {journal: true, writes}; then finish with lpm_env_history_maintenance. */
LPMEnvResult lpm_env_history_removal(const uint8_t *input, size_t input_length);
/* Key upkeep. Input: reading fields and step: "check" (approval: the values
 * item's claimed access) -> {needsFinishing, parts, key: "nothing" | "rotate" |
 * "lower", writes}; "start" (approval) -> {journal: true, writes}; "rotatePart"
 * (part, with its blob in parts) -> {writes}; "finish" (every part, as stored
 * after its rotatePart) -> {journal: true, writes}, refused with
 * history.part_not_rotated while a readable part is still under the old key.
 * Every history operation finishes a running rotation first. */
LPMEnvResult lpm_env_history_maintenance(const uint8_t *input, size_t input_length);
/* What the marker says and what's damaged beyond a listing. Input {vaultId,
 * marker?, head?, key?, parts?}. Output {history: "default" | "on" | "off" |
 * "removing" | "unsupported" | "both", version, tailPart, needsParts: [part] |
 * null, damage: [{kind, reason, description}] | null}. With needsParts, read
 * those parts (the tail and the part before it), list each in parts, with its
 * blob or without one when absent, and call again. Pass damage to
 * lpm_env_companion_assess as historyDamage. */
LPMEnvResult lpm_env_history_check(const uint8_t *input, size_t input_length);
/* Admission from a names-only listing. Input {names, operation: "creation" |
 * "growth" | "trim", trimmable?: [vaultId], maxTrims?, vaultId?, head?: blob}.
 * For growth, vaultId and head name the growing ring. Output {existing, trims:
 * [{vaultId, count, floor}], afterTrims, creation: "full" | "reduced" | "refused",
 * ringLimit, growth, regrow}. growth says whether that ring may add a part: a
 * ring below its limit while the service stays within its target, a ring
 * shrunk below a full one once it's back below 3,584 records. */
LPMEnvResult lpm_env_history_admission(const uint8_t *input, size_t input_length);
/* One ring's upkeep. Input {vaultId, head, action: "trim" (floor, tail?: {key,
 * part?}) | "raiseLimit" (existing) | "orphans" (inventory)}. Output {writes,
 * delete}: a trim writes the head first, then deletes the part. A trim never
 * leaves fewer parts than floor, the one admission gave. A trim to one part
 * deletes the part an interrupted rollover recovers from, so it first answers
 * {needsTail: true}: read the key and the tail (part omitted when absent) and
 * call again. It trims nothing while the tail isn't the head's. */
LPMEnvResult lpm_env_history_ring(const uint8_t *input, size_t input_length);
/* Personal overrides: values one Mac sets or unsets on top of a project's team
 * values, per environment, read and planned exactly as the CLI reads and plans
 * them. Nothing here reads or writes a store. Each function takes one frame of at
 * most LPM_ENV_OVERRIDES_INPUT_LIMIT bytes and returns one, as local history's
 * do; values only ever travel as blobs. marker and record name the blobs of the
 * project's feature marker and its overrides record
 * (__vault_companion_v1__:overrides:<b64url(vault id)>), read in the caller's
 * lock; leave each out when its account is absent. An optional field is left
 * out, never null, and every shape is an object with named fields; any other
 * input is invalid. An input carries at most
 * 1026 blobs, the marker, the record and one value per edit; an output as many
 * as it needs. Status 2 is {code: "overrides.invalid_input"}, 3 a panic, 5 a
 * refusal {code: "overrides.<reason>", message, ...details}: details name what
 * it's about, never a value. Every output is wiped when released.
 *
 * Every environment's overrides. Input {vaultId, marker?, record?, hasValues:
 * bool, values?: bool}. Output {environments: [{environment, set: [{key,
 * passed, value?: blob}], unset: [{key, passed}]}]}, environments and keys in
 * order. hasValues, which every read states, is false when the project's
 * values item is absent: overrides live beside values, so after the marker's
 * refusals there are none to list. value is given only with values: true.
 * passed is false for a name LPM never passes to a process, which only a
 * record written before LPM denied it can hold.
 * Refusals: overrides.damaged, overrides.unsupported, overrides.needs_resume
 * (finish the interrupted step first, as lpm_env_companion_plan's resume does;
 * its message says so). */
LPMEnvResult lpm_env_overrides_read(const uint8_t *input, size_t input_length);
/* Plan one batch of edits, all or none. Input {vaultId, marker?, record?,
 * hasValues: bool, names?: [every account name in the service, from one
 * names-only listing], edits: [{action: "set", environment, key, value: blob} |
 * {action: "unset", environment, key} | {action: "remove", environment, key} |
 * {action: "clearEnvironment", environment} | {action: "clearAll"} | {action:
 * "environmentRenamed", from, to} | {action: "environmentRemoved", environment}
 * | {action: "environmentDuplicated", from, to} | {action: "environmentCreated",
 * environment} | {action: "environmentsChanged", renamed: [{from, to}],
 * removed: [environment]} | {action: "purge", environments?: [environment],
 * keys?: [key], values?: [blob], tokens?: [blob]}]}, at most 1024 edits, with
 * at most 1024 list entries across environmentsChanged and purge edits, and at
 * most 131072
 * names; past any of them is invalid input. hasValues, which every plan
 * states, is false when the project's values item is absent: overrides live
 * beside values, so after the marker's refusals a batch that gives no key an
 * override removes nothing and is unchanged, and any other is refused with
 * overrides.no_values. set gives
 * the key this Mac's own value (an empty value is a value, at most 100 KiB; the
 * values one batch sets total at most 4 MiB); unset removes the project's
 * value; remove drops the key's override. Report every rename, removal,
 * duplicate and creation of an environment. Overrides are this Mac's own, so
 * only removing an environment removes its overrides; a rename merges them into
 * the new name, each moved one replacing one of the same name there; a
 * duplicate or a new environment changes none and says how many the name
 * already has, for the app to tell the person. environmentsChanged reports the
 * renames and removals one values change makes at once, as a rollback does:
 * every renamed and removed environment's overrides are taken out first, then
 * each renamed one's merge into its new name, so names that swap or chain keep
 * their own; a name is the source of one rename or removal at most, and the
 * target of one rename at most, and a removed name is no rename's target. Plan
 * an edit that follows a values change before writing the values, so a refusal
 * leaves both as they were, and commit its writes and deletes in the values
 * write's own journal transaction. Output
 * {result: "needsNames", needs: "project" | "projectAndService", effects} when
 * the batch deletes the record (needs: "project", for the project's records)
 * or creates it (needs: "projectAndService", for the service's count as well):
 * list the service's names, pass them as names, and call again (effects are
 * already what the batch does, for a confirmation first); {result:
 * "unchanged", effects}; or {result: "planned", journal: true, writes:
 * [{account, blob}], deletes: [account], markerAfter: "present" | "absent",
 * activated (the project's first override), overAdmissionTarget, effects}.
 * Commit writes and deletes as one journal transaction; the overrides record
 * takes the values item's verified approval. effects, one per edit: {kind:
 * "key", environment, key, previous: "none" | "set" | "unset", changed} |
 * {kind: "cleared", environment (null for every environment), removed} |
 * {kind: "environmentRemoved", environment, removed} | {kind: "moved", from,
 * to, moved, replaced, kept} | {kind: "notCopied", from, to, count, existing} |
 * {kind: "existing", environment, count} | {kind: "environmentsChanged",
 * moved: [{from, to, moved, replaced, kept}], removed: [{environment,
 * removed}]} | {kind: "purged", removed: [{environment, key}]}. A set's or
 * purge's value blob holds UTF-8 text: a value blob past the
 * input's blobs, or one that isn't UTF-8, is invalid input, refused with the
 * rest of the input's shape. Refusals then come in this order: the marker's
 * (overrides.damaged, overrides.unsupported, overrides.needs_resume); each
 * edit's, in edit order and every one of an edit's before the next edit's
 * (its environment and name, then a NUL in a set's value, then, with values,
 * the value's size and the batch's); overrides.no_values without values; and
 * then, with values, the record's damage and size, the budget, admission and
 * a removal that needs repair. Refusals, with edit (its index, from 0) for
 * one edit's:
 * overrides.invalid_environment {environment}, overrides.invalid_key (the name
 * is never repeated: it may be a value; a set's name is checked before its
 * value's size), overrides.denied_name {key} (a name LPM never passes to a
 * process can't be set or unset, only removed), overrides.nul_value {key},
 * overrides.same_environment {environment},
 * overrides.environment_named_twice {environment}, overrides.token_too_short
 * (a non-empty purge token shorter than 4 bytes; never repeated),
 * overrides.too_large ({edit,
 * key, limit: 102400} for one value, {edit, limit: 4194304} for the values a
 * batch sets, {bytes, limit: 102400} for the record), overrides.no_values,
 * overrides.damaged, overrides.unsupported, overrides.needs_resume,
 * overrides.over_budget, overrides.admission_refused {records, limit},
 * overrides.removal_needs_repair (repair the project, as lpm env repair does,
 * then try again). An input holds a full service's names: the admission cap
 * bounds its companion records at 4 MiB of names at the longest. */
LPMEnvResult lpm_env_overrides_plan(const uint8_t *input, size_t input_length);
/* Release only the output buffer after decoding; the snapshot stays live.
 * Exclusively borrow result. Clears data/length; repeated calls are harmless.
 * A matching lpm_env_release is still required for the result. */
void lpm_env_clear_output(LPMEnvResult *result);
void lpm_env_release(LPMEnvResult result);
#endif
