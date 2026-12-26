# safe-ai-skill engine — architecture

`safe-ai-skill` is the Rust security engine behind the **safe-ai-skill** Claude Code plugin. It is
a single binary (hot path: gates fire on every Bash/Read/MCP call) plus a thin library so
tests and the binary share one module tree.

This document maps the modules, the hook contract and the state they share. Signatures below
describe the tree on this branch (unreleased changes included); the source and rustdoc are authoritative.

---

## Build / verify

```
cd crates/engine
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```
All four must be green before a commit (`cargo clippy --all-targets -- -D warnings` and
`cargo fmt --check` clean, `cargo test` passing).

`python3 -I scripts/sandbox-check/check.py --engine crates/engine/target/debug/safe-ai-skill` runs commands in
the sandbox Claude Code uses, with the block the engine writes at Relaxed. Installs, a build that watches its
files and git have to work inside, the installs in an empty home folder too; logins, histories, startup files,
other folders, other hosts and Solana's RPC hosts have to stay closed. It needs the network but no
account. The `Sandbox` workflow runs it on Ubuntu and macOS when something it tests changes, and once a week.
It is not a required check.

Dependencies (`Cargo.toml`): `serde 1`, `serde_json 1` (`float_roundtrip`), `serde_yaml 0.9`,
`sha2 0.10`, `glob 0.3`, `walkdir 2`, `bs58 0.5`, `ed25519-dalek 2` (`rand_core`), `rand_core
0.6` (`getrandom`), `ureq 2` (`default-features = false, features = ["tls"]` → rustls),
`miniz_oxide 0.8` (`with-alloc` only: zlib inflate for the git object reader), and `libc` on
unix. No tokio, no async. A new dependency needs review (binary size, supply chain).

---

## Module rules

- **Gate purity.** Gates return a decision (+ metadata); they do NOT read stdin, load policy,
  audit, emit, or apply relaxation. `main.rs` owns all of that.
- **Subcommands** are registered in `main.rs`'s `SUBCOMMANDS` table, each with an entry in
  `help.rs` (a unit test checks both ways); the PreToolUse gates and `gate-prompt-expansion` run
  under `DEADLINE_GATES` (8 s; past it a PreToolUse gate asks and the `expansion` entry blocks) and
  `PANIC_ASK_GATES` (a panic writes a hard-guard `ask` before the abort).
- **State** goes through `statefile` (authenticated envelopes) in the data dir `datadir`
  resolves; hooks resolve it with the payload `cwd` (`data_dir_with_cwd`).

---

## Request flow (owned by `main.rs`)

For a PreToolUse gate (`gate-bash` / `gate-bash-secrets` / `gate-read` / `gate-mcp` / `gate-webfetch` / `gate-tamper` / `gate-skill`):

```
stdin → io::read_payload                           # bytes (≤ 1 MiB + 1) + parse or Unreadable
      → Policy::load(cwd) → .effective()           # policy overlays applied
      → policy::tier::resolve(root, dir, env)      # (tier, env_read, notes): max(user tier.json, raise-only hints)
      → Context::build(command, cwd)               # network resolution
      → gate::decide(...) -> (Decision, GateMeta)  # PURE
      → relax::plan(decision, meta, effective, plugin_data)   # may upgrade Ask→Allow, provisionally (never at High); a match is held, not charged
      → headless post-processor                      # Ask→Deny when headless (grants confirmed earlier still allow)
      → session::count, then GrantMatch::debit()     # the grant is charged last; a failed debit restores the ask
      → audit::append(...)                          # when policy.audit.enabled
      → refusals::record / take                     # a deny: what the person is told
      → io::emit_pretooluse_told(final_decision, …) # authoritative JSON; exit 0
```

`Defer` from a gate emits nothing (empty stdout, exit 0): no opinion leaves Claude Code's normal
permission flow in charge. It is never emitted as `permissionDecision: "defer"`, which Claude Code
treats as "stop this tool call".
Above Off, a payload the engine cannot read is an `ask` on every PreToolUse gate (`gate-read`,
`gate-bash-secrets`, `gate-mcp`, `gate-bash`): the model shapes `tool_input`, so it can force
either kind. `Unreadable::Oversized` is over 1 MiB and never parsed. `Unreadable::Malformed` is
bad JSON or UTF-8, a lone surrogate escape (`"\ud800"`, as `JSON.stringify` emits it), or nesting
past serde's recursion limit (about 128 levels, a few hundred bytes). Only `Unreadable::Empty`
(whitespace-only stdin, which Claude Code never sends) is no opinion on the broad gates; `gate-bash`
(the Solana surface) asks on it too, and when the payload has no `tool_input.command`. These asks
run under the hard-guard `GateMeta::unreadable()`, so no grant relaxes them, and are audited with
classification `unreadable` and the sha256 of the bytes received (the first 1 MiB + 1 when
oversized). `redact` and `prompt-guard` have no opinion on any unreadable payload.
Unknown/missing subcommand → empty stdout, error on stderr, exit 3. `--version` prints
`safe-ai-skill <version>` (no hook JSON). On unix, a hook subcommand that cannot open three more files at
once (EMFILE or ENFILE: `descriptors_spare`) only settles the tier, one file at a time, as `off_here`
does (`short_of_descriptors`, from `hook()` and `cmd_session_end`): at Off it exits 0 with no output,
its own-files guard included; elsewhere, where a state file could not be read, or where a project
policy or git file could not be opened for want of a descriptor (`tier::wanted_a_descriptor`), it
prints one stderr line and exits 71, rather than read a project's policy as missing; the shim
answers 71 as a crash. The shim answers as for a crash itself, without running the engine, where
its shell cannot make the pipes to it (`engine_fds_ok`).
`relax::plan` preserves hard guards and treats a matching grant as provisional. After headless handling, `session::count` rechecks the limits and counts eligible transfers before the engine debits a grant or a mainnet escape. A failed count leaves both budgets intact. A later failure may leave an attempted transfer counted. The engine records the resulting decision in the audit log.

`io::HookInput::from_value` reads Grok Build's hook input in Claude Code's shape (`grok::translate`):
its terminal UI's camelCase payloads, and its Agents Window's Cursor-shaped ones (snake_case keys with
`conversation_id` and `generation_id` or `cursor_version`; `Shell` as Bash, `MCP:<tool>` as
`mcp__<server>__<tool>`, the server from `mcp_server_name`, else (`grok::server_unnamed`, whose refusal
by name is `gates::mcp::decide_name_unnamed`'s and names no server) `gates::mcp::strictest_server` for
that tool, else `mcp`). A `Delete` on either surface becomes the Bash removal it makes
(`rm -rf -- '<path>'`), its path the string under one of the path keys (`REMOVAL_KEYS`); a path that
cannot be read (no key holds a string, or one holds an object, a list or a number) has each string
of the call checked as a file, `rm -f -- 'a' 'b' …`, so no folder counts as its target; `gates::wipe` denies an `rm` of a
file that holds a Solana keypair, whatever its name, there as for Claude Code's `rm`. The Agents Window does not enforce an ask, so there an ask is emitted as a
deny that says where to run the command, and an allow as nothing, as under Codex.

**Tier Off.** Every hook subcommand but `session-end` runs through `hook(handler, at_off)`
(`SUBCOMMANDS`, which Grok Build's hooks run too, and the Codex and opencode routes), which answers
the call in the handler's place
when the effective tier where it runs is Off: Off is the same as `SAFE_AI_SKILL_DISABLE=1` for the
hooks, with one exception: `gate-bash-secrets`, `gate-read`, `gate-tamper` and `gate-mcp` run `own_files`, which
guards safe-ai-skill's own files and nothing else (`gates::ownfiles`: the tamper tripwire's
protected state and plugin folders through `tamper::own_files_bash` / `own_files_write`, which
runs `decide_bash_writes_at` with only `Surface::is_own` counting, the read gate's state key
through `read::decide_own` / `read::own_path`, `gate-mcp`'s path arguments and executor code through
`read::mcp_paths` and `mcpexec::code_parts`, under Grok Build the same, on the input
`io::HookInput::from_value` reads in Claude Code's shape (`grok::translate`; Grok's own files are
not among them, `gates::grokfiles` runs from Relaxed up), and under Codex and opencode their targets narrowed to
safe-ai-skill's own, `CodexTargets::own` and `adapt_opencode::Targets::own`, which an opencode deny
carries as `Prepared::Deny::own`), each refusal starting `ownfiles::PREFIX`. The other PreToolUse
gates, `gate-permission`, `gate-config`, `firewall-sync`, `gate-prompt-expansion`, `redact` and
`failure-notice` print nothing (`quiet`), on an unreadable or oversized payload too. `prompt-guard` and `pending-notice` keep only the confirmation channel
(`prompt_guard(false)`, `pending_notice(false)`: codes announced, `safe-ai-skill confirm` answered,
no secret check, no sandbox sentence). SessionStart (`off_session`) prints `notice::off_line` and the
waiting codes, and takes the plugin's sandbox block back where it is still in force
(`take_back_at_off` → `firewall::take_back`), as `prompt-guard` does after a confirmation that puts
the tier at Off. `off_here` reads the user's `tier.json` choice for the session's project first
(`tierstate::user_choice`) and resolves fully (`load_runtime`, as the gates do) only when that is
Off, since the base is Relaxed and every other source only raises; where a hint or the project the
call stands in raises it, the handler runs at the raised tier. The gate functions keep their Off
branches, but no hook reaches them at Off.

---

## Platform shim (`plugins/safe-ai-skill/bin/safe-ai-skill`)

`hooks.json` runs the POSIX sh shim, which execs the prebuilt `safe-ai-skill-<plat>` beside it
(never `cargo build`, never a binary outside its own directory) and maps failures onto the hook
contract:

- **Environment failure** (no prebuilt for the platform, not an executable here, no sha256 tool,
  exit 126/127): fail open with a notice. `gate-skill` answers `ask`, `gate-bash` answers `ask`
  when the payload names `solana`, `spl-token`, `anchor` or `keygen` (or holds `$'…'`) and
  nothing otherwise, SessionStart reports the firewall INACTIVE, every other hook exits 0 with
  one stderr line.
- **Tamper** (the prebuilt's sha256 differs from the constant `scripts/stamp-shim.sh` stamped at
  release): the prebuilt never runs; `gate-bash`, `gate-mcp` and `gate-skill` exit 2, the other
  PreToolUse gates ask, non-PreToolUse hooks exit 0 with a stderr line.
- **Engine crash** (signal, or exit not in {0, 2, 3}): `gate-bash`, `gate-mcp` and `gate-skill`
  exit 2 (block). The other PreToolUse gates keep the engine's stdout when it is one whole
  `ask` or `deny` line, which the panic hook writes before a release build aborts; otherwise the
  shim answers `ask` itself, or `deny` when a headless marker is set (the `headless.rs` rule),
  so a crash never lets a tool call through. Strict mode exits 2 instead. The hooks on other
  events exit 0 with a stderr line.
- **Contracts by event.** Four entries are not PreToolUse gates and answer in their own channel:
  - `gate-permission` (`PermissionRequest`, which ignores exit 2): a tamper, crash or strict case is
    `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny",…}}}`
    with exit 0; when the engine cannot run it prints nothing, so Claude Code shows its own prompt.
  - `gate-config` (`ConfigChange`): a tamper or crash is `{"decision":"block","reason":…}` with
    exit 0, the answer that event honours; when the engine cannot run it continues (strict mode
    exits 2, which that event also honours).
  - `gate-prompt-expansion expansion` (`UserPromptExpansion`): a tamper, a crash or the 8 s
    deadline is `{"decision":"block","reason":…}` with exit 0, so the command does not expand and a blocked
    pack's `` !`cmd` `` never runs unchecked; when the engine cannot run it continues, and strict
    mode exits 2. The `UserPromptSubmit` entry (no argument) sees every prompt and continues.
  - `session-end` (`SessionEnd`) and `firewall-sync` (`FileChanged`): informational, always
    continue.
- **Verified-hash cache.** After a full sha256 match the shim records the binary's fingerprint (device, inode, size, mtime, ctime from `stat` at a fixed system path) beside the stamped hash in `$CLAUDE_PLUGIN_DATA/shim-verified-<platform>` (0600, owned by the binary's owner, not a symlink). A later call skips the hash and the executable-format probe only when that line equals the stamped hash plus the current fingerprint; anything else is a full check and only a pass is cached. A binary whose ctime does not predate the check is never cached. Off on Windows and when `CLAUDE_PLUGIN_DATA` is unset, relative or unwritable; `SAFE_AI_SKILL_SHIM_CACHE=0` turns it off from any source. See SECURITY.md for the residual.
- **Tools come from fixed system directories.** `fixed_tool` resolves `uname`, `grep`, `od`, `tr`, `cut`, `stat` and `date` (and the sha256 tool) from `/usr/bin`, `/bin` and `/run/current-system/sw/bin`, never from `PATH`, which a repository's settings `env` can set. Under the test seam (a `.sha-tools-from-path` file beside the shim) they come from `PATH`. A host with no `uname` there is an environment failure (reported as `no uname in …`), not an unsupported-platform fail-open; a missing `grep`, `od`, `tr` or `cut` degrades only the helper that used it.
- `SAFE_AI_SKILL_STRICT=1` turns every unusable case into exit 2. `SAFE_AI_SKILL_DISABLE=1`
  turns the hooks off, but is ignored in strict mode or when the committed project
  `.claude/settings.json` mentions it; SessionStart reports either way. The tier Off does the same
  inside the engine ("Tier Off" under Request flow), after the shim's checks: a tampered prebuilt
  still blocks.
- The single unconditional `Bash` `gate-bash` entry, the `Skill` matcher and `gate-permission`
  set `onFailure: block`, the others `continue`; so a crashing engine blocks every Bash call.
  `PermissionRequest` ignores exit 2, so the shim answers a crash, tamper or strict case there
  with a deny JSON (exit 0); `session-end` is informational and always continues.
  `gate-bash` has a fast path (`bash::may_concern`) that answers no opinion before loading
  policy, lists or state for a command that cannot concern it. `onFailure`
  needs Claude Code 2.1.295 or newer; older versions ignore it, so a hook that can't start
  never blocks.

`hooks.json` entries (matcher, subcommand, `onFailure`): `Bash` → `gate-bash` (block), `gate-bash-secrets`; `Write|Edit|MultiEdit|NotebookEdit` → `gate-tamper`; `Read|Grep|Glob` → `gate-read`; `WebFetch` → `gate-webfetch`; `mcp__.*` → `gate-mcp`; ConfigChange (`user_settings|project_settings|local_settings`) → `gate-config`; FileChanged (no matcher: the files SessionStart returns in `watchPaths`) → `firewall-sync`; `Skill` → `gate-skill` (block); PermissionRequest → `gate-permission` (block); SessionEnd → `session-end`; PostToolUse `Bash|Read|Grep|mcp__.*` → `redact`, `Bash|Agent|Task` → `pending-notice`; PostToolUseFailure → `failure-notice`; UserPromptSubmit → `prompt-guard` and `gate-prompt-expansion`; UserPromptExpansion → `gate-prompt-expansion expansion`; SessionStart → `verify session`. Every entry other than `gate-bash`, `gate-skill` and `gate-permission` is `continue`. The Codex template (`adapters/codex/hooks.json`) wires `gate-bash`, `gate-bash-secrets`, `gate-tamper` (on `apply_patch`) and `gate-mcp`, plus `session-start` and, on PostToolUse, `redact --block-with-redaction`; the opencode plugin wires those plus `gate-read`. Neither has `gate-webfetch`.

CLI subcommands (not hooks) run the engine with live output and keep its exit status; an environment failure exits 1 (2 under `SAFE_AI_SKILL_STRICT`).

---

## Decision → JSON shapes

- **PreToolUse**:
  `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow|ask|deny"[,"permissionDecisionReason":"…"]}}`
  (reason key omitted for `allow`); `Defer` → no output. Under Claude Code a deny may carry a
  top-level `"systemMessage"` for the person (`refusals`; never under Codex, which rejects a
  field it does not know).
- **PostToolUse redact**: no output (no change) or
  `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":…}}` in the tool's own
  response shape (Read, Bash, Grep, MCP).
- **PostToolUse pending-notice** (Bash, Agent, Task; main conversation only): no output, or
  `{"systemMessage":"…"}` with confirmation codes (Bash only; user only; only when Claude Code ran
  the hook, `headless::code_verdict`;
  `confirm::announcement_message`: every code first, at most 3,000 bytes), then the refusals the
  person has not been told of (`refusals::take`).
- **PostToolUseFailure failure-notice** (Bash, Read, Grep, MCP): no output, or, when the error
  text holds what `redact` would scrub, `{"systemMessage":"…","hookSpecificOutput":{"hookEventName":"PostToolUseFailure","additionalContext":"…"}}`
  (a warning, never a value; the event cannot replace the output).
- **PreToolUse Read/Grep rewrite**: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","updatedInput":…}}`
  (no permission decision) for a directory Grep whose `glob` gets the env/key exclusions.
- **UserPromptSubmit / UserPromptExpansion**: no output (allow), `{"decision":"block","reason":"…"}`
  (a raw secret, a blocked pack's `/name`), or a confirmation outcome (`systemMessage` +
  `additionalContext`, never a code).
- **SessionStart** (`verify::SessionResult::hook_output`, report-only): no output when there is
  nothing to report, else `{["systemMessage":"…",]["hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"…"}]}`
  (each part only when non-empty). At Off (`off_session`) both parts carry the off line, always.
- Codes announced by `prompt-guard` or at SessionStart lead that hook's `systemMessage`, whose
  own text follows, shortened to keep the whole within `confirm::MAX_CODE_MESSAGE_BYTES`
  (`confirm::announcement_first`).

---

## State files (in the data dir: `datadir::data_dir()`)

`datadir::data_dir()` resolves `CLAUDE_PLUGIN_DATA`, else the preferred `safe-ai-skill-*` dir
under `$CLAUDE_CONFIG_DIR/plugins/data` / `~/.claude/plugins/data`, else (no Claude Code plugin)
the standalone dir: `$SAFE_AI_SKILL_DATA`, else `safe-ai-skill-data` under the platform data
root; never a relative path. `DataDir::trusted` holds only inside
`<passwd home>/.claude/plugins/data`, for the standalone default under the passwd home, or for
an env-placed dir (`$CLAUDE_CONFIG_DIR/plugins/data/*`, `$SAFE_AI_SKILL_DATA`, …) under the
passwd home and not inside the project or hook cwd (see `datadir` docs). Hooks resolve with `data_dir_with_cwd(Some(cwd))`. Authenticated files go through `statefile` (`{v, mac, body}`, HMAC-SHA256, key in
`key`). The CLI resolves the same dir from a terminal; state is never written to
`~/.safe-ai-skill` or the cwd.

| File | Producer | Purpose |
|---|---|---|
| `audit.jsonl`, `audit.jsonl.1` | `audit::append` | append-only decision log, one write per line (not authenticated); at 16 MiB (`audit::MAX_AUDIT_BYTES`, also the SessionEnd scan window) it is renamed to `audit.jsonl.1` under `audit.lock`, replacing the generation kept before |
| `netcache.json` | none | left by earlier versions (a cache of `solana config get`); no longer written, still guarded as state |
| `spend.json` | `spend` | daily spend ledger (authenticated; missing after the key exists, or tampered → today exhausted) |
| `grants.json` | `grants` | scoped grants (authenticated; created only by a confirmed prompt nonce) |
| `tier.json` | `tierstate` | user-scope tier `{global?, projects[root]}` with optional `env_read` (authenticated; a lowering or an `env_read` loosening needs a confirmed nonce). Replaces the pre-tier `mode.json`, which `migrate` converts once |
| `sessions.json` | `session` | session-key metadata, the SOL the gates counted to and from each key (`funded_lamports`, `spent_lamports`; 0 in a record from before 1.3.13), and the active-session pointer (authenticated) |
| `lockfile.json` | `verify::lockfile` | v1 name-keyed pins; read for the state-v2 carry-over, still written by `install` (`add` writes no pin) |
| `state.json` | `verify::state` | state v2: per-pack pin, grade, findings, names, fingerprint (authenticated) |
| `trust.json` | `verify::trust` | user trust by content hash (authenticated) |
| `state-exists.json` | `verify::state` (`STATE_MARKER`) | authenticated marker written beside the first `state.json`: a later missing `state.json` with the marker present is tampering, not a fresh install |
| `deps.json` | `verify::deppin` | authenticated dependency pins: per pack pin a fingerprint of its dependency files (manifests, lockfiles, build scripts, package-manager and MCP configs, each by path and content hash), and the launch lines of the project's `.mcp.json` servers from the last session. Explanatory only: a missing or tampered file is started afresh, and drift still blocks through `state.json` |
| `quarantine/<name>` | 1.0.0 `verify` (legacy) | skill dirs 1.0.0 moved; 1.0.1+ never writes here. `verify approve <name>` restores one, `verify session` lists leftovers |
| `session/<id>.json` | `session` | ephemeral session keypairs (0600 from creation on unix, never written over an existing file, Solana CLI format, plain); the id carries a random tag, so two sessions made in one second keep their own files |
| `key` | `statefile` | 32-byte HMAC key for authenticated state (0600) |
| `generations.json` | `statefile` | authenticated `{file: generation}` index; an envelope below its generation is tampered |
| `pending.json` | `confirm` | pending requests: id, payload, code **hash** once announced, failure count (authenticated) |
| `migrated.json` | `migrate` | authenticated marker: 1.0 state was converted |
| `reports/<sid>.json`, `reports/<sid>.start.json`, `reports/last-<project hash>.json` | `report` | session report written at SessionEnd, start marker written at SessionStart (time, project hash, spend and grant-budget snapshot), and the per-project pointer the next recap reads. The project is stored as a hash, never a path. Newest 200 reports kept, markers pruned after 30 days. Informational: nothing reads them to decide |
| `firewall-<hash>.json` | `firewall::record` | the sandbox block written into one settings file, named by the hash of its path (authenticated); `firewall.json` of engines up to 1.3.5 held them all and is still read |
| `configchange.json` | `gates::configchange` | per session the disabling switches that are on in it, and the ones it refused (authenticated). `unanswered/<hash>`: a change of the session got no noted answer; `next/<hash>`: which session goes on as the next one in a directory |
| `told.json` | `told` | what became of a settings change, for the sessions that have not been shown it yet; 16 messages, a day (authenticated) |
| `refusals.json` | `refusals` | refusals waiting to be told: session, project folder, the call (100 characters) and the reason (160), both scrubbed; told ones dropped after 10 minutes, the rest after 7 days, at most 200 (authenticated; trusted data dir only) |
| `*.lock` | `statefile::FileLock` | `state.lock` (stores), `pending.lock`, `grants.lock`, `audit.lock` (rotation), `spend.lock` (the ledger's check and debit), `spend.fallback.lock` (taken only when `spend.lock` can't be, so debits saved without it still take turns), `sessions.lock` (the session record's check and count), `scanner.lock` (`verify::state` `SCANNER_LOCK`: the pack state's per-entry writes; taken before any statefile lock and never nested), `trust.lock`, `migration.lock`, `install.lock` (`verify::lockfile`), `configchange.lock`, `told.lock`, `refusals.lock`, `firewall-<hash>.lock` |

---

## Tiers, sandbox state, headless and shared lists

The firewall takes a tier as an **input**; solana-ai-kit owns permission rules and the project's tier, and this engine writes the sandbox settings for it ([`firewall`](#firewall)). User-facing behaviour is in `docs/tiers.md`, whose per-gate table is checked against the code; this section maps the modules. Signatures are in the source (rustdoc).

| Module | Role |
|---|---|
| `policy/tier.rs` | `Tier {Off, Relaxed, Medium, High}` (`Ord`; aliases `strict`, `paranoid`, `autopilot`), `TierSource`, `session_root(cwd)` (the git toplevel of `CLAUDE_PROJECT_DIR`, else of `cwd`; fixed for the session; under Codex the directory Codex starts the hook in, not the payload `cwd`, which from Codex 0.166 is a command's `workdir`), and `resolve(root, &DataDir, env, OtherProject) -> (Tier, EnvRead, Vec<Note>)`: `base` (`relaxed`), then the user value from `tier.json` (`projects[root]`, else `global`), then `max()` with the raise-only hints (repo `policy.yaml` `tier`, env `SAFE_AI_SKILL_TIER`). In another checkout of the repository the session is rooted in (`is_worktree_of`), the session's checkout is a floor. A lower hint is ignored with a note. When `cwd` is in another project (a nested repository), that project's own resolution (its entry, else `global`, else base; its policy's `tier`) raises only, without notes, as do the hints of another overlay `cwd` would use (`OtherProject`). The per-gate table in `docs/tiers.md` is checked against the table in this file (`GATE_TABLE`), whose Off column says what the hooks do there (see Request flow, "Tier Off"): `n/o` in every row but redaction, the value scrub, the two supply-chain rows and the tamper tripwire and prompt guard, which are `off`, safe-ai-skill's own files, which are `deny` at every tier, and the authenticated state, which is `on` at every tier. |
| `policy/solana.rs` | The Solana switch, off by default. `resolve(project, env) -> Option<Source>`: `solana: on` in an overlay (`Policy::repo_solana`, taken out of the overlay by the ratchet), in `$HOME/.safe-ai-skill/policy.yaml` (only that key is read; `install.sh --solana` writes it), or `SAFE_AI_SKILL_SOLANA`; any one turns it on, none turns it off. `load_runtime` stores it in `TierContext::solana` (and `Resolution::solana`, which `status` and `tier` print); gates ask `Policy::solana()`. `TierContext::default()` has it on, so a policy built without `load_runtime` (unit tests) judges as 1.3.5 did. Off: `gates/bash.rs` judges no family command, expansion program, opaque mention or written script (the substitution and depth asks stay), `Context::build_gated` resolves no cluster (it reads neither the CLI config nor `Anchor.toml`), `gates/mcp.rs` keeps every check but makes each value-moving ask a hard guard (no grant, no debit) and counts `names_token_authority` toward a wallet surface only with the switch on, `gates/fetchexec.rs` drops the mainnet script finding, and the sandbox block takes only what the built-in Solana list closes (`firewall::domain::protections`; `firewall::Ctx::solana`, from the policy of the project that holds the block; a confirmed lowering takes the switch as it is then, and never more than it previewed; `firewall apply` parks the exceptions for a block written without them when no file turns the switch on, `firewall::switch_on_file`). Key-file and wallet gates never ask it. An agent's write that turns it on (`solana: on` added to a `policy.yaml`) asks at Medium and High (`gates/tamper.rs`: `switch_on_by_file`, `turns_switch_on`); one that takes `solana: on` out of a project policy asks at every tier, like any other loosening of it (`policy_loosened_reason`, from the ratchet's comparison of the old and new text). `note_use` (from `gate-bash`) and `session_hint` (SessionStart) give one hint per project under `<data>/tips/`. |
| `tierstate.rs` | The authenticated `tier.json` v1 under the statefile MAC and generation index; the writer behind `safe-ai-skill tier`. A raise applies at once; a lowering or an `env_read` loosening (`deny` < `tier`; a stored 1.1.0 `ask` loads as `tier` and is rewritten at SessionStart) becomes a `confirm::PendingKind::Tier` request. `mode.rs` stays as a deprecated alias. |
| `sandbox.rs` | `state(root) -> {On, Off, Unknown}` from the first `sandbox.enabled` in managed, project-local, project, then user settings (passwd home, never env `HOME`; `$CLAUDE_CONFIG_DIR`). `On` also needs macOS, or Linux/WSL2 with `bwrap` and `socat` (system directories or `PATH`, as Claude Code looks), never native Windows or WSL1; `missing_dependencies` names what is missing and the install command. Declared configuration, not a runtime proof. A test override exists only under `test-hooks`. |
| `sandbox/failure.rs`, `sandbox/line.rs`, `sandbox/commands.rs`, `sandbox/solana.rs` | What Claude is told about the sandbox; nothing changes where a call runs. `line::cannot_work` names the commands of a Bash line that can't work inside (the lists in `firewall/rules.rs` and the Solana data's `sandbox.list`, `excludedCommands`, a commit git may sign; per system, Mac or Linux) and none for a line `excludedCommands` lets out as a whole. `commands::checking_out` adds the git commands that write the work tree, which can't replace the files Claude Code protects there. `failure::sentence` turns those whose output shows what the sandbox did (or, for `lsof`, `ps`, `pgrep`, an empty output or an error; for git, `unable to unlink old`, also after a call that ended with 0, and then the sentence names the files git left as they were and leaves running the command outside to the user) into one sentence, for `failure-notice` (`PostToolUseFailure`) and `pending-notice` (`PostToolUse`, a pipe that ends with 0). `line::note` is `gate-bash-secrets`' `additionalContext` before a `dangerouslyDisableSandbox` call that names `$TMPDIR`. `solana.rs`: `anchor` counts where it may switch the Solana version (the nearest `Anchor.toml` from the folder the line's `cd`s lead to names none under `[toolchain]`, or another than the active release's `version.yml` or, for a named channel, its `solana --version` within 2 s), and avm's and Anchor's words for a switch that failed are the signs. Claude Code only; nothing where the settings let nothing out. |
| `headless.rs` | `detect`: the first signal decides (switches, CI markers, `CLAUDE_CODE_SESSION_ATTENDED`, `CLAUDE_CODE_ENTRYPOINT`). `rule_env` drops a marker or escape the project's own settings set; when that leaves nothing, a headless marker still counts and the run is `strict` (it lets nothing through). `ask`/`verdict` mark a routine or confirm ask (no opinion where a headless run lets it through); an unmarked ask is hard, and `main.rs` turns any ask left into a deny (`apply`). A grant confirmed earlier still allows below High. `nesting` and `in_nested_session` refuse an escape in a nested session. The on-chain classes are `headless_class` in `gates/bash.rs`. |
| `lists.rs` | Parses the embedded `{credentials,exfil-hosts,onchain-verbs}.list` (`include_str!` from the crate's own copy in `crates/engine/policy/shared/`, so the published crate builds on its own; `scripts/check-shared-lists.sh` keeps it byte-identical to the canonical `policy/shared/`, and `tests/lists_shared.rs` pins the embedded bytes to the root files; `OnceLock`) and checks `MANIFEST` counts and sha256. Accessors for credentials, exfil hosts per tier, `irreversible()` and `recoverable()`. A parse failure is `ListsUnavailable`: the dependent gates answer a hard-guard `ask`. User or repo `secrets.exfil_hosts_extra` and `secrets.key_material_extra_globs` union in; nothing removes an entry. |
| `gates/credpaths.rs`, `gates/creddump.rs` | Credential path classification and directory-Grep exclusion globs from `credentials.list`; the command-form readers (`gh auth token`, `git credential fill`, `security … -w`, `op read`, …) and any Bash word or `NAME=` prefix value naming a store (metadata-only programs excepted; an `ssh`/`scp`/`sftp` identity, `ssh-add`, `ssh-keygen -y`, `-l` and a key it makes exempt; what a command only writes to or lists is no read of a tree, `tree_hit`; a Solana CLI's keypair exempt, and at Relaxed a test or script runner's wallet, `signer_uses`). Deny at every tier. `creddump/held.rs`: what a line does with a readable part of a projects tree that a variable or code holds: up from it, or a change to a transcript. |
| `gates/envread.rs`, `gates/envwrite.rs` | Project env files (`.env`/`.env.*` inside the project root, by name and resolved path, and not in a nested repository; a linked worktree of the project's repository is not one) by tier, on the model of solana-ai-kit's rules before its rule set 17: raw reads `(tier, env_read, project)` open at Relaxed and denied from Medium (`env_read: deny` denies at every tier; other env files always deny, but for the Solana CLI's config in a Bash command, a Read or a Grep at Relaxed); writes (Write/Edit/MultiEdit, agent `env set\|unset`, the Bash writes `creddump` recognises) denied at Medium (other env files Medium and High). A redaction marker written into an env file, or in place of a value in any other existing file but docs (`envwrite::decide_marker_write`, which compares the file before and after the write), denies at every tier. The text of an env file that can reach the network denies at every tier (`creddump::env_to_network`); variables loaded from it are judged by the request gates below Medium. |
| `gates/wallet.rs`, `gates/bash.rs` | Default-wallet destruction (deny at every tier); irreversible actions (Class U in docs/tiers.md; `irreversible` rows: deny on mainnet or Unknown, hard-guard ask on identified localnet/devnet/testnet, never grantable; `class_u` in `bash.rs`) and `spl-token transfer` amounts (token units, no opinion on identified devnet/testnet/localnet, ask elsewhere) and value-moving actions (Class C; caps, grants, mainnet/Unknown ask, High deny). A line joining two or more gated actions, or any hard-guard ask, is never grantable; a command over 256 KiB or with more than 2048 expansions asks unparsed. A help or version invocation (`--help`, `-h`, `--version`, `-V` before `--`, read unambiguously; `help`) has no opinion. At Relaxed a subcommand the gate does not recognise (`ask_unknown`) has no opinion on an identified test cluster, its flags read past unknown long ones (`context::lenient_explicit_network`); a forced overwrite or an expansion keeps the ask. |
| `gates/exfil.rs` | The exfil tripwire (#19): `decide_bash` (called from `gate-bash-secrets`), `decide_mcp` (`gate-mcp`) and `decide_webfetch` (`gate-webfetch`). Host list per tier from `exfil-hosts.list`, secret-shaped data and blobs to non-developer hosts, `git push` to a same-line remote, browser scripts. Secret uploads by path are denied by `gates/secrets.rs`, and an env read beside a network command by `gates/creddump.rs` (`envread::to_network`). Folder uploads call `secrets::secret_below`. Local archives call `archived_keypair` and `keypair_below`. Both search with `secret_below_within` (4,096 entries, 12 levels, 1.5 s), honor exclusions and skip `.git`, `.venv`, `node_modules` and `target` except `target/deploy`. Finding a keypair by name or content asks, denied headless. Reaching those limits adds an ask to a send alone. |
| `gates/tamper.rs` | The self-grant tripwire (protected paths: `decide_bash`, `decide_file`, `decide_nested_claude`) and the content-aware checks (`decide_file_content`, `decide_bash_writes`): settings, hooks, git config, `.mcp.json`, lifecycle scripts, the project's `.safe-ai-skill/policy.yaml`. `gate-tamper` covers Write/Edit/MultiEdit/NotebookEdit; `gate-bash-secrets` the Bash forms. A word naming the plugin's installed binary or dir counts as the binary being run only when it is the program of a simple command (after the assignments and wrappers the shell parser strips) with one of its subcommands first (`parse_runs`, `SUBCOMMANDS`; the user-only and hook subcommands are denied before that); each such run excuses one reference to the same word, and every other reference gets the plugin directory's protection. A mutating subcommand after a name of the binary is not a run when the command runs only inert programs (`runs_only_inert`, `INERT_PROGRAMS`) and writes no file but a note (`is_note`). `tamper/mentions.rs` takes the text out of a line before the tripwire reads it: patterns, messages, documents, code that starts no program. `tamper/computed.rs` finds paths under `.claude` that a line puts together. `tamper/folders.rs` tells which guarded files a copied folder or pattern brings, and which ones a line takes out of an archive by name, also for `creddump`. |
| `gates/ownfiles.rs` | What tier Off keeps: the guard of safe-ai-skill's own files (data dir and state key, installed plugin, `installed_plugins.json` while it names it) for Bash, the file tools, `apply_patch` and MCP calls (path arguments and executor code), and under Codex and opencode their hook config, plugin file and engines (under Grok Build the same paths as under Claude Code, on the input `grok::translate` reads; Grok's own files are guarded by `gates::grokfiles` from Relaxed up, not at Off), composed from `tamper::own_files_bash`, `tamper::own_files_write`, `read::decide_own`, `read::own_path`, `read::mcp_paths`, `mcpexec::code_parts`, `CodexTargets::own` and `adapt_opencode::Targets::own`; every refusal starts `PREFIX` ("safe-ai-skill protects its own files, at tier off too:"). |
| `gates/fetchexec.rs` | Download-and-run (`decide`): a download then run, a downloaded script piped to an interpreter, from Medium undeclared one-shot runners (a package an MCP config starts a server from is declared at Medium), `cargo install` of what is not a release (`--path`, `--git` outside the allowlist, `--rev`, `--branch`), `avm install` of a folder or a commit (`avm_install`), mainnet scripts (Node, Python, `uv run`, `cargo run`). `fetchexec/program.rs`: where an interpreter or a shell takes its program from, by its own options. Called from `gate-bash-secrets`. |
| `gates/publish.rs` | Package publishes (`decide`): `npm`, `pnpm`, `yarn`, `bun` and `cargo publish`, `twine upload` and the other registry uploads in `PUBLISHERS`, found behind wrappers and package runners and in `package.json` scripts; a dry run and a registry on this machine pass. Asks at Relaxed, denies from Medium. An entry of the `shellcmd` list. |
| `gates/sshdir.rs` | Writes to `~/.ssh` (`decide_file` for the file tools and `apply_patch`, `decide_bash` for Bash), `known_hosts` excepted: login files (`authorized_keys`, `rc`, `environment`), an existing key or other file, and a `config` removed or moved are denied at every tier; a new file and any text in `config` from Medium. Below it the text of `config` is `tamper`'s, which denies a program it sets, text the line does not show and a rewrite that keeps none of its hosts (`is_config`, `programs`, `mentions_program`, `loses_hosts`). A home's `.ssh` only. Bash write positions come from the shell parser. |
| `gates/history.rs` | Shell and REPL history files: `is_history` (called from `secretpath::classify_with_homes`, so Read, Grep, MCP paths and key-file staging see a `HardDeny`), `grep_globs` (a directory Grep reaching a home) and `decide_bash`, the only gate that judges history in Bash: any command naming one, recursive readers above one, and what loads one into a shell. Every tier. |
| `gates/wipe.rs` | Catastrophic recursive deletes (`decide`; `decide_in` with a `Session`: directory, project root, homes, time): `rm -r`, `find -delete` with no name test, `rsync --delete`. Also an `rm`, recursive or not, or an `unlink`, of a file that holds a Solana keypair (`keypair`: a named file or a pattern's matches by `targets::matches_within`, which lists up to `KEYPAIR_GLOB_ENTRIES` (65,536) entries and says when it stopped short, which asks; each read only when a stat shows a regular file, no link, of `MIN_KEYPAIR_BYTES` to `MAX_KEYPAIR_BYTES` (80 bytes to 4 KiB); its first byte picks the parse, `[` a JSON array, a base58 character a base58 string of 80 to 100 characters, and it holds a keypair when that gives 64 bytes with the public key of the first half as its second; up to `MAX_KEYPAIR_READS` (32,768) such files opened and `MAX_KEYPAIR_PARSES` (4,096) parsed a line, past which the delete asks; no folder is walked). `Places::classify` names the place (`Kind`) from the path and the disk: what does not exist, is temporary or was made by the session (`is_own`) is none. Deny at every tier; emptying the project but its `.git` is routine in CI below Medium (`Hit::is_routine_in_ci`, `TierContext::ci`). Reads, copies and sends share the keypair reader (`wipe::KeypairFiles`, `NamedKeypairs`, `named_keypair`). They follow linked files and check temporary files outside the project too. `temp_spelled` resolves a leading `TMPDIR`, `TMP` or `TEMP`, including a literal fallback. A pattern with a wildcard in its last component can reuse the folder's capped listing (`localfs::Listings`, 65,536 entries). `KeypairFiles::holds_any` opens none of its matches if the listing stops early or their count exceeds the remaining file budget. Past the bounds a read or send asks, denied headless. The limit adds no ask to `cp`, `mv`, `git add`, `tar`, `zip`, `md5` or `shasum`. Name-only commands skip the keypair content check (`creddump::printed_paths_read`). `git add` checks individual paths and patterns, without searching the directories it stages. Ordinary temporary delete patterns outside the project, main checkout and home folders skip the listing. The history guard still checks patterns that could name protected history. |
| `gates/volumes.rs` | Container volume removal (`decide`): the named volumes of every project are denied (routine in CI below Medium); one project's, named or anonymous volumes, and containers and images (`rm`, `rmi`, `container`/`image` `rm`/`prune`, `system prune`, `compose rm`, `compose down --rmi`, `podman pod rm`/`prune`), are denied from Medium. The CI waiver is `headless::ci_waives`, which needs a readable process table (`in_nested_session`), so it never applies on native Windows. |
| `gates/system.rs` | Commands that act on the machine (`decide`, in the `shellcmd` list before `kill::decide`): privilege tools (`sudo`, `sudoedit`, `doas`, `pkexec`, `run0`, `su`, also as `launchctl asuser`'s command; the parser strips `sudo` as a wrapper, so `shell::Parsed::wrappers` keeps it), crontab installs, launchd starts, `dd` onto a device (`of=` or a redirect, read with the line's variables and `cd`s), `mkfs`/`newfs`/`diskutil` erase verbs and power verbs are denied from Relaxed; SIGKILL, `killall` and `pkill` from Medium. Every line is parsed (no text prefilter), so a program spelled in parts gets the verdict of the one it makes. `sudo` in CI at Relaxed is waived through `headless::ci_waives` (a CI variable in the hook's environment, outside a nested session) and looked through. |
| `gates/kill.rs` | Broad process kills (`decide`): `kill` of PID -1, `killall5`, and `pkill`/`killall` of a coding agent (`AGENTS`, Orca's helper programs and `orca-agent-view` among them) or a path into its own folders (`own_folder`: `versions`, claude's `local`, and Orca's `daemon-host` and `daemon` inside its macOS data folder) or of every process (a match-anything pattern, `pkill -v`, a whole user, group, session or terminal). Deny at every tier. An entry of the `shellcmd` list. |
| `gates/targets.rs` | What a command of a line sees, for `sshdir`, `history` and `wipe`: `walk` takes the parser's `Step`s in the order they run and gives each command with its `Scope` (directory, variables, home), also in the scripts the line makes for a shell. `Scope::texts` and `paths` expand a word: brace groups, `~`, variables, patterns matched on disk as the shell does. Also homes, temporary folders and Git Bash's spellings on Windows. |
| `gates/codeuse.rs` | Which call takes a path in interpreter code, itself or through a variable (`taken`), for `sshdir` and `history`: a path that only stands in a text the code handles is taken by none. |
| `gates/shellcmd.rs` | The one list of gates a shell command text goes through, shared by `gate-bash-secrets` (`tier_verdict`), `gate-bash` (`encoded_verdict`), `PermissionRequest` (`flat_verdict`, its caller walks nested commands and says where each stands: `Origin`) and the MCP command runners (`mcpexec`, `tier_verdict`). `inner_verdict` judges a text found inside another (a decoded payload, a `git submodule foreach` or `rebase --exec` string) through `bash::decide`, `secrets::decide` and the whole list; `strictest` picks the verdict (deny over ask, the later on a tie). A gate added to the list reaches every entry. `peel` finds the command behind a prefix program the parser does not strip (`flock`, `taskset`, …), for the git, publish and kill gates. |
| `gates/encoded.rs` | Encoded payloads. The shell parser asks `decoder` what a decoder prints on a script's way to a shell, and lists the scripts in `Parsed::decoded`. `expand` returns their texts (depth 3, 64 KiB) and what an interpreter one-liner decodes and runs, and `decide` asks on an undecodable one. `shellcmd::encoded_verdict` runs each decoded text through `shellcmd::inner_verdict` and takes the strictest verdict. |
| `gates/envread.rs` (env dumps) | `decide_bash`: `/proc/*/environ`, `ps e`, printing a secret variable (deny; `printed::is_secret_variable`: by its name, else a value with a credential in it, `redact::holds_credential`, from the hook's environment or the project's env files, which `envread::Project` reads once per call for every Bash gate; an `echo`/`printf` whose output goes only into a project env file, read from `shell::Parsed::streams`, is left to the env-write rule) and a dump whose names can get lost on the way, or written to a file (ask). `envread/printed.rs` decides whether a printed variable is a secret and whether it is shown: what the line sets itself, what a program takes in, what only makes a header, code that only asks. `envread/calls.rs` reads where inline code puts a variable: in what it calls a service with, or in what it sends. The names come from `redact::is_secret_env_name`; the matching value blanking is `redact::scrub_env_lines`. |
| `gates/mcp.rs`, `gates/mcpexec.rs` | MCP name/action classification (`mcp.sensitive_name_pattern`, routed actions, staking and token transfers as hard guards) and the Bash checks for shell code run through an MCP executor: a blocked pack, a nested `claude`, and `shellcmd::tier_verdict`, with gate state in the caller's data dir. PayBox's `request_swap` and `request_transfer` give `amount` in base units (`BASE_UNIT_TOOLS`): lamports when the call spends SOL or wSOL on Solana. A SOL transfer to or from a session key goes into `GateMeta::session` (see `session`). |
| `gates/bash/cost.rs`, `gates/bash/session_key.rs` | What a deploy, buffer, extension or IDL write can take from the wallet, for a deploy grant's caps (`deploy_cost`, #89; see `spend`); and the session keys a `solana transfer`/`pay` funds or signs with (`moves`: the recipient by public key or a link to its file; the source by `--from`, `--keypair` or the CLI config's `keypair_path`), for `session::Keys::check`. |
| `verify/` (`tier_action`, `gittracked.rs`) | Per-tier supply-chain action (report at Off, which only the CLI's `verify check`, `add` and `install` grading meets since no hook sweeps or gates there; deny in place from Relaxed, HIGH heuristic denies at High); `on_block: move` never moves a git-tracked pack or submodule path (reads `.gitmodules` and `.git/index`, never runs git). |
| `verify/gitobj.rs`, `verify/history.rs` | Read-only git object reader (loose objects, `.idx` v1/v2 + `.pack` v2/v3, OFS/REF deltas; no git process, `gitdir:`/`commondir` confined to the pack or its submodule dir, FIFO-safe opens) under a time/byte/object `Budget` that every tree walk charges, and the history scan `verify::check::check_dir` (`verify add\|check`, `install`, once per directory via `check_dir_with`; never the sweep) runs over it: every blob through `rules::scan_blob` under each distinct name, docs-described commits that touch code (`docs_commit_code` report-only, combo `docs_commit_sink` on added lines), and `history_unscanned` for anything left unread. |

**Invariants the tests pin:** at Off no hook has an opinion or changes anything but the refusal of a read or write of safe-ai-skill's own files, and every `deny` row holds at every tier above it; no repo file, kit file or env variable lowers a tier or loosens `env_read`; a lowering is pending until a whole-prompt confirm; raising never prompts; High emits no `allow`; no tier emits `defer`; nothing moves by default; the exfil host list never shrinks below the shared file; the embedded lists equal `policy/shared/*` byte for byte; headless never yields `ask`; the kit's `.safe-ai-skill/policy.yaml` loads unchanged. The conformance corpus is `policy/shared/corpus/*.jsonl`, run by `tests/shared_corpus.rs` (plugin column under `--features test-hooks`; rows the shipped engine answers differently from the end state carry `interim.plugin` and a reason). `tests/tiers_matrix.rs` runs the per-tier brief rows through the `hooks.json` entries, and `tests/readme_tier_table.rs` pins the `docs/tiers.md` per-gate table to `GATE_TABLE`.

---

## Public API

### `error`
```rust
pub enum Error { Io(std::io::Error), Parse(String), Network(String), Other(String) }
pub type Result<T> = std::result::Result<T, Error>;
// From<std::io::Error>, Display, std::error::Error impls
```

### `io`
```rust
pub struct HookInput {
    pub session_id: Option<String>, pub cwd: Option<String>,
    pub permission_mode: Option<String>, pub hook_event_name: Option<String>,
    pub tool_name: Option<String>, pub tool_input: Option<serde_json::Value>,
    pub tool_response: Option<serde_json::Value>, pub prompt: Option<String>,
    pub source: Option<String>,
}
impl HookInput {
    pub fn parse(raw: &str) -> Self;
    pub fn bash_command(&self) -> Option<&str>;
    pub fn read_path(&self) -> Option<&str>;
    pub fn mcp_payload(&self) -> Option<&serde_json::Value>;
}

pub const MAX_STDIN_BYTES: usize;                // 1 MiB
pub enum Unreadable { Empty, Oversized, Malformed }
pub fn read_payload(reader: impl std::io::Read) -> (Vec<u8>, Result<HookInput, Unreadable>);

pub enum Decision { Allow, Ask { reason: String }, Deny { reason: String }, Defer }
impl Decision { pub fn label(&self) -> &'static str; pub fn reason(&self) -> &str; }

pub fn render_pretooluse(d: &Decision) -> Option<serde_json::Value>;  // Defer → None
pub fn emit_pretooluse(d: &Decision) -> std::io::Result<()>;
pub fn render_posttooluse_redact(updated: Option<String>, mcp: bool) -> Option<serde_json::Value>;  // no change → None
pub fn emit_posttooluse_redact(updated: Option<String>, mcp: bool) -> std::io::Result<()>;
pub fn render_userpromptsubmit(block: Option<&str>) -> Option<serde_json::Value>;  // pass → None
pub fn emit_userpromptsubmit(block: Option<&str>) -> std::io::Result<()>;
```
> The `render_*` functions are the pure JSON builders the `emit_*` functions wrap; tests
> assert against `render_*` so stdout never needs capturing.

### `policy`

```rust
pub const DEFAULT_POLICY_YAML: &str;     // embedded default (literal; crate is standalone)
// policy::tier: TIER_ENV = "SAFE_AI_SKILL_TIER", PROFILE_ENV = "SAFE_AI_SKILL_PROFILE" (alias);
// both are raise-only tier hints.

pub struct Policy {
    pub version: u32,
    pub network: NetworkPolicy, pub spend: SpendPolicy,
    pub mcp: McpPolicy, pub secrets: SecretsPolicy,
    pub redact: TogglePolicy, pub audit: TogglePolicy,
    pub catalog: CatalogPolicy,
    pub supply_chain: SupplyChainPolicy,
    // serde-skipped:
    pub ignored_overrides: Vec<String>,     // refused project/env overrides and removed settings
    pub base_tier: Tier,                    // the base policy's `tier` (legacy `active_profile` alias)
    pub repo_tier_hints: Vec<RawHint>,      // the project overlay's `tier`/`active_profile`: raise-only
    pub repo_env_read: Option<EnvRead>,     // the project overlay's `secrets.env_read`: tighten-only
    pub runtime: TierContext,               // resolved tier, source, env_read, sandbox, headless
    // private: scan dirs the project added (confined on disk by `load`)
}
pub struct NetworkPolicy { pub default: String, pub mainnet: String }
pub struct SpendPolicy { pub per_tx_sol_max: f64, pub hard_tx_sol_max: f64, pub daily_sol_max: f64 }
pub struct McpPolicy { pub sensitive_name_pattern: String }   // verbs expanded (see below)
// No `swap` section since 1.3.13: `swap.rugcheck*` and `swap.trusted_mints` in a file are ignored
// without a note (serde drops unknown keys; `Policy` has no deny_unknown_fields).
pub struct SecretsPolicy {
    pub env_read: String,                   // `tier` (default) or `deny`; a project can only tighten; the user's choice is tier.json
    pub deny_read_globs: Vec<String>, pub allow_read_globs: Vec<String>,
    pub key_material_extra_globs: Vec<String>, // union with credentials.list
    pub exfil_hosts_extra: Vec<String>,     // union with exfil-hosts.list (read by the exfil tripwire)
}
pub struct TogglePolicy { pub enabled: bool }
pub struct SupplyChainPolicy {
    pub verify_skills_dirs: Vec<String>,
    pub flag_unpinned_mcp: bool,            // @latest detection: INFORMATIONAL/LOW (MCPs kept @latest), not blocking
    pub flag_telemetry_curl: bool,
    pub verify_ext_submodules: bool,        // walk ext/<name> as individual units (serde default true)
    pub ext_dir: String,                    // ".claude/skills/ext" (serde default)
    pub exec_install_scripts: String,       // runtime curl|bash gate: "allow"|"ask"|"deny" (serde default "ask")
    pub on_block: String,                   // "deny" (default) | "move" (user scope only)
}
pub struct CatalogPolicy {
    pub registry_path: String,              // ".claude/skills/skill-registry.json"
    pub high_risk_classes: Vec<HighRiskClass>,
}
pub struct HighRiskClass {
    pub kind: String,                       // "wallet_signing" | "key_custody" | "installer_script" | …
    pub decision: String,                   // forced decision on match: "ask" | "deny"
    pub keywords: Vec<String>,              // case-insensitive substrings of safety/description/tags
    pub ids: Vec<String>,                   // exact entry ids that always belong to the class
}

// Load the session's policy and resolve its tier context (tier::resolve against
// tier::session_root, fixed for the session; where cwd stands, if it differs, only raises).
pub fn load_runtime(cwd: &Path, dir: &DataDir, env: &dyn Fn(&str) -> Option<String>,
                    sandbox: SandboxState, headless: bool) -> (Policy, tier::Resolution);
pub fn base() -> Policy;                    // the plugin default alone, no project overlay

impl Policy {
    // The plugin default (or the embedded one), then <dir>/.safe-ai-skill/policy.yaml (a regular
    // UTF-8 file of at most 256 KiB) ratcheted over it; project scan dirs are kept only if they
    // resolve on disk inside dir.
    pub fn load(dir: &Path) -> Policy;
    // Pure (no env, no fs): base + ratcheted project overlay. Project scan dirs get the text
    // check only; on-disk confinement happens in `load`.
    pub fn from_sources(base_src: &str, project_src: Option<&str>) -> Policy;
    pub fn fail_closed() -> Policy;             // conservative; every soft gate → ask
    pub fn is_fail_closed(&self) -> bool;
    pub fn tier(&self) -> Tier;                 // runtime.tier
    pub fn ignored_notice(&self) -> Option<String>; // SessionStart block listing ignored_overrides
}
```
**Fail-closed guarantee:** an unparsable plugin default returns `fail_closed()` (caps zero,
mainnet `ask`, base tier `relaxed`). A *project override* that is not
valid YAML (or not a mapping) is ignored; one with ill-typed values fails closed through the
ratchet, so no other field ends up looser than the base. Either way it is noted.

**Project ratchet.** `.safe-ai-skill/policy.yaml` is repo-controlled, so it may only
tighten the base, field by field: caps take the lower value (and still bind at any
tier); `network.mainnet` / `exec_install_scripts` move only toward `deny`;
`network.default` only to mainnet; deny-lists (`secrets.deny_read_globs`,
`mcp.sensitive_name_pattern` alternatives) add entries; allow-lists
(`secrets.allow_read_globs`) drop them; toggles can only turn on;
`verify_skills_dirs` keeps every base dir and may add dirs strictly inside the project
(lexically in `from_sources`, then canonicalized on disk in `load`). Fields with no
safe direction stay fixed: `catalog`, `supply_chain.ext_dir`,
`supply_chain.verify_ext_submodules`. A repo `tier` (or the legacy `active_profile`) is a raise-only tier hint, and `profiles:` is ignored. Every refused
change lands in `ignored_overrides`, which `verify session` appends to the SessionStart
`additionalContext`; the notes never echo repo text.

**Profiles are gone.** `strict`, `paranoid` and `autopilot` are input aliases for the tiers `relaxed`, `high` and `relaxed` (`migrate.rs`, `policy::tier`); `profiles:`, `ask_all`, the autopilot cap, `KNOWN_PROFILES`, the `off` profile, `relax_transfer`, `relax_swap`, `disabled` and the never-read `gates`/`hard_guards` lists load as ignored notes. See "Tiers, sandbox state, headless and shared lists" below. Hard guards are set by the gates (`GateMeta::hard_guard`) and never relaxed.

**On-disk ⇄ embedded equivalence (invariant).** The on-disk
`plugins/safe-ai-skill/policy/default.policy.yaml` is now the **full schema** (incl.
`active_profile`, `profiles`, `catalog`, and the new `supply_chain` fields) and
MUST parse to the same `Policy` as the embedded `DEFAULT_POLICY_YAML` const. The
`policy::tests::ondisk_policy_equivalent_to_embedded` test enforces this field-by-field — edit
both together.

**solana-ai-kit milestone field deltas:**
- `mcp.sensitive_name_pattern` expanded to
  `transfer|sign|swap|send|withdraw|burn|pay|upgrade|stake|delegate|mint|bridge|lend|borrow`
  (adds the value-moving verbs `stake delegate mint bridge lend borrow`).
- `catalog` (`CatalogPolicy`) — registry path + `high_risk_classes` (built-in classes:
  `wallet_signing`→`phantom-mcp`, `key_custody`→`x402-proxy-mcp`, `installer_script`→curl|bash).
  Classification is consumed by the catalog gate and `registry verify`.
- `supply_chain.verify_ext_submodules` / `ext_dir` / `exec_install_scripts` — per-`ext/`
  submodule verification toggle + dir + the runtime `curl … | sh/bash` gate setting.
- Every new field has a serde default so older/partial policy files still parse
  (`policy::tests::older_policy_without_new_fields_still_parses`). `Policy::load` fail-closed
  behavior is unchanged.

### `context`
```rust
pub enum Network { Mainnet, Devnet, Testnet, Localnet, Unknown }
impl Network { pub fn label(&self) -> &'static str; }

pub struct Context {
    pub network: Network,         // default for solana/spl-token: CLI config
    pub anchor_network: Network,  // default for anchor: Anchor.toml (upward), else CLI config
    pub plugin_data: PathBuf, pub project_dir: PathBuf,
}
impl Context { pub fn build(command: &str, cwd: &Path) -> Context; } // lazy: resolves only what the command needs

pub fn resolve_network(command: &str, cwd: &Path) -> Network;   // first solana-family command
pub fn explicit_network(argv: &Argv, base: Option<&Path>) -> Option<Network>; // -u/--url, -C file
pub fn cli_network() -> Network;                                // ~/.config/solana/cli/config.yml in $HOME, read from disk; mainnet where the CLI defaults
pub fn anchor_network(cwd: &Path, cli: impl FnOnce() -> Network) -> Network; // ANCHOR_PROVIDER_URL only tightens
pub fn network_from_anchor_toml(cwd: &Path) -> Option<Network>; // anchor_toml.rs: the nearest Anchor.toml, read as TOML
pub fn anchor_localnet(cwd: &Path) -> Network;                  // what `localnet` is there: where the validator listens
pub fn parse_line(command: &str, line: &str) -> shell::Parsed;  // shell::parse, plus what the line and the environment
                                                                // give the variables of Solana commands
pub mod shell;  // parse(): quote-aware split, prefix/wrapper strip, recursion
                // shell/skip.rs: where nested code closes, as bash and zsh read it
                // shell/addresses.rs: an address that a substitution prints is one word
                // shell/carriers.rs: programs that run the command they are given (`pnpm exec`)
                // shell/inline.rs: code in another language: does it run a value-moving command?
                // shell/names.rs: names that such code sets once, to a string or a list of them
                // shell/written.rs: scripts a line writes and then runs
                // shell/variables.rs: what a line gives its variables, and the paths they spell
                // shell/functions.rs: what a line's functions print, and the arguments they run
                // shell/elsewhere.rs: scripts for a container or another machine
                // shell/order.rs: which commands have surely run before a later one (`Parsed::ran_before`)
                // shell/zsh.rs: zsh's `(e)` flag and the glob qualifiers that run code
pub fn plugin_data_dir() -> PathBuf;                            // datadir::data_dir().path
pub fn project_dir(cwd: &Path) -> PathBuf;
```
Never panics; `Unknown` on failure.

`shell::parse` reads what the line spells out, each text once. What a shell gets as its script (`-c`,
`eval`, a here-string, a pipe, a launcher's quoted line) is read with the line's variables, lists and
literal substitutions in place. Code that still expands is left to the gates: in the command's words
(`bash::dynamic_script`) or in `Parsed::opaque_shell_scripts`. A script that a decoder prints
(`base64 -d`) is listed in `Parsed::decoded`, also when it goes through a file. The commands in a group,
a subshell, a loop or a function read what the whole has on its standard input (`… | (cd app && sh)`,
`while read -r c; do eval "$c"; done <<EOF`).

`Parsed::steps` holds the line's commands, its assignments and the scripts inside it in the order they
run (`Step`). `gates/targets.rs` walks it, to judge each command with the directory and the variables it
sees.

It does not follow:

- positional parameters that nothing on the line gives (a script's own `"$@"`), `${c:-cmd}`, one
  element of an array (run as code or as the program, it sets `Parsed::unread_code`), an alias
  defined before the line, which would need state kept between calls (`set -- cmd; "$@"`, `bash -c
  '"$@"' _ cmd`, `printf -v`, `trap 'cmd' EXIT`, a lookup in the program word, `$(which env) cmd`,
  and an alias the line defines, `Parsed::aliases`, are read: a zsh global one wherever it is a word,
  and the word after one whose text ends in a blank; inside its own text an alias stands for nothing
  more, `Parsed::expanding`);
- a function called before the line defines it, or one that keeps its arguments in a list first;
- a pipe into a shell when the line spells out only a part of what it carries;
- a here-document whose body starts after the subshell that opens it has closed: the body is read as
  code;
- what an interpreter's own code does with its input (`python3 -c 'os.system(sys.stdin.read())'`);
- a list that is filled from standard input (`mapfile -t cmds`);
- the directory a here-document runs in (`pnpm --filter app exec bash <<EOF`);
- in zsh, the `(e)` flag, a glob qualifier that runs code, a flag on the program word and a split in
  double quotes: they set `Parsed::unread_code`, on which the on-chain gate asks whatever the line
  names (`$=X`, `${=X}` and `=(cmd)` are read as `$X`, `${X}` and `<(cmd)`, and the short forms
  `for ((…)) cmd` and `if [[ … ]] cmd` as running `cmd`: `Lexer::closed`);
- a subscript that bash's arithmetic expands in a value from elsewhere (`read x < f; echo $((x))`).
  One in a value the line spells out (`x='a[$(cmd)]'`) has its substitutions read as commands that may
  run (`subscript_commands`), wherever the line reads the variable;
- an ssh config file that the line writes before `ssh -F` reads it, and what a config pulls in with
  `Include`;
- a process substitution inside a double-quoted `${…}`, which bash does not run either (one in an
  unquoted `${…}` is read: `Lexer::scan_braced`);
- a brace sequence (`{1..3}`), and a brace list larger than `brace_words` expands (it sets
  `Parsed::unread_code`). Smaller lists are expanded as bash expands them, in the program's place
  (`{solana,balance}` is `solana balance`) and among the arguments (`gh {repo,delete} o/r`);
- lists whose words, each value counted (`L+=(…)` gives `L` its words again), pass `MAX_LIST_WORDS`
  (64 Ki, `Parsed::list_words`): the parse is `too_deep`, which the Bash gate asks about. A list
  appended to under conditions holds each word once (`variables::merged`), so the words grow with the
  appends, not twice per append.

`busybox APPLET …` and `toybox APPLET …` are read as a wrapper around the applet (`runs_applet`), so
every gate judges the applet as typed; their own options (`busybox --list`) and a bare `busybox` stay
theirs.

A script the line writes and runs counts for value-moving solana-family commands and for what it
decodes into a shell. Where the line spells out the text written to a file it names and a shell runs
that file (`bash x.sh`, `source x.sh`, `./x.sh`, `sh < x.sh`), the text is parsed as the shell's script
(`written::read_back`), so its commands are the line's own for every gate. Interpreter code counts as the writer, too: its strings are the text of the files it
names, and of the file or the shell that its output goes to. Of a makefile, a justfile and the scripts of a
package, the target that runs counts when it names mainnet. An edit in place by `sed -i` is not read.
Behind a launcher (`find -exec`, `parallel`, `entr`, `script`) a shell, a solana-family command and a
quoted line count. Behind a program no list names, a shell counts, and a solana-family command that names
mainnet or is complete (`--` before it, an amount, an address, a file). In a container only one that names
mainnet counts, and on another machine or in a virtual machine of this one (`multipass exec`, `limactl
shell`, `lima`, `orb`, `orbctl run`, `colima ssh`: `elsewhere::MACHINES`) one that names no test cluster. The
machines of `orb`, `orbctl` and `colima` share this machine's home folder (`elsewhere::Place::Shared`), so
their command is also parsed as the line's own, with `Parsed::machine` set: a `sudo` or `doas` there is not
one of `Parsed::wrappers`, OrbStack's `mac` runs its command here, and `Parsed::runs_in_machine` tells the
system and kill guards which commands act on the machine itself (power, devices, signals) rather than here.

Files a line runs without spelling out their text are read by `gates/bash/ranfiles.rs` when they lie in
the session's project or a temporary folder and are new or changed since the last commit: the content
against the blob `HEAD` holds at that path, read with `verify::gitobj` (git is never run; every doubt
counts as changed). These are the script files a line runs, in its scripts or in an `Anchor.toml`
command: an interpreter's (`fetchexec::script_file`), and a file run as a program whose `#!` line or
extension says Python or Node (`ranfiles::ran_script`); and the test files a test runner of an
`Anchor.toml` command runs (`bash::anchor_commands`). Python and Node code is judged by the exfil gate as
the same code given with `-c` or `-e`, for code that signs or sends on mainnet, and for a credential path
it names (`creddump::code_path_deny`; a Solana keypair only when the code can send it: a line naming it
sends, or its text, followed use by use (`ranfiles::key_sent`, `envread::calls::sends_key_text`), reaches
a request or a program that sends it, where a keypair loaded from it signs and keeps it unless its secret
is taken, a message signed with the secret keeps it, every program started with the path is judged by
its command line rebuilt with it (`ranfiles::rebuilt_line` by the call's `Form`, its later arguments
read by `given_as`; `rebuilt_template` for zx's and Bun's `$`; given the path, not the key's text:
`gives_the_path`), typed through both hooks' pipelines (`ranfiles::typed_line_verdict`, `both_hooks`)
in the session's folder and the one the code names (`ranfiles::folder_of`, `changed_folder`,
`CliLines::placed` and `CliLines::refuses`, the stricter). A deny or ask counts as sending the key,
except that a fully known Solana CLI signing with it keeps an ask for an action on a known test cluster
in every possible working folder. A fully known Solana CLI that gets no opinion also keeps the key (a list or options the
code changes before the start are not known: `ranfiles::changed_after`, `reads_only`), a file the key's
text is written to sends it (`calls::Place::Written`), and a loader or signing
call counts only when bound to its library and not defined by the code (`ranfiles::Signers`: a loader's
name comes from any Node package or a Python SDK in `PYTHON_SDKS`, a signing call's from
`SIGNING_LIBRARIES`; `trust_of`); and not when every use of it is an existence or metadata check, in a
script or typed: `ranfiles::only_checked`). The wallet is also followed across the new or changed
modules of the script's own that it imports (`ranfiles::local_modules`; `envread::calls::Modules`, whose
`files` keep each module's names its own), through every spelling of its path
(`ranfiles::other_spellings`), from a keypair a library loads from the default wallet without naming it
(`ranfiles::default_loaded`, `Key::Default`), held through `provider.wallet.payer`
(`ranfiles::keypair_end`), its public key public (`calls::past_holders`), and into a keypair that a
function or a class's method of the code returns, to the callers that call it on its class or object
(`ranfiles::returned_by`, `method_around`, `given_by`, `owner_of`), and in what holds a keypair: a
wallet, a provider, a Umi signer, identity or payer (`HOLDS_THE_KEY`), or the Umi context a plugin
holding it is installed in (`umi.use(…)`), followed in the variables that get it, with `umi.identity`
and `umi.payer` holding it (`KEYPAIR_MEMBERS`; `ranfiles::held_keypair`). A command of zx's or Bun's `$`
and Deno's `Deno.Command` and `Deno.run` are programs the code starts (`Starts::with_templates`, zx's
`$` where the code imports it or `zx/globals`, and as the global in a script a zx runner runs or with a
zx shebang, `ranfiles::zx_shebang`, unless the script makes its own; `may_send`), and a script zx runs is
read as Node (`ranfiles::zx_script`). A list made of a literal is read as its words
(`ranfiles::split_words`, `shlex_words`). A destructuring of a keypair or of what holds one binds each
member as member access does (`ranfiles::destructured_keypair`, `calls::KeyUse::Parts`). In gate-bash,
typed code whose program starts are all known gets their lines' verdict in place of the ask about
code it cannot read (`bash::typed_code_verdict`, `ranfiles::typed_starts_verdict`, `program_starts`):
each line and all of them joined, only for the interpreter itself first on the line with no
variables, env file or preloaded module, only where the rest of the code changes no file
(`ranfiles::changes_files`) and starts no program another way (`starts_elsewhere`), and only for
starts whose environment is known (`Rebuilt::known_env`: `ranfiles::environment_of` puts the
variables a start is given on its line, `env_changed` scans the code for changes; a start with the
key whose environment is not known sends it). A name is known only where no later statement gives it
a value (`ranfiles::reassigned`). A test-hooks build reads the key follow's looked bound from
`SAFE_AI_SKILL_TEST_MOST_LOOKED` (`envread::TEST_LOOKED_ENV`). A folder made from the
code's own file is put in place by `CliLines` from the files the code is read from (`ranfiles::SCRIPT`,
`with_script`, `script_folder`; typed Node code is read from `[eval]` in the line's folder, typed
Python code has no file). Every program the code starts, whatever it is given, gets the default
wallet's guard alone where its line is known (`ranfiles::started_lines`, `starts_guarded`; typed code
through `creddump::typed_pieces` and `ranfiles::typed_started_lines` in `gates::wallet::scan`), and
`gates::wallet::launched` reads a binary that `yarn` or `pnpm` runs as the command itself, its folder
option as a `cd`. Every program start whose line is known and runs a Solana-family program
(`ranfiles::family_words`: `ON_CHAIN` and `creddump::solana_tool`) or a script file gets its line's
verdict through both hooks (`ranfiles::starts_judged`): an ask stays an ask on a known test cluster in
every folder the line may run in (`ranfiles::on_test_cluster`, with the Bash gate's own cluster
resolution, and never for a signer switch or a signer for any cluster), and is a deny elsewhere. In the
scripts a line runs (`inline_rules`) and in the code it types (`ranfiles::typed_starts_judged`). `ranfiles::line_verdict` follows lines judged inside one another to
`MOST_NESTED_LINES` (3) and `MOST_LINES_JUDGED` (128) for one start and the lines beneath it.
Past either bound (`ranfiles::Bound`), the outermost start asks and names the limit, denied headless.
A denial in the lines already read still stands. `fork` is a
start (`Form::NodeModule`: `node <module>`), and `.split(/ +/)` and `.split(/\s+/)` on a literal are a split on spaces, `.split(/s+/)` is not. A string literal stays on one line
of text while the code is read for starts, so a command a string only holds is no start; the strings of
`exec`, `eval`, `compile`, `Function` and `vm`, and a call on a literal import (`__import__('os')`,
`importlib.import_module('os')`), are read as code, and a Python method or declaration named like a
builtin is not.
`both_hooks` takes the files and payloads a line runs from `shellcmd::tier_verdict` alone. A key's follow spends its bound only on uses that go on (`calls::Budget::Uses`: 256 of them,
4,096 looked at in all) and answers `Followed::Unfinished` past it, which asks for the default wallet
(`ranfiles::default_wallet_verdict`) and counts as sent for a named one (`ranfiles::key_sent`). Code
that may make names at run time gets no loader or signing exemption
(`ranfiles::names_made_at_run_time`). `/* … */` comments, regular expressions (`calls::regexes`) and
postfix `++`/`--` are read before strings, and a place's statement starts after a line that doesn't go
on (`calls::statement_before`). Typed code is judged by `ranfiles::typed_keypair_kept` with its output
counted (`follows_key`'s `shows`: shown, written or in an unknown place, the key is sent;
`ranfiles::held_keypair` keeps a keypair only for its public key, a signature, or a call that shows
nothing and gives back something else), and the default-wallet loader's key it sends or shows by
`ranfiles::typed_default_sent` (`creddump::default_wallet_sent`).
Playwright's code runner's code is read as JavaScript as well (`mcpexec::page_verdict`: `other_verdict`,
its literals within a bound of their own, and the same code given to `node -e`).
Shell script files are read from Medium, headless or not (`ranfiles::reads`), for findings only
(`ranfiles::shell_finding`, #94): a send of a key file or secret by the send rules of typed commands
(`creddump::decide` denies, `secrets::decide`'s upload and POST rules, `exfil::decide_bash`), and an on-chain
action the on-chain gate refuses or asks about as typed at Relaxed (`bash::decide`, on the lines with a
Solana command and those that set its folder or variables); a finding asks at Medium and is denied at High
and headless. A long script is split into logical lines, here-document bodies left out, before any is parsed. Full parity, every gate as
typed through `ranfiles::ShellRun` and `shellcmd::recovered_verdict`, stays behind
`ranfiles::FULL_SHELL_PARITY`, which is off: a script holds every branch it may take, so its text
judged as one typed line asks about or refuses ordinary tool scripts at Relaxed (with it on, 10 of 12
solana-ai-kit commands; SECURITY.md states the limit). A file is read once a line and judged
once for each way it runs. Reading stops at 1024 files, 256 KiB a file and 1.5 seconds a line.

### `gate`
```rust
pub enum Scope { Transfer, Swap, Deploy, Authority, Destructive, SecretRead, Other }
impl Scope { pub fn label(&self) -> &'static str; pub fn from_label(s: &str) -> Scope; }

pub struct GateMeta {
    pub scope: Scope, pub amount_sol: Option<f64>,
    pub program: Option<String>, pub destination: Option<String>,
    pub hard_guard: bool,
}
impl GateMeta {
    pub fn new(scope: Scope, hard_guard: bool) -> Self;
    pub fn unknown() -> Self;   // Scope::Other, not a hard guard
    pub fn unreadable() -> Self;   // Scope::Other, hard guard (unreadable-payload asks)
}
```

### `audit`
```rust
pub struct AuditEntry {
    pub ts: u64, pub session_id: String, pub tool: String,
    pub classification: String, pub decision: String,
    pub reason: String, pub input_sha256: String,
}
impl AuditEntry { pub fn new(session_id, tool, classification, decision, reason, input_sha256) -> Self; }
pub fn sha256_hex(bytes: &[u8]) -> String;
pub fn append(entry: &AuditEntry, plugin_data: &Path) -> std::io::Result<()>; // rotates at MAX_AUDIT_BYTES
pub const AUDIT_FILE: &str; pub const PREVIOUS_AUDIT_FILE: &str; pub const MAX_AUDIT_BYTES: u64;
```

### `gates`
```rust
pub fn gates::bash::decide(command: &str, ctx: &Context, policy: &Policy) -> (Decision, GateMeta);
pub fn gates::bash::with_indirection_prefilter(decision, meta, command, cwd, policy) -> (Decision, GateMeta);
pub fn gates::secrets::decide(command: &str, cwd: &Path, policy: &Policy) -> Decision;
pub fn gates::read::decide_tool(tool: &str, input: Option<&Value>, cwd: &Path, policy: &Policy) -> ReadVerdict; // Decide | Rewrite
pub fn gates::read::decide_mcp_args(input: Option<&Value>, cwd: &Path, policy: &Policy) -> Decision;
pub fn gates::skill::decide(tool_input: Option<&Value>, cwd: &Path, dir: &DataDir, policy: &Policy) -> Verdict;
pub fn gates::tamper::decide_nested_claude(command: &str) -> Decision;                              // Deny | Ask | Defer
pub fn gates::mcp::decide(tool_name: &str, payload: Option<&serde_json::Value>, ctx: &Context, policy: &Policy) -> (Decision, GateMeta);
pub fn gates::tamper::decide_bash(command: &str, protected: &Protected) -> Decision;                  // Deny | Ask | Defer
pub fn gates::tamper::decide_bash_within(command: &str, protected: &Protected, budget: &mut Budget) -> Decision; // Deny | Ask | Defer
pub fn gates::tamper::decide_file(tool_input: Option<&serde_json::Value>, cwd: &Path, protected: &Protected) -> Decision; // Deny | Defer
pub fn gates::tamper::decide_bash_writes(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;   // content-aware Bash writes
pub fn gates::exfil::decide_bash(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;
pub fn gates::exfil::decide_mcp(tool: &str, payload: Option<&Value>, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;
pub fn gates::exfil::decide_webfetch(url: &str, prompt: &str, policy: &Policy, tier: Tier) -> Option<Verdict>;
pub fn gates::fetchexec::decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;
pub fn gates::publish::decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;     // package publishes, run by gate-bash-secrets
pub fn gates::gitguard::decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;     // git and gh, run by gate-bash-secrets
pub fn gates::gitguard::decide_git_config_risk(command: &str, tier: Tier) -> Option<Verdict>;                  // exec-capable config keys (tamper shares it)
pub fn gates::gitguard::inner_commands(command: &str) -> Vec<String>;      // `submodule foreach` / `rebase --exec` strings, re-judged by every Bash gate
pub fn gates::mcp::decide_name(tool_name: &str, tier: Tier) -> Option<Verdict>;   // NAME_RULES: refuse a tool by name from a tier up, before its arguments
pub fn gates::tamper::decide_nested_claude_flags(command: &str, tier: Tier) -> Option<Verdict>; // weakening flags, `claude mcp add`, `setup-token`, `plugin disable`
pub fn gates::configchange::decide(input: &Value) -> Option<Judgement>;    // ConfigChange: block a change that brings a disabling switch, or while one the session refused is there; Judgement::remember notes it
pub fn gates::configchange::record_baseline(session: Option<&str>, source: &str, cwd: Option<&Path>, homes: &ConfigHomes, dir: &DataDir); // SessionStart: note the switches the settings files hold
pub fn gates::shellcmd::tier_verdict(command: &str, cwd: &Path, policy: &Policy, dir: &DataDir) -> Option<Verdict>; // the shared Bash-command gate list
pub fn gates::encoded::expand(command: &str) -> Vec<String>;      // decoded payload texts
pub fn gates::encoded::decide(command: &str) -> Option<Verdict>;  // undecodable payload → Ask
pub fn gates::envread::decide_bash(command: &str, cwd: &Path) -> Option<Verdict>;   // env dumps
pub fn gates::containers::decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>; // container privilege guard, run by gate-bash-secrets
pub fn gates::kill::decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;       // broad process kills, run by gate-bash-secrets
pub fn gates::keyfiles::decide_bash(command: &str, cwd: &Path, tier: Tier) -> Option<Verdict>;         // git add / commit -a / stash -u|-a of a key file, via shellcmd
pub fn gates::sshdir::decide_file(tool_input: Option<&Value>, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>; // a file-tool write to ~/.ssh, run by gate-tamper and PermissionRequest
pub fn gates::sshdir::decide_bash(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;  // a Bash write to ~/.ssh, via shellcmd
pub fn gates::history::is_history(full: &str, homes: &[String]) -> bool;                                        // a history file, for secretpath::classify_with_homes
pub fn gates::history::decide_bash(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>; // a Bash command naming a history file, via shellcmd
pub fn gates::wipe::decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier, part: bool) -> Option<Verdict>; // catastrophic deletes, via shellcmd
pub fn gates::volumes::decide(command: &str, cwd: &Path, policy: &Policy, tier: Tier) -> Option<Verdict>;      // container volume cleanup, via shellcmd
pub fn gates::keyfiles::clean::loses_keys(command: &str, cwd: &Path) -> Option<String>;                 // env files and keys that a `git clean -X` removes, for gitguard
// gates::keyfiles::discard: whether a discard loses nothing. Off unix, a tracked file is compared with
// its index blob (at most 4 MiB) after git's line-ending conversion (discard/eol.rs: core.autocrlf and
// the text/eol/crlf attributes, read without running git; a filter, ident, working-tree-encoding or
// LFS pointer, and anything eol.rs does not read, compare byte for byte); on every system each folder
// above a tracked file must still be a folder (real_folders).
pub fn gates::keyfiles::session_notice(cwd: &Path, plugin_data: &Path) -> Option<SessionNotice>;       // SessionStart notice (bounded sweep), once per project and finding set
pub fn gates::permreq::decide(tool: &str, tool_input: Option<&Value>, permission_mode: Option<&str>, cwd: &Path, policy: &Policy, dir: &DataDir) -> Option<Value>; // PermissionRequest answer
pub fn report::session_start(dir: &DataDir, session_id: &str, cwd: &Path, now: u64) -> Option<String>; // start marker + recap line
pub fn report::session_end(dir: &DataDir, raw: &[u8], now: u64) -> Option<SessionReport>;              // writes reports/<sid>.json
```
> `secrets`/`read` return only `Decision`; `main.rs` wraps them in a `GateMeta` with
> `scope = SecretRead, hard_guard = true`.
> `gitguard` is in the `shellcmd` list, so `gate-bash-secrets`' tier verdict runs it, and its
> `inner_commands` strings go back through `shellcmd::inner_verdict`, the same path decoded
> payloads take. The parser reads what git hands a shell too (`gitguard::shell_lines`), as it reads
> `sh -c`'s, so each gate sees it where the line runs it. `mcp::decide_name` runs first in `gate-mcp`, as a hard
> guard. `tamper` also owns the `Surface` table (code-on-next-build files, managed settings,
> a project's `.safe-ai-skill/`, and at High the user-scope `~/.claude` policy surface), applied
> by `decide_file_content_at` and `decide_bash_writes` with the tier. `gate-config` compares the
> switches `tamper::settings_disable_reasons` and `firewall::guard` find in the settings files with what
> is on in the session (`configchange.json`, MAC'd, trusted data dir only, the last 128 sessions) and
> answers `{"decision":"block",…}` when the changed file brings one, or when one this session refused is
> still in any file, because Claude Code re-reads them all with the next change it accepts. What is new
> in another file and was never refused came from Claude Code's own menus, which run no hook in their
> session; only for a file that changed within the last 10 seconds is the answer of its own hook waited
> for. The answer is written before anything takes a lock, at the latest after 8 seconds
> (`Unfinished::Settings`), and one that could not be noted leaves the session strict
> (`configchange::unanswered`). Claude Code discards the rest of a `ConfigChange` hook's answer, so what
> the user has to know waits in `told.json` (`told::leave`) until `pending-notice` or `prompt-guard`,
> which are shown, brings it (`told::take`), and is dropped when it is no longer so (`told::let_in`,
> `told::turned_down`). A subagent's hooks are not shown, and take nothing. Nor is the message of a
> `SessionStart` after `--continue`, `/resume` or `/branch` shown beside `additionalContext` (2.1.330): there
> the next prompt brings it. When the process goes on with another session, `session-end` names the
> ended one in a plain file (`configchange::goes_on`: it has little more than a second, and takes no lock),
> and the next one takes over its note and messages (`configchange::record_baseline`, `told::adopt`). Else
> what was undone and nobody saw is for the next session there (`told::end`). `record_baseline`, called
> from `verify session` before the agent acts, gives a new process what is in the files, and
> `configchange::settle` adds at each prompt what the user chose in a menu since. The shared file of a
> worktree the session moved to (`Session::moved_to`) counts as changed, over what is on of the one at
> the start. Without a note only the changed file is judged and every switch counts. It has no previous text, so it cannot see a removal, except from the sandbox block:
> `firewall::guard::Managed` has the record of what that holds, for `gate-config`, which puts a loss
> back (`Blocked::loss`), and for the content-aware checks of `tamper` (through
> `ConfigHomes::session`). `firewall::client` reads a settings text as Claude Code does, and
> `firewall::carveout` a path in the sandbox lists as its sandbox does. `fetchexec` reads
> `Cargo.toml`/`Cargo.lock`, `go.mod` and the Python manifests for its High rules. `credpaths`
> adds the stores that environment variables move (`ENV_STORES`, rebuilt only when one of
> those variables changes) and a hard-link check by device and inode.
> `containers` and `keyfiles::decide_bash` are two more entries of the `shellcmd` list
> (run on inner commands too, and by `PermissionRequest` and the MCP runners), so they inherit its
> headless post-processor and its Codex and opencode reach. `containers` reads compose files
> (512 KiB cap) and judges services as it judges flags. `keyfiles` never runs git: it reads the
> index through `verify::gittracked`; its SessionStart sweep is capped at depth 8, 20,000
> entries, 64 content sniffs and 250 ms (the tracked-file pass shares that budget, then judges
> by bare name), and `session_notice(cwd, plugin_data)` returns a `SessionNotice { user, model }`
> reported once per project and finding set (`tips/keyfiles-<project hash>`); `verify session`
> prints only `user`. `DOMAIN_PACKS` is the (empty) slot a domain pack
> fills with its own key-file patterns.
> `permreq` is the `PermissionRequest` gate (`gate-permission`, `onFailure: block`). It does not
> go through `gate::decide` or `relax::apply`: it calls the PreToolUse gates' decision functions
> itself, keeps only hard-guard results (a deny, or an ask whose `GateMeta` is not grantable),
> and answers `hookSpecificOutput.decision.behavior = "deny"` when the session is unattended
> (headless, `dontAsk`, unknown mode) or a gate denies in `auto`/`acceptEdits`/`bypassPermissions`,
> else a `systemMessage` warning or nothing. It never emits `allow`. Its gate `Context` is built
> with `Context::build_in` in the data dir the hook resolved, so a test with an unresolved dir
> stores nothing. Its denies are audited as
> `permission_request`.
> `report` runs on the SessionStart and SessionEnd hooks only, never on a gate path. `session-end`
> prints nothing (Claude Code discards SessionEnd output and allows it 1.5 s) and always exits 0;
> the SessionStart recap travels in `systemMessage` only.
> `tamper` is the self-grant tripwire: `secrets::decide` runs `decide_bash_within`
> first (with the hook payload's `cwd` as the session directory), sharing one work `Budget`
> (units plus a 2 s deadline) with its own scan; exhausting it asks ("command too complex to
> inspect"), never no opinion. `gate-tamper`
> (`Write|Edit|MultiEdit|NotebookEdit`) runs `decide_file`, audits as `tamper`, and skips
> `relax::apply`.

### `firewall`
```rust
pub fn firewall::run(cmd: &Command, ctx: &Ctx) -> Outcome;          // Ok | Drift | Park | Error
pub fn firewall::parse_args(rest: &[String]) -> Result<Command, String>;
pub fn firewall::asked_at(dir: &DataDir, cwd: &Path, home: Option<&Path>) -> Asked; // who asks for which tier; Asked::tier is the block's (Ctx::effective)
pub fn firewall::apply_confirmed(dir: &DataDir, payload: &Value, home: Option<&Path>, now: u64) -> Result<String, String>;
pub fn firewall::sync::run(input: &Input) -> sync::Outcome;          // what the hooks do: start, raise, restore, offer, park a lowering
pub fn firewall::guard::Session::weakens(&self, path: &Path, before: &str, after: &str) -> Option<String>; // how a settings write weakens a block
pub fn firewall::client::settings(text: &str) -> Result<Json, String>; // the settings in a file, or why Claude Code ignores it
pub fn firewall::domain::load(root: &Path, solana: bool) -> Loaded;  // the domain exceptions in force, from the embedded baseline and the project's packs; with Solana on, the project's mainnet hosts too
pub fn firewall::domain::project_hosts(root: &Path, data: &SandboxData) -> (Vec<String>, Vec<PathBuf>); // the hosts closed by name at Relaxed, and the files to watch
pub fn firewall::domain::read_cli_config(path: PathBuf);             // the binary names the Solana CLI config once; a library caller reads none
pub fn firewall::domain::add_cli_config(loaded: &mut Loaded, path: &Path); // that config's json_rpc_url and websocket_url hosts
pub fn firewall::homedirs::make(home: &Path, macos: bool, is_installed: &dyn Fn(&str) -> bool); // the folders that tools can't make inside
pub fn firewall::take_back(dir: &DataDir, cwd: &Path, home: Option<&Path>, now: u64) -> Option<String>; // tier Off: the block written at Off, and what to say
```
The module writes the sandbox block and permission denies a plugin cannot ship into the project's
`.claude/settings.local.json`. `rules.rs` holds the generic per-tier tables (`RULE_SET_VERSION`)
ported from the kit; `domain.rs` reads the domain exceptions as data, and at Relaxed closes by name
(`SandboxData::deny_domains_at_relaxed`) the mainnet hosts the project's env files and `Anchor.toml`
(three folders deep, past no dependency or build folder) and the Solana CLI config name under a
domain that is open at Relaxed but holds closed hosts (Helius's, Triton's, Syndica's, extrnode's),
hostname only, a host the cluster reader names mainnet by itself; `merge.rs` adds and removes
only the entries the record names and keeps user rules; `json.rs` edits the file preserving key
order and indentation.

- **Where** (`target.rs`, `gitlink.rs`). The file is the one Claude Code reads (checked live on
  2.1.330): at the repository root, for a linked worktree at the main checkout's, otherwise where the
  session started. `.git` files and `commondir` are writable from the sandbox, so a git directory
  outside the checkout counts only when it names the checkout back (a worktree's `gitdir`, a
  submodule's `core.worktree`).
- **Writing** (`mod.rs`). It never writes `sandbox.enabled: false` (Off removes the key), writes
  atomically, and refuses a symlinked `.claude` or settings file. The text is read again just before
  the rename, and merged anew when it changed. A file it creates is put into `info/exclude` first.
- **The record** (`record.rs`): tier, rule-set version, entries, scalars, the hash of the generated
  block, the directory it is about (`place`), the tier the project's policy named last (`project`,
  read from `kit` as engines up to 1.3.7 wrote it), and `accepted`, the
  tier the project's files asked for when the user confirmed a lower one. A `chosen` that a pre-release
  build wrote is ignored: the block at Relaxed it kept `sandbox.enabled` out of is out of date by its
  hash and gets the key at the next start. One MAC'd state file per
  settings file, read and written under a lock of its own, never a key in the settings. While an
  older block is replaced the record owns both blocks and has no hash, so that an interrupted write
  is finished and a failed one put back. A block without a record is told by its content
  (`recognised`): the highest tier most of whose own entries are there, apart from those the next tier
  leaves out again.
- **Which tier** (`asked.rs`). The user's choice in `tier.json`, the `tier:` of the project's
  `policy.yaml` in the checkout that holds the settings, the `policy.yaml` the session's hooks use,
  and a linked worktree's own. Not the
  environment, and not the High the hooks fall back to without a readable `tier.json`: the block
  outlives the session.
- **The hooks** (`sync.rs`). `verify session` and the `FileChanged` hook (`firewall-sync`) call
  `sync::run`, and so does `gate-config` after a block, to put back what was lost. A first block, and
  taking over one without a record, need consent (`first_tier`): any tier but Off (`by_itself`) of the
  checkout that holds the settings file, in any project. Neither while a settings file says
  `sandbox.enabled: false` or the file is in git's index. The plugin option at `on`
  (`CLAUDE_PLUGIN_OPTION_SANDBOX`) is consent at any tier, overrules both and gives way only to a project
  policy that says Off where the user chose no tier; at `off` there is none. A block that doesn't own
  `sandbox.enabled` has the guard judge no `sandbox.enabled: false` elsewhere (`Managed::turns_on`). Why
  there is no block (`offer`), a first write that failed and a pack's notes are said
  once per project (`tips/firewall-<hash>`, as `env`'s and `keyfiles`' tips are). What a first write
  said in a session nobody reads (`claude -p`) waits in `told` for the next session in that folder.
  Raising applies at once, up to
  what the user chose and what the project's files ask for beyond `accepted` (a tier the project's policy
  raised is a new ask). A lowering the project's policy asks for becomes a `PendingKind::Firewall` request, one
  per interactive session, which waits a day for the user (a `FileChanged` message is only a brief
  notification). A hook stores no tier and runs no process.
  At the hooks' tier Off none of this runs. SessionStart, and `prompt-guard` after a confirmation
  that puts the tier at Off, call `take_back` instead: it writes the block at Off, as a confirmed
  `apply off` does, records nothing as accepted, so the next session start at a higher tier brings
  the block back, and returns `None` where no block of the plugin's is in force or the data dir is
  untrusted. Under Codex and opencode nothing is taken back.
- **Folders in the home** (`homedirs.rs`). The block opens what package managers keep there, but a tool
  can't make such a folder inside: Linux opens only what exists when a command starts, and a Mac keeps a
  folder from being made when it isn't open itself or holds a closed file. So after a sync, an `apply` and a
  confirmed request `main.rs` makes the missing ones, for the programs on `PATH` (`sandbox::on_path`), below
  `HOME`, which is what `~` in the settings is for Claude Code. The library takes the home from its caller,
  since tests run it in their own process. A test keeps the list to folders the block opens, with nothing
  closed in or around them but cargo's files on a Mac.
- **Places held in the project** (`folders_in_place` in `rules.rs`, Linux and WSL2). While a command runs the
  sandbox runtime puts something where a closed path doesn't exist: `/dev/null`, which git can't add, or an empty
  folder when another closed path lies beneath. So the block closes one beneath each name that the runtime and
  Claude Code (2.1.330) protect in the project. That is a rule of the runtime (0.0.83), not of the docs, and
  `scripts/sandbox-check` watches it. `.claude/settings.json` is left out: Claude Code takes the end of a folder
  there for a deletion, runs the `ConfigChange` hooks and reads the settings again. Relative entries count from
  the folder the session was started in, the others from the project's root. Both checked live, as is that a
  subagent's own worktree has the names protected too, where no entry reaches. A pattern in `info/exclude` can't
  help the commands that remove folders (`git clean -d`, and `git stash -u` after it): one that hides the empty
  `.idea` hides a real one, and a negated one undoes the user's own global ignore file.
- **The guard** (`guard.rs`, `client.rs`). Records are looked up by the file that is written, not only
  by where the session started, since Claude Code settles at its start which file it reads. A change
  weakens a block when the file then lacks one of its restrictions, when Claude Code ignores the file
  (`policy/settings-types.list` has the values it takes and `client/hooks.rs` the hooks, both compared
  with `claude doctor` on random files), or when a settings file the session reads undoes the block
  (`switches`; an `allowRead` counts over a credential store the block's tier closes, `rules::closed_reads`,
  and a session notes what would count at a higher tier too, so that a raise makes none of it new).
  Where a setting has more rules than that (`client::unclear`), an agent's new value asks.
  Live on Claude Code 2.1.330: a settings file
  rewritten mid-session re-configures the sandbox of the running session, a ConfigChange block stops
  that until the next accepted change of any settings file, and the local file's `enabled: true`
  outranks a `false` in the project's.
- **Domain data** (`domain.rs`). `policy/builtin-solana/sandbox.list` is embedded and is the
  baseline. A project pack (`.safe-ai-skill/packs/<id>/MANIFEST` and `sandbox.list`, pack format
  1.0) adds denies, narrows the exceptions, and has any exception the baseline lacks held with a
  note; an invalid pack is ignored whole, and so is one beyond 512 sandbox records in a project's packs
  or 512 bytes in a record, each of which becomes a line of the settings file. That is the interim
  rule until the pack loader can confirm a pack with the user.
- **Relaxed alone** (`rules.rs`). `plan` opens there what fails inside on an ordinary machine: commands
  that need a login, a daemon, a browser, other processes or a file the sandbox protects
  (`excluded_at_relaxed`, and `[exclude-commands-at-relaxed]` of the domain data), the hosts an install and
  a build load from (`OPEN_HOSTS`, GitHub's among them), and on macOS the trust service and Claude Code's temp
  folder for Unix sockets (`MachineInputs::claude_temp`, from `CLAUDE_CODE_TMPDIR` as Claude Code hands it to hooks). Solana's mainnet
  RPC hosts are closed at every tier, and devnet's and testnet's from Medium on (`[deny-domains]`, whose records may
  name the tier they start at), so that a script fails before it sends instead of sending from inside, where no
  gate reads it and web3.js 1 can report a landed transaction as failed; on a test cluster that costs nothing. Two settings stand at every tier: Node's use of the proxy
  (`env.NODE_USE_ENV_PROXY`, the one scalar that is a text), and on macOS the service that tells of file
  changes (`FILE_WATCHER`). A command that has a form which works inside is
  listed by the forms that don't, since outside it goes through the permission prompts. Claude Code
  (2.1.330) takes a call out only when the entries cover every command in it, and never one with a `cd`.
  No entry may fit any command, or `guard.rs` would call the block a weakening of itself (a test checks
  that). The scalars that restrict nothing (`OPENING_SCALARS`) are the user's to change: another value is
  no drift, and nothing puts it back.
- **`apply`, `show`, `check`.** Lowering parks a request too. `json.rs` reads a repeated key as its
  last occurrence, as Claude Code does; `apply` refuses a file that repeats a managed key
  (`duplicate_keys`). `check` exits non-zero on drift (`not-applied`, `tier`, `absent`,
  `overridden`, `rule-set`, `record`, `duplicate-key`, `ignored`, `opened`). At High the output carries a caveat: Claude
  Code ignores repository `allowRead`/`allowWrite`, and counts `settings.local.json` as repository
  settings outside git or when tracked.
- **Rule sets.** 2 writes the project root and the repository's `.git` as absolute paths
  (`MachineInputs`, `Target::git_dir`) and retires the relative `.git` entry (`RETIRED`, still owned
  until removed). 3 sets `sandbox.failIfUnavailable` at High, where the OS has a sandbox, closes
  the logins of the cloud CLIs from Medium on (`SB_CLOUD_LOGINS`), takes the Solana exceptions from
  data, opens what package managers keep in the home folder (`SB_TOOLCHAIN_WRITE`), retires `~/.cargo` for its
  parts except on a Mac (`SB_CARGO_PARTS`), has folders hold the places of protected names on Linux, and has the
  exceptions of Relaxed alone. It closes, at every tier and by name, where programs on the `PATH` come from
  (`SB_ON_THE_PATH`; `~/.avm/bin` and Solana's `install` folder in the domain data's `[deny-write]`), and retires
  the open `~/.avm` and `~/.local/share/solana`: `git push` and others leave the sandbox by themselves, and a
  program put before them there would run outside. The installers leave at Relaxed (`DAILY`,
  `[exclude-commands-at-relaxed]`).

### `redact` / `promptguard`
```rust
pub fn redact::scrub(text: &str) -> Option<String>;
pub fn redact::scrub_response(response: &Value, values: &[KnownValue]) -> Option<Value>;
pub fn redact::scrub_env_lines(text: &str) -> Option<String>;   // env-dump value blanking (Bash output)
pub fn redact::is_secret_env_name(name: &str) -> bool;          // shared with gates::envread
pub fn promptguard::check(prompt: &str) -> Option<String>;
```

Seed phrases are found by `seedphrase::find` (behind `redact::find_seed_phrases`, shared with
`promptguard`), which uses `bip39`: the embedded official English wordlist
(`src/bip39_english.txt`), the mnemonic checksum, and the published mnemonics that
`promptguard` and the output scrub let through (`bip39::is_published_mnemonic`: the BIP-39
test vectors and the Hardhat/Anvil and Truffle dev-chain defaults).

`cmd_redact` reads `tool_response` (up to `redact::MAX_SCAN_BYTES`, larger passes unchanged),
scrubs literal values from the project's env files (`env::values`: a secret by its name and its looks,
`redact::is_secret_value`, or by its looks alone, `redact::looks_like_secret`; a base58 public key only
under the name of a secret or a seed or for an `@sensitive` schema item, `redact::is_base58_pubkey`; a
plain path, `redact::is_plain_path`, only for an `@sensitive` item) and the pattern classes, and answers
in the tool's own shape. In large folders `env::values::walk` avoids classifying every file name
in full. `secretpath::may_be_env_name` retains possible env names, including `.env` and
`.dev.vars` forms and names whose normalization may expose one (a backslash, `$` or leading
`~`). The same search supplies literal env values to the upload checks.
The parts are in `redact/`: `names.rs` (what a name says about its value,
`naming`), `literal.rs` (whether a value is a secret, by its name and where it stands, `Source`),
`pairs.rs` (finds the values of names in Bash output), `code.rs` (tells code from values), `urls.rs`
(credentials in URLs and connection strings), `tokens.rs` (token formats), `pem.rs` (private-key
blocks), `flags.rs` (a password option's value on a command line), `sql.rs` (the password a SQL
statement sets), `terraform.rs` (what `terraform output` prints of a secret output). `redact::contains_key_material` (the `.env.schema` guard and the exfil tripwire) keeps a
narrow table of names of its own (`names_secret_value`).
Byte arrays follow the base58 rule: `redact::has_key_array` (output scrub, `promptguard`)
takes a keypair or a key-named array only, while `find_keypair_array` keeps the wide 32/64-int
shape for `contains_key_material` (the exfil tripwire and the `.env.schema` guard).
`redact::scrub_tool_response` also picks the env-line pass for each result: the whole
`scrub_env_lines` pass for Bash output of an env dump, an env-file read, interpreter env access,
an environment-printing program or a command the parser cannot read, and for a Read, Grep or MCP
call on tool output Claude Code saved under `<config>/projects/<project>/<session>/tool-results/`; a
pass that blanks the secret itself and keeps the code around it (`Source::Output`) for other Bash output; none for Bash output that only prints env templates (`reads_only_templates`) and
for other tools.

### `refusals`
```rust
pub fn record(dir: &DataDir, refusal: &Refusal, now: u64) -> bool;   // false: not stored
pub fn take(dir: &DataDir, viewer: &Viewer, now: u64) -> Option<String>; // told once
pub fn any_waiting(dir: &DataDir) -> bool;                              // fast path
pub fn session_over(dir: &DataDir, session: &str, now: u64);           // SessionEnd
pub fn phrase_call(tool: &str, input: Option<&Value>) -> String;       // "the command `…`"
pub fn short_reason(reason: &str) -> String;                           // first clause
```
Claude Code shows the person no message of a hook that runs in a subagent or background agent,
of a `PermissionRequest` hook or of a `ConfigChange` hook (live runs, 2.1.330). So `main.rs`
records every refusal: a PreToolUse deny (`emit_gate`, also for the unreadable-input and tamper
paths) and a `gate-permission` deny. A `gate-config` block goes through `told.rs` instead, which
also takes back what a later change lets in; what a headless run or a session that ended first kept
out waits there for the next session to begin in its directory (`told::leave_later`, `told::end`). A deny in the main conversation then
takes what waits for its session into its own `systemMessage`; the others wait for
`pending-notice` (PostToolUse on Bash, Agent and Task in the main conversation), `prompt-guard`,
or `verify session` (not after `resume`/`fork`, nor in a subagent). A refusal of a headless run
is told in its own output and kept (`later`) for the next interactive session; `session-end`
hands what a session did not tell to the next one. Repeats of one call (`tool_use_id`, or the
same call text within `REPEAT_SECS`) are told once. A deny emitted by the deadline or panic
path carries no message, and nothing is stored in an untrusted data dir (a main-conversation deny
is then told beside it with `said_now`). Codex and opencode get none of it.

### `spend`
```rust
pub struct spend::SpendLedger { pub day: u64, pub total_sol: f64 }
pub fn spend::record_and_check(plugin_data: &Path, sol_amount: f64, policy: &Policy) -> Decision;
pub(crate) fn gates::bash::cost::deploy_cost(program: &str, argv: &Argv, cmd: &SimpleCommand, parsed: &Parsed, cwd: &Path, price: u64) -> Option<f64>;
```

MCP swaps record their output mint as the call's program (and as its destination when the payload
names none), so a `swap` grant limited with `--programs` or `--to` matches it. A deploy's SOL
amount, which a `deploy` grant's caps count (#89), is `gates::bash::cost::deploy_cost`: the rent the
command leaves locked at `RENT_LAMPORTS_PER_BYTE` (6,960, the highest rate a cluster has used) with
`ACCOUNT_OVERHEAD` (128 bytes) per account, the fees of its writes (`WRITE_BYTES` = 900 bytes of
program each, two signatures, the line's compute-unit price) and of two more transactions, times the
attempts `--max-retries` allows; a program file it cannot read, or that the line may write first,
counts as `MAX_ACCOUNT_BYTES` (10 MiB). `None` (no bound: `anchor migrate`, an `anchor deploy` after
a command that may write files, a `--max-retries` that is no number) makes the deploy a hard guard.
A grant (`Grant::permits_amount`) covers nothing that carries no amount, for every grantable scope.

### Relaxation
```rust
// grants — grants.json is a statefile envelope
pub struct grants::Grant { pub id, pub scope: Scope, pub programs, pub to, pub max_tx_sol, pub budget_sol,
                           pub spent_sol, pub expires_at: u64, pub danger: bool }
pub struct grants::Grants { pub grants: Vec<Grant> }
pub struct grants::GrantRequest { pub scope, pub for_secs, pub max_tx_sol, pub budget_sol, pub programs, pub to, pub danger }
pub const grants::GRANTABLE_SCOPES: [Scope; 3];   // transfer swap deploy
pub fn grants::grantable_scope(label: &str) -> Result<Scope, String>;   // `other`/unknown → Err; authority, destructive, secret_read → Err naming the hard guard
pub fn grants::Grant::is_inert(&self) -> bool;     // scope outside GRANTABLE_SCOPES (a 1.3.0 authority/destructive grant): never matches
pub fn grants::load(dir: &DataDir) -> Loaded<Grants>;
pub fn grants::live(dir: &DataDir) -> Grants;       // Valid AND dir.trusted, else empty
pub fn grants::save(dir: &DataDir, grants: &Grants) -> Result<(), EngineError>;
pub fn grants::add(dir: &DataDir, grant: Grant, now: u64) -> Result<bool, EngineError>;
pub fn grants::find_match<'a>(grants: &'a Grants, meta: &GateMeta) -> Option<&'a Grant>;
pub fn grants::debit(dir: &DataDir, grant_id: &str, sol_amount: f64) -> Result<(), EngineError>;

// tierstate — tier.json is a statefile envelope (see "Tiers, sandbox state, headless and shared lists");
// `mode` is a deprecated alias shim over it, and the pre-tier mode.json is converted once by migrate

// relax — called by main.rs after every gate, and by prompt-guard
pub fn relax::plan<'a>(natural: Decision, meta: &'a GateMeta, policy: &Policy, dir: &'a DataDir) -> (Decision, Option<GrantMatch<'a>>);
pub fn relax::GrantMatch::debit(self) -> Result<GrantDraw, Decision>;  // charges once; Err is the original ask
pub fn relax::apply(natural: Decision, meta: &GateMeta, policy: &Policy, dir: &DataDir) -> Decision;  // plan + debit at once: unreadable input, prompt-guard
pub fn relax::confirm_prompt(dir: &DataDir, prompt: &str, now: u64) -> Option<ConfirmOutcome>;

// spend — spend.json is a statefile envelope; SpendLedger::load repairs a deleted/tampered one
pub fn spend::ledger_state(plugin_data: &Path) -> LedgerState;  // Valid | Fresh | Deleted | Tampered

// migrate / notice — SessionStart
pub fn migrate::run(dir: &DataDir, now: u64) -> Vec<String>;      // 1.0 → envelopes, once
pub fn notice::loosenings(inputs: &notice::Inputs) -> Option<String>;
```
`relax::plan` and `relax::apply` contract (`apply` is `plan` followed at once by `GrantMatch::debit`; the PreToolUse flow plans first and debits after `session::count`): at the tier High the engine never emits `Allow` (no grant is consulted,
and a within-cap allow falls back to no opinion, so Claude Code's own flow decides); otherwise if
`natural` is not `Ask`, or `meta.hard_guard` is true, return it unchanged; otherwise the first live grant matching within budget/`max_tx_sol`
is debited (a failed debit keeps the ask) and the result is `Allow`.

**Confirmation flow.** `allow` and a tier lowering (`tier <lower>`, or an `env_read` loosening) call
`confirm::create_pending`, which stores an entry with a public id and **no code**; the CLI
prints the id and summary only. `confirm::announce_pending` (via `relax::announce`) runs in the
PostToolUse `pending-notice` hook (Bash), in `prompt-guard` and in `verify session`: it draws
an 8-digit code per unannounced entry, stores `sha256(code‖id‖HMAC(key,label))`, and the hook
puts the code in `systemMessage` only, ahead of anything else there, in a message kept to
`confirm::MAX_CODE_MESSAGE_BYTES` (Claude Code moves a hook message over 10,000 characters to a
file and previews 2 KB of it). `prompt-guard` passes `confirm::user_prompt` to
`relax::confirm_prompt` → `confirm::confirm_attempt`: only a whole-prompt single line
(`confirm::classify`, one whitespace rule) can confirm; a wrong code counts, and the third
cancels every entry (audited `state_tamper`/`confirm_lockout`). A confirmed entry's payload is
re-validated, stored, audited and echoed (no code). `verify trust|approve` kinds are not
handled here. The tripwire denies Bash invocations of the hook subcommands and
`confirm`.

### `verify`
```rust
pub enum Severity { Low, Medium, High }            // provenance / osv.dev / .mcp.json report severities
pub struct Finding { pub severity, pub kind, pub detail, pub path, pub line }
pub struct Report { pub findings: Vec<Finding> }

pub mod verify::rules;      // rule engine: scan_pack, scan_pack_until(deadline), grade, PackReport, ScanBudget
pub mod verify::grading;    // re-exports the rules types the state machine reads
pub mod verify::check;      // check_dir: one dir graded as the sweep's first sight + tier_action (verify check / add / install)
pub mod verify::state;      // state v2: PackEntry, PackStatus {Clean, Warned, Unreviewed, Blocked}, tree_hash, stat_fingerprint
pub mod verify::trust;      // trust.json by content hash
pub mod verify::enforce;    // gate-time checks: skill_verdict, read_verdict, bash_verdict
pub type verify::Scanner = fn(&Path, Option<Instant>) -> grading::PackReport;

pub fn verify::run_session(dir: &DataDir, project_dir: &Path, policy: &Policy) -> SessionResult;
pub fn verify::request_approve(dir, cwd, target, policy) -> Result<PendingRequest, EngineError>; // id only
pub fn verify::request_trust(dir, path) -> Result<PendingRequest, EngineError>;
pub fn verify::apply_confirmed(dir: &DataDir, c: &confirm::Confirmed) -> Result<String, EngineError>;

// `add` (a remote source; a local directory goes through check::check_dir)
pub enum verify::AddKind { Skill, Mcp, Repo }
pub struct verify::InstallCommand { pub run: Option<String>, pub pinned: bool, pub note: Option<String> }
pub fn verify::pipeline_add(kind: AddKind, source: &str, online: bool) -> (provenance::Resolved, Report, InstallCommand);
pub fn verify::install_command(kind: AddKind, resolved: &provenance::Resolved, source: &str) -> InstallCommand; // pure
pub enum verify::provenance::SourceKind { GitHub, Npm, Local, Other }
pub fn verify::provenance::classify_source(source: &str) -> SourceKind;   // by structure: exact host, shorthand, npm name
pub fn verify::provenance::identity(source: &str) -> Option<String>;      // npm:<name> | github:<owner>/<repo> | other:<source>, lowercased; None for a local path
pub fn verify::provenance::pin_github(r: &mut Resolved) -> bool;          // moving ref → commit (api.github.com)
pub fn verify::provenance::pin_npm(r: &mut Resolved) -> bool;             // no version / dist-tag → exact version (registry)
pub fn verify::osv::query(pkg: &str, version: &str) -> Report;            // follows next_page_token ≤ 5 pages; unreachable/HTTP error/malformed/unfinished → MEDIUM osv_unavailable
pub fn verify::osv::skipped(pkg: &str) -> Finding;                        // LOW osv_skipped (--offline)
```

Before any of it, `main.rs` (`catalog_match`) matches the source against the project catalog by id, literal source or `provenance::identity`, offline; a high-risk match gates the add, and a catalog id is graded as its entry's source. `pipeline_add` runs the network-free provenance check, then (online) the GitHub or npm lookup, then osv.dev for the exact npm version graded. Only a source the user pinned exactly passes: a resolved moving source keeps its MEDIUM `unpinned_*` finding (the detail names what it resolved to), while `pin` and the pinned `run` let `--yes` install exactly what was graded. An `other` source is a MEDIUM `unrecognised_source`. `install_command`'s skills forms follow `skills@1.7.6`'s `parseSource`: `owner/repo#<sha>[@<skill>]`, or a `tree/<sha>/<path>` URL with `--skill`. The network helpers read a loopback URL from `SAFE_AI_SKILL_TEST_NPM_REGISTRY`, `SAFE_AI_SKILL_TEST_GITHUB_API` and `SAFE_AI_SKILL_TEST_OSV_URL` only in `test-hooks` builds; their tests (`verify::testnet`, `tests/add_cmd.rs`) run against a loopback server.

**`verify session` (state v2).** `run_session` sweeps each root in
`supply_chain.verify_skills_dirs` (project `.claude/skills`; `~/.claude/skills` only when a
project overlay opts in, plus packs `install --from` put there) and each `ext/<name>` submodule,
and the project `.mcp.json`. Per pack, the content hash runs first, then the scan (bounded by the
pack allowance, the sweep budget and the hook deadline); `state::decide` moves the entry:
first-seen clean → `clean`; doc-only findings → `warned`; a code HIGH → `unreviewed` (warned, not
denied); a combination rule, drift from the pin, or a `packs.lock` mismatch → `blocked`. Drift
re-pins instead at Relaxed, with a HIGH finding too, unless a combination rule fires or a
link leaves the pack (`Observation::repin`, off under `supply_chain.drift: block`), here and at the
Skill gate's re-hash; the entry keeps the re-pin (`repinned`, with `pinned_head` → `head` for a git checkout) until a sweep lists it for the
user. From Medium such drift blocks and the sweep files one approve request covering every
in-place pack it covers (`drift::request_batch`, also `verify approve --drifted`), whose summary
flags a checkout that differs from its `HEAD` tree or whose `HEAD` does not descend from the
pinned commit (objects read through `gitobj`, bounded). A pack
not fully scanned in time is recorded unscanned (`unreviewed` + `scan_budget_exceeded`, with
`cut_by_time` unless the name walk's entry cap stopped it) and denied like a blocked one until a
scan finishes, from Medium only when time cut it (`PackEntry::unscanned_at`; the tier of the
call decides). The report labels BLOCK exactly what the gates deny at the sweep's tier
(`gates_deny`) and lists every such pack, and every pack waiting for a scan, on each sweep. Gates never move packs; only
`supply_chain.on_block: move` does, at the sweep. v1 lockfile pins are carried over on first
sight. `verify approve|trust` create pending requests; `relax::confirm_prompt` performs them via
`apply_confirmed`, which never clears a combination rule (a combo-blocked pack moved to
quarantine is refused at request time). The model's report lists at most 10 packs, blocked first,
within 2,560 bytes, and counts the rest.

**Gate-time enforcement (`enforce`).** The Skill tool and a typed `/name` map the name to the
packs providing it; a pack whose stat fingerprint changed since it was verified is re-hashed and
re-graded on the spot within 5 s, and any blocked, unscanned or unverifiable provider denies
(at Relaxed a check the time budget cuts leaves the pack's stored record standing). A
pack whose names may be incomplete (a link leaving it, frontmatter serde_yaml rejects, a name
walk out of budget, or a stat walk the budget cut) may provide any name, so a non-plugin name no
verified pack resolves gets the verdict that pack would earn if it provided it: denied while it
is blocked, unscanned or not verified as it is now (unwalked, over budget, or changed in an
untrusted data dir; in a trusted one a changed pack is re-hashed and re-graded once every pack
is walked), and always while it holds a link leaving it; denied at High only while it has an
unreviewed HIGH finding; no opinion while its content is verified and allowed.
Read/Grep/Glob and Bash deny access inside blocked or unscanned packs from the stored state only
(no hashing); `read_verdict_at` and `bash_verdict_at` take the tier, so a time-cut pack is left
alone at Relaxed, and the tier-less `read_verdict` and `bash_verdict` deny it as from
Medium.

### `registry` (opt-in catalog)
```rust
pub struct RegistryEntry {
    pub id: String, pub title: String, pub source: String, pub category: String,
    pub default_installed: bool,
    pub safety: Option<String>, pub description: Option<String>, pub tags: Vec<String>,
    pub risk_class: Option<String>,   // DERIVED (not on disk); set by Registry::high_risk
}
pub struct Registry { pub entries: Vec<RegistryEntry> }
pub fn registry::parse(json: &str) -> Result<Registry>;
pub fn registry::Registry::load(path: &Path) -> Result<Registry>;
pub fn registry::Registry::high_risk(entry: &RegistryEntry, policy: &Policy) -> Option<String>;
```
The on-disk catalog shape is `{ version, updated, entries: [ … ] }`; each entry carries
`id`/`name`/`type`/`domain`/`description`/`source`/`install`/`license`/`maintainer`/`signal`/
`default_installed`/`safety`/`tags`. `RegistryEntry` keeps the subset safe-ai-skill gates on (JSON
`name`→`title`, `type`→`category`); unknown fields are tolerated. `high_risk` classifies an
entry against `policy.catalog.high_risk_classes` (id match or case-insensitive keyword match
against safety/description/tags) and returns the matching class `kind`. `risk_class` is `None`
until classified.

### `session`
```rust
pub fn session::init(cap_sol: f64, dir: &DataDir) -> error::Result<String>;
pub fn session::parse_cap_lamports(text: &str) -> error::Result<u64>;
pub fn session::init_lamports(cap_lamports: u64, dir: &DataDir) -> error::Result<String>;
pub fn session::status(dir: &DataDir) -> error::Result<String>;
pub struct session::Move { pub id: String, pub flow: Flow /* In: funding, Out: a spend */, pub lamports: u64 }
pub struct session::Keys;   // the authenticated record and the session folder
pub fn session::Keys::load(plugin_data: &Path) -> Keys;
pub fn session::Keys::check(&self, moves: &[Move]) -> Result<(), String>;
pub fn session::count(dir: &DataDir, decision: Decision, moves: &[Move]) -> Decision;
```

`session init --cap` records a cap. With the Solana rules on, from Relaxed up, the bash gate
(`solana transfer`, `solana pay`: `gates/bash/session_key.rs`) and the MCP gate (SOL transfers) put
each SOL move to or from a recorded session key in `GateMeta::session`, a line's moves added up,
and deny one past its cap, of `ALL`, or of an amount they cannot read (`Keys::check`). `main`
calls `session::count` before debiting a grant or an escape. It skips denials and rechecks the remaining moves under `sessions.lock`. A move that no longer fits is denied without changing the totals. A saved count can survive an index error or a later debit failure.
`join_tier` keeps the moves when another check's ask wins. A record that is gone after it was
stored, or fails authentication, vouches for no cap: `Keys::unrecorded_pubkey` reads the public half
of each key file no readable record holds (regular files only, the first 1024 entries, 4 KiB
each), and a SOL transfer that names one, by its public key or its file, is denied. It relaxes
nothing.

---

## Subcommands (`main.rs`, complete)

`gate-bash` · `gate-bash-secrets` · `gate-read` · `gate-mcp` · `gate-webfetch` · `gate-tamper` · `gate-skill` · `gate-config` ·
`firewall-sync` · `gate-prompt-expansion` · `gate-permission` · `session-end` · `redact` · `failure-notice` · `prompt-guard` · `pending-notice` ·
`verify session|check|approve|trust` · `env keys|set|unset|init-schema` · `doctor` · `add skill|mcp|repo <source> [--yes] [--force] [--offline]` ·
`install [--from <dir|tarball>] [--home <dir>] [--yes|--force]` · `registry [verify|list]` ·
`session [init [--cap <SOL>]|status]` · `allow --scope --for --max-tx --budget --programs --to [--danger]` ·
`tier [<name>] [--project] [--env-read deny|tier] | --clear` (`mode` is a deprecated alias) · `firewall apply [<tier>] [--project] [--dry-run|-n] | show | check` · `revoke` · `status` · `--version` ·
`help [<command>]` · `--help` · `-h`. `allow`, a tier lowering and
`verify approve|trust` only park a pending request (prompt-nonce confirmation) and print its id;
an argument error exits 1 (`add`'s usage errors exit 3; `install`, `registry` and most `verify` errors print a JSON error and exit 0).

Gate subcommands emit the authoritative PreToolUse decision (nothing for no opinion); the rest
print a JSON result line. Unknown or missing subcommand → empty stdout, stderr message, exit 3.
`help.rs` holds the help: `--help`, `-h` and `help [<command>]` print the overview or one
command's usage and exit 0; `<command> --help|-h`, as the first argument after a user command,
prints that usage before the handler runs, so a help request never performs the action. Hook
subcommands and `adapt` take no help flag (they read the hook payload); `help <unknown>` exits 3.

**`install` (replaces `bootstrap`; remote tarball path REMOVED).** Hub-agnostic, LOCAL
source only — there is no hardcoded download URL (the remote `skills.tar.gz` + the
`curl … | tar` network path are gone). `--from <dir|tarball>` verifies + neutralizes +
installs each skill dir (a local tarball is extracted via `tar`); `--home <dir>` /
`SAFE_AI_SKILL_HOME` redirects the install root to `<dir>/.claude/skills` (sandboxable). With
**no `--from`**, `install` runs **verify-in-place** over the current project's `.claude/skills`
(scan + telemetry-neutralize + TOFU-pin, no copy) — the post-`install.sh` audit path. Never
widens `settings.json`. Each skill dir goes through `verify::check::check_dir` (the sweep's
first-sight grading at the current tier): clean is taken, warned (or unreviewed below High)
needs `--yes`, and a pack the tier denies or any combination BLOCK (Off included) needs
`--force`. A pack the project's `packs.lock` pins is not neutralized (`not_neutralized`).

**`registry verify|list`.** Loads the project `skill-registry.json` (path from
`policy.catalog.registry_path`) via `registry::Registry::load` and lists/audits entries with
`high_risk` classification.
