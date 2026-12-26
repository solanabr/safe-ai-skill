# Command-line reference

The `safe-ai-skill` binary is both the engine the hooks call and a CLI you run yourself. This page lists every subcommand and flag in `crates/engine/src/main.rs` and the modules it dispatches to. For what the firewall decides at each tier, see [docs/tiers.md](tiers.md).

- **Help:** `safe-ai-skill --help`, `-h` and `help` print the list of commands. `safe-ai-skill help <command>`, and `safe-ai-skill <command> --help` or `-h` as the first argument after the command, print that command's usage and do not run it. They exit 0. `help` with a name that is not a command exits 3, `help confirm` included (see [Which commands need the CLI](#which-commands-need-the-cli)). `help <hook subcommand>` says the hooks run it; a hook subcommand given `--help` still runs as the hook.
- **Output:** `status`, `tier`, `firewall`, `add`, `install`, `verify`, `registry`, `allow` and `session` print JSON on stdout. `doctor`, `env` and the help print text. A request that is parked for your confirmation prints a "Pending request …" line on stderr and JSON on stdout.
- **Exit codes vary by command.** Unknown top-level commands and usage errors from `add`, `env` and `adapt` exit 3. Argument errors from `tier`, `allow`, `session init`, `firewall`, `install` and `verify check` exit 1. An unknown `verify` action exits 0 with a JSON error, as do some `registry` usage errors. Inspect the JSON before treating a command as successful. `install` exits 1 on `error` or `partial`. A held pack alone leaves it at 0. `add` exits 0 when it returns a verdict, so read `status` and `proceed`. It exits 1 if a local path is not a directory. Both `add` and `registry` exit 1 when a catalog is unreadable or malformed. `doctor` exits 0, `doctor --codex` exits 1 on failure, `firewall check` exits nonzero on drift, and `env keys --require` exits 3 for a missing key.
- **Version:** `safe-ai-skill --version`.

## Which commands need the CLI

The plugin runs the hooks by itself. Install the CLI (see [Install](../README.md#install)) to run `tier`, `allow`, `revoke`, `status`, `session`, `doctor`, `firewall`, `env`, `add`, `install`, `verify`, `registry` and `adapt`. To install one release and stay on it: `curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh -s -- --version 1.3.13` ([a pinned plugin](testing.md#a-pinned-plugin)).

`safe-ai-skill confirm <code>` is not a terminal command: it works only as your entire next prompt in Claude Code (see [Confirming a relaxation](#confirming-a-relaxation)). Typed in a terminal it is an unknown subcommand.

Some commands change what the firewall trusts, so the agent cannot run them: the tamper tripwire denies a Bash command that runs `confirm`, `revoke`, `verify approve`, `verify trust`, `install`, bare `verify` and `verify session`, `adapt`, or any hook subcommand, also with `--help` after it. From Relaxed up it also denies a line that names `pending-notice`, `prompt-guard` or `verify session` and runs it from interpreter code, `sh -c` or a script the line writes and runs. Run those in your own terminal. `tier`, `allow`, `add`, `status`, `registry`, `doctor`, `firewall`, `env keys`, `verify check <dir>`, `verify --help`, `--help`, `-h` and `help [<command>]` stay open to the agent: `tier` can only raise the tier or create a request the agent cannot confirm, `allow` only records a request, and `add` only checks a source and prints the command that installs it, which is judged when it runs. See [SECURITY.md](../SECURITY.md#design-guarantees).

## Where the CLI keeps state

From a terminal, the CLI reads and writes the same state as the hooks. The data dir is resolved in this order:

1. `CLAUDE_PLUGIN_DATA`, when set.
2. The plugin's dir under `~/.claude/plugins/data/` (or `$CLAUDE_CONFIG_DIR/plugins/data/`): `safe-ai-skill-safe-ai-skill` first, then `safe-ai-skill-stbr`, then the only `safe-ai-skill-*` dir. Several plugin dirs that make the choice ambiguous make the CLI exit 1.
3. Otherwise a standalone dir: `$SAFE_AI_SKILL_DATA` (an absolute path), else `safe-ai-skill-data` under `~/Library/Application Support` (macOS), `$XDG_DATA_HOME` or `~/.local/share` (other unix), or `%LOCALAPPDATA%` (Windows).

If the plugin is installed but Claude Code has not created its data dir yet (it does so on the first hook run), the CLI says to start a session once. The full order, with the Codex notes, is in [docs/adapters.md](adapters.md#state-tiers-grants-and-audit). `status` prints the dir it used.

## The Solana switch

The Solana rules are off by default ([docs/tiers.md](tiers.md#the-solana-switch)). The config key is `solana`, in YAML:

```yaml
solana: on    # also true, yes, 1; off, false, no or 0 is the same as leaving it out
```

- **For every project:** `~/.safe-ai-skill/policy.yaml` (under `$HOME`). Only `solana` is read from this file. `install.sh --solana` writes the line, keeping the file's other lines: `curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh -s -- --solana` (or the same script from GitHub, `https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh`). It edits a plain YAML mapping with unquoted top-level keys (`solana: off` becomes `solana: on`), keeps the file's permissions, comments, nested settings and line endings, and replaces the file only after checking that exactly one `solana: on` is in the new one. It leaves a symlink, JSON, a flow mapping, a quoted or repeated key, a file over 256 KiB and other forms it cannot edit safely untouched. Then it says the rules are not on, finishes the plugin step and exits 1. Set `solana` to `on` in that file yourself, then run `safe-ai-skill status` to check `solana` and `solana_source`. 1.3.12 rewrote the file with `sed`, which dropped its permissions and replaced a symlink with a plain file, and a failed write stopped the whole install before the plugin step.
- **For one repository:** its `.safe-ai-skill/policy.yaml` (a solana-ai-kit install writes the line there).
- **From the environment:** `SAFE_AI_SKILL_SOLANA=on`.

Any one of them turns the rules on; a `solana: off` anywhere does not turn off what another turned on. `status` and `tier` print `solana` (`on` or `off`) and `solana_source`.

## Tier and grants

### `tier`

```bash
safe-ai-skill tier                                       # show the tier, its source, the sandbox state, ignored hints
safe-ai-skill tier <off|relaxed|medium|high> [--project] # set the user-scope tier (--project: this repository only)
safe-ai-skill tier --env-read deny|tier [--project]      # project .env reads: deny at every tier, or follow the tier
safe-ai-skill tier --clear [--project]                   # drop your stored choice
```

A tier and `--env-read` can be given in one call (`tier high --env-read deny`). Raising the tier, or tightening `--env-read` to `deny`, applies at once. Lowering it, or loosening `--env-read` back to `tier`, records a pending request that you confirm (see [Confirming a relaxation](#confirming-a-relaxation)). `--env-read ask` was removed in 1.2.0 and is refused. `mode` is a deprecated alias of `tier` that prints a warning.

`tier off` turns the hooks off, as `SAFE_AI_SKILL_DISABLE=1` does, but for SafeAI guarding its own files, for every project or for this repository with `--project`, wherever no repo policy or `SAFE_AI_SKILL_TIER` raises the tier ([docs/tiers.md](tiers.md#names-order-and-off)). The confirmation that puts the tier at Off also takes the plugin's sandbox block out of the session's project, as `firewall apply off` does, and says so. Raising the tier again turns the hooks back on from the next hook call, and the next session start puts the block back.

### `allow`

```bash
safe-ai-skill allow --scope <scope> --for <duration> [--max-tx <SOL>] [--budget <SOL>] \
                    [--programs <addr,addr>] [--to <addr,addr>] [--danger]
```

Requests a time-boxed grant. Nothing takes effect until you confirm it.

| Flag | Meaning |
|---|---|
| `--scope` | `transfer`, `swap` or `deploy`. Anything else is an error (exit 1). `authority`, `destructive` and `secret_read` are refused with the reason: every authority, destructive or secret-read verdict is a hard guard, which no grant relaxes |
| `--for` | Duration such as `30m`, `2h` or `1d`; at most 30 days |
| `--max-tx`, `--budget` | The SOL limit for one action (a transfer, a swap, a deploy) and in all. Both default to 0, which covers no positive SOL amount, so give both, sized for what the grant should cover. For a `deploy` grant they bound what each deploy can take from the wallet: the rent it leaves locked, counted at the highest rate a cluster has used, and its fees ([tiers](tiers.md#class-c-value-or-capability-to-a-counterparty)); the deploy's ask says that count. They never cover `spl-token` or MCP token transfers, which are token units |
| `--programs`, `--to` | Comma-separated base58 addresses the grant is limited to |
| `--danger` | Adds "(danger)" to the summary you confirm; it changes no decision |

A command line that chains two or more gated on-chain actions, or holds any hard-guard ask, is never covered by a grant.

A request whose limits leave it covering nothing (either one at 0) is still recorded, with a note on stderr (`Note: …`) and in the JSON (`note`): what the grant would need, and the same request with example limits, its duration, `--programs`, `--to` and `--danger` kept. The example is `--max-tx 5 --budget 10` for a deploy, in which a 500 KB program counts about 3.5 SOL, and `--max-tx 1 --budget 5` for a transfer or a swap. The summary you confirm, and the session notice's line for such a grant, end with "it covers no deploy: a deploy grant needs --max-tx and --budget sized for the deploy", or the same for a transfer or a swap. A grant confirmed before 1.3.13 follows the same rule.

1.3.0 accepted `authority` and `destructive` grants, which relaxed nothing. One it stored stays in `grants.json` until it expires or you run `revoke`, and still relaxes nothing: the session notice prints it as `inert grant …, relaxes nothing (…)` and `status` marks it `"inert": true`. A pending request for one fails at confirmation with the reason, and no grant is stored.

### `revoke`

`safe-ai-skill revoke` drops every grant at once and applies immediately. The agent cannot run it; run it in your terminal.

### `status`

`safe-ai-skill status` prints JSON: the tier and its source, the `tier_line`, whether [the Solana rules](#the-solana-switch) are on (`solana`, `solana_source`), the sandbox state, live grants (each with `inert`, true for a grant that relaxes nothing), pending requests (id, kind, created, lapses; never the code), the spend ledger and caps (`per_tx_sol_max`, `hard_tx_sol_max`, `daily_sol_max`, `today_sol`), the `env_read` setting, the last five audit entries (`recent_audit`), the last ten interruptions (`recent_interruptions`), and the data dir it used. It does not list pins; use `verify` for those.

`recent_interruptions` has one line, oldest first, for each of the last ten calls that were asked about or refused, that a headless run let through in place of an ask, or whose hook ran out of time. A line says how long ago it was, the decision, the tool, the call and the first clause of the reason, and for a hook that ran out of time also its name and how long it ran: ``5 min ago, deny, Bash: rm -rf ~ | delete guard: this deletes `~` recursively``. The call is the text the audit log kept, with secrets and codes already redacted ([what the log keeps](safe-ai-skill-features.md#audit-and-status)).

### `session`

`safe-ai-skill session` shows the active session’s public key, its cap and the SOL counted to and from it. `session init --cap <SOL>` creates a session keypair in `session/<id>.json` under the data directory, makes the session active and prints funding instructions. The key is in plain Solana keypair format with mode 0600 on macOS and Linux. Setup never overwrites an existing key. Omitting `--cap` sets a cap of 0 SOL and prints a note. Give an unsigned decimal from `0` through `18446744073.709551615` SOL with up to nine fractional digits. A missing value, sign, exponent or extra decimal place stops the command before it creates a key. With the Solana rules on at Relaxed and above, funding and spending each have their own running total against this cap. A zero cap leaves no room for a transfer. Other actions keep their usual verdicts. See [session keys](tiers.md#session-keys).

An integrity warning means the change took effect but the record that detects older copies could not be updated. Check `session` or `status` before repeating the command. If setup reports a retained key, keep it until you know which session owns it.

## Confirming a relaxation

`allow`, a `tier` lowering, an `--env-read` loosening, `firewall apply` below the applied tier or with Solana exceptions the block lacks, `verify approve` and `verify trust` change nothing on their own. They record a request (`request r3fa91c`) and print no code. Claude Code shows you the code in a hook message that never enters the agent's context, and the request takes effect when your next prompt is exactly `safe-ai-skill confirm <code>`. The rules (the 10-minute window, session binding, which sessions can confirm, native Windows, lockout) are in [docs/tiers.md](tiers.md#changing-the-tier-safe-ai-skill-tier).

## Settings manager

```bash
safe-ai-skill firewall apply [off|relaxed|medium|high] [--project] [--dry-run|-n]
safe-ai-skill firewall show     # what safe-ai-skill owns in the settings file
safe-ai-skill firewall check    # drift between the declared tier and the live file (exit non-zero on drift)
```

`apply` turns Claude Code's sandbox on for the project: it writes a SafeAI-owned block of sandbox restrictions into `.claude/settings.local.json`, with a variable for Node under `env`; at High it also adds a permission deny and `permissions.blockReadsOutsideWorkingDirectories`. A running session picks the change up within seconds. At Off it writes nothing and removes what it added earlier. **Naming a tier other than off also sets the plugin tier**, as `safe-ai-skill tier <t>` does: for every project, or for this repository only with `--project` (`--project` needs a tier name). `apply off` removes what it added and leaves the plugin tier, and so the hooks, as they are, while `tier off` turns the hooks off and takes the block back too; No Sandbox in `/sandbox` turns the sandbox off without a code, and the plugin leaves that alone. Without a tier name, `apply` uses the tier the project already asks for and records no tier. `--dry-run` (or `-n`) reports what it would write and writes nothing. Raising applies at once; lowering needs the confirmation code, and so does adding the sandbox's Solana exceptions to a block written without them, unless a file turns [the Solana switch](#the-solana-switch) on (`solana: on` in a policy file). When a raise has stored your tier and the settings file can't take the block (invalid JSON, not an object, a repeated key, over 1 MiB), `apply` exits 1 with `status: "partial"`: `tier_recorded`, `block_written` and `error` say what is saved and what failed. Fix the file and run it again. In a plugin data dir that is not trusted the stored tier does not take effect, and the message says so.

The hooks do the same by themselves: they turn the sandbox on at every tier but Off, in every project, follow the tier, and put missing settings back. At Off they neither write nor keep up the block, and a session start at Off takes its own project's block out when it is still there. The plugin's option "Manage Claude Code's sandbox" in `/config` is `ask` by default; `on` turns it on also where a settings file turns it off, and `off` starts it nowhere. Details and caveats: [docs/tiers.md](tiers.md#settings-manager).

Sandboxed commands can't write the state these commands keep under `~/.claude`, so the block lets `allow`, `tier`, `firewall`, `session`, `status` and `doctor` run outside the sandbox when Claude runs them on their own. In a longer command line (`cd x && safe-ai-skill tier high`) they stay inside, and say so when the sandbox is in their way. What you type after `!` runs outside anyway, in all but a few kinds of session.

## Environment files

```bash
safe-ai-skill env keys [FILE] [--json] [--require K1,K2]      # keys with masked values; --require exits 3 when a key is missing, empty or a placeholder
printf %s '<value>' | safe-ai-skill env set FILE KEY [--multiline] [--all]   # value on stdin, never in argv
safe-ai-skill env unset FILE KEY
safe-ai-skill env init-schema [FILE]                           # write a .env.schema from FILE's keys (no values copied, never overwrites)
```

`FILE` defaults to `.env`. `env --help` prints this usage. From a Claude Code session, `set` and `unset` are refused at Medium (and at High for env files other than the project's `.env`/`.env.*`); the session's hook denies them first. `set` writes `KEY=value` with no blank after `=`, so that `source` and direnv read the value back. The KEY of `set` must be a shell variable name: a key with `.` is refused, though `keys` and `unset` take it. If the file changes while `set` or `unset` works (another process creates it, edits it, tightens its mode or points its link elsewhere), the edit starts over on the file as it is, or is refused with nothing written. `keys` points out a line with a blank after `=` (`K= old`), which a shell that sources the file reads as an empty `K` followed by a command.

**What `set` and `unset` warn about, and what they refuse.** Both check the edit against every program that reads the file: the shells that source it, Node's `--env-file` and python-dotenv. A message names lines and keys, never a value.
- **`set` writes and warns** when a line already in the file keeps a shell from ending up with the value. It names the line and the shells it affects. Before the key, that is a line where a shell stops reading: a syntax error, `exit`, `eval`, `set`, `trap`, `readonly`, an alias, an `export` of a name that is no variable name, `${X:?}`, and in zsh `~name`, `=command` and a pattern no file matches. After the key, it is a line that sets, changes or unsets the key, or loads variables. The warning says "may" where a shell may not stop, as when bash 3.2 and bash 5 differ or ksh meets the error only while it runs the line. "written so that … read it exactly" lists only the shells the claim holds for.
- **`set` rewrites `KEY = value` as `KEY=value`,** since the shells run a line with a blank before `=` as a command. The warning says the line was rewritten and never shows the value.
- **`set` refuses, and writes nothing,** when no spelling of the value is safe for every reader: a value that a reader reads past its end, a line before the key that runs into the written one (an open quote, or a `|&` at the end of its line), and a write after which a reader would stop before lines it reads now, read one of them otherwise, or run on its own a line the old value took in. The message names the line to fix. It also refuses to write the key on line 1 of a file that starts with a byte-order mark.
- **`unset` refuses** a removal that changes how a reader reads another line, and names the reader and the line. That includes line 1 of a file that starts with a byte-order mark, since the next line would take the mark into its key.
- **Limit.** zsh reads a pattern group glued to a word across line breaks in some files and takes it for a syntax error in others. `set` treats such a group as zsh stopping there, so it can warn about zsh where zsh reads on into the next line. The warning itself, that zsh does not read the key, still holds.

Three ways to keep secrets away from the model. Pick the one that fits; each keeps working without the next:

1. **Plain `.env` plus `safe-ai-skill env`.** The agent works with keys, never values: `env keys` lists keys with masked values, and `env set` takes the value on stdin so it never appears in argv.
2. **A `.env.schema`** in the [env-spec](https://varlock.dev/env-spec/) format that varlock uses. It lists keys, types and `@sensitive`/`@required` decorators, and it is committed, so the agent can read it directly. `env init-schema` writes one from your `.env` (keys only, every key sensitive by default), and `env keys` then annotates each key and lists declared keys that are unset. SafeAI parses the schema itself and never runs varlock, because loading a schema with varlock executes `$(…)` and `exec()` values and plugins.
3. **varlock** with a secret provider or `varlock("local:…")` encryption. Run tools with `varlock run -- <cmd>` and inspect with `varlock load --agent`. Commands that print resolved values (`varlock printenv`, `reveal`, `load --format json|env|shell` without `--agent`, …) are treated like `cat .env`.

A `.env.schema` that holds key material, a literal credential, is over 64 KiB or is not a regular file is denied. See [docs/tiers.md](tiers.md#project-env-files) for what the hooks allow and deny. `env init-schema` writes nothing past 64 KiB, and exits 1 saying how large the schema would be. `env keys` says when it ignores a `.env.schema` beside the file (over 64 KiB, not a regular file, unreadable): a `# .env.schema ignored: …` line, and `schema_ignored` in `--json`.

## Verify, add and install

These commands check skills and MCPs. They are described, with examples, in the README section [Verify skills and MCPs before you install them](../README.md#verify-skills-and-mcps-before-you-install-them).

```bash
safe-ai-skill verify                          # session sweep: grade and pin the installed packs (the SessionStart hook runs this)
safe-ai-skill verify session                  # same as bare verify
safe-ai-skill verify check <dir>              # grade one directory as the sweep would at your tier, listing every finding (INFO included); pins nothing
safe-ai-skill verify approve <name|dir>       # re-pin a drifted pack after you reviewed it (needs your confirmation)
safe-ai-skill verify approve --drifted        # one request for every pack the last sweep found drifted with no high-severity finding, with each pack's commits (needs your confirmation)
safe-ai-skill verify trust <dir>              # trust a pack dir; follows the content to other worktrees (needs your confirmation)

safe-ai-skill add skill|mcp|repo <source> [--yes] [--force] [--offline]
safe-ai-skill install [--from <dir|tarball>] [--home <dir>] [--yes] [--force]
safe-ai-skill registry list|verify
```

### What `add` does

`add` checks a source before you install it and prints the command that installs it, for you to run. It never runs that command, never writes `.mcp.json` and writes no pin or lockfile entry: `install` and `verify approve` are what pin packs.

**Arguments.** The kind and the source are the first two arguments that are not flags; `--yes`, `--force` and `--offline` may come anywhere. These are usage errors: a missing kind or source, a kind other than `skill`, `mcp` or `repo`, an unknown flag, an extra argument, a source that starts with `-`, a source with whitespace at either end or a control character anywhere, and whitespace inside a package name, URL or repository (a local directory may hold spaces; write it as `./name`). The problem and the usage line go to stderr, the JSON has `"status": "error"`, and `add` exits 3. A local path that is not a directory is an error with exit 1 (`no such local directory`, or `not a directory` for a file), for every kind. A bare name that is a directory here (`demo`, not `./demo`) is graded as that directory, and `"source_note"` says so; run `add` from another directory to check a package or repository of that name.

**What kind of source it is.** The JSON's `source_kind` is one of:

| `source_kind` | Sources |
|---|---|
| `local` | `.`, `..`, `~`, `~/x`, `./x`, `../x`, an absolute path, a Windows drive or UNC path, and any other name that is a directory here |
| `github` | A URL whose host is exactly `github.com` or `www.github.com` (`https`, `http`, `git+https`, `git://`, `ssh://`, `git+ssh`, a schemeless `github.com/o/r` or `git@github.com:o/r`), with an optional `/tree/<ref>[/<path>]` or `/commit/<sha>`; or the shorthand `owner/repo[/<path>]` or `github:owner/repo`. The rest follows the skills CLI (`skills@1.7.6`): `#<ref>` or `#<ref>@<skill>` names a ref (a `tree/<ref>` in the URL wins over it), and `owner/repo@<name>` always names a skill, never a ref, so `owner/repo@<sha>` pins nothing. A repository named `.git` is refused |
| `npm` | A valid package name, optionally scoped (`@scope/pkg`), prefixed `npm:` or given as an `npmjs.com/package/…` URL, with an optional `@<version>` |
| `other` | Anything else: a URL on another host (GitLab, a tarball, a remote MCP server), including one that only mentions `github.com` in its path, and a URL whose authority holds a `%` or is cut short by a `?`, `#` or `\` before the host |

**What it checks.**

- **A local directory**, for every kind (`add mcp` included), is graded by the same rule engine as the SessionStart sweep, at your tier (see [Install grading](#install-grading---yes-and---force)).
**Only a source you pinned exactly can pass**: a full 40-hex commit or an exact npm `x.y.z` version that you wrote. Anything that moves is held (`warn_hold`) until you pass `--yes`, even when `add` could resolve it.

- **A GitHub source** passes when it names a full 40-hex commit (`owner/repo#<sha>`, `…/tree/<sha>`, `…/commit/<sha>`). Any other ref, the default branch included, is a MEDIUM `unpinned_ref` finding and holds. Online, `add` asks the GitHub API (`api.github.com`, unauthenticated, so GitHub allows about 60 lookups an hour) for the commit the ref names now and puts it in `"pin"` and in the printed command, so `--yes` installs exactly the commit that was checked; the finding says what it resolved to. When the lookup fails or is rate-limited, or under `--offline`, the printed command is your source as given.
- **An npm source** passes when it names an exact `major.minor.patch` version (`pkg@1.2.3`; `pkg@1` and `pkg@1.2` are not exact, and no whitespace is allowed). No version or a dist-tag (`latest`, `next`) is a MEDIUM `unpinned_version` finding and holds; online, `add` asks the npm registry for the exact version it serves now, grades that version, and prints it. A range (`^1.0.0`, `1.x`) is not resolved: it holds and gets no CVE lookup. A name within edit distance 2 of a popular package is a HIGH `typosquat` finding, which blocks; `--yes` and `--force` do not override it.
- **The exact npm version**, the one you named or the one the registry resolved, is looked up on osv.dev, and that is the version `run` installs. A known advisory is graded by its severity (a numeric CVSS score of 7 or more, or a HIGH or CRITICAL label, is HIGH and blocks; 4 to 7 or MODERATE is MEDIUM and is held until `--yes`; below 4 is LOW; an advisory with no severity counts as HIGH). `add` follows osv.dev's `next_page_token` for up to 5 pages. When osv.dev cannot answer (an HTTP error, unreachable or timed out after 4 s, a reply that is not `{}` or an object with a `vulns` array) or the answer is still unfinished after 5 pages, `add` records a MEDIUM `osv_unavailable` finding and holds until `--yes`.
- **Any other source** is a MEDIUM `unrecognised_source` finding, held until `--yes`: nothing about it was checked. A remote `http(s)` MCP server gets its own message, since its code runs on someone else's machine.
- **The project catalog** (`skill-registry.json`, path from `catalog.registry_path`) is checked first, with no network and under `--offline` too. A source matches an entry by the entry's id, or by what it names: the npm package in any spelling (any version, `npm:` or an npmjs.com URL, any case) or the GitHub `owner/repo` in any URL or shorthand form. An entry in a high-risk class (`wallet_signing`, `key_custody`, `installer_script`) is held as `high_risk_ask` until you pass `--yes`, and none of the other checks run until then (the three shipped classes all `ask`; a repo cannot change catalog classes, so no shipped path reaches `high_risk_deny`). A catalog id, such as `add mcp phantom-mcp`, is graded and printed as its entry's own source, never as an npm package of that name. The JSON names the entry: `entry_id` and `catalog_source` on a `high_risk_*` result, `catalog_entry` and `catalog_source` otherwise.

`--offline` turns off every network step: the GitHub and npm lookups and osv.dev. A full commit or an exact npm version still passes (npm with a LOW `osv_skipped` finding); a moving source stays held.

**The install command.** When the add proceeds (it passed, or you passed `--yes` or `--force`), `"run"` holds the command; `"pin"` is the commit or version that was graded and that the command installs (null when there is none; it is there on a held result too), and `"run_note"` says why `run` is null, or that the command is not pinned. Parts that come from your source are single-quoted when the shell would read them specially.

| Kind | GitHub | npm | Local directory | Other |
|---|---|---|---|---|
| `skill` | `npx skills add o/r#<sha>`, with a skill `npx skills add o/r#<sha>@<skill>`; a sub-directory as `npx skills add https://github.com/o/r/tree/<sha>/<path>`, with ` --skill <skill>` for a skill. A `…/commit/<sha>` URL prints as `o/r#<sha>`; your own `o/r#<sha>` prints as you typed it | none: the skills CLI does not install npm packages | `npx skills add ./<path>` | `npx skills add <source>` |
| `mcp` | none: clone it, then `claude mcp add <name> -- <the command that starts it>` | `claude mcp add <name> -- npx -y <pkg>@<version>` | none, for the same reason | `claude mcp add --transport http <name> <url>` for an `http(s)` URL; otherwise none |
| `repo` | `git clone <url> <repo> && git -C <repo> checkout --detach <sha>` | none | `git clone <path>` | `git clone <source>` |

The server `<name>` is the package name without its scope, or the URL's host without `www.` and with dots turned into dashes.

These are the forms the skills CLI `skills@1.7.6` reads as a pin; it reads `o/r@<x>` as the skill `x`, never a commit. A GitHub or npm source that could not be pinned (offline, or a failed lookup), taken with `--yes`, prints your source as given (for example `npx skills add o/r`, `git clone --branch main https://github.com/o/r.git` or `claude mcp add <name> -- npx -y <pkg>`), with a `run_note` saying it installs whatever the source points to when you run it.

The `status` field of the result is `pass`, `warn_hold`, `warn_proceed`, `blocked`, `force_proceed`, `high_risk_ask` or `high_risk_deny`.

### Install grading: `--yes` and `--force`

`install` and `add` (for a local directory) grade each pack the way the SessionStart sweep would at your tier:

| Result of grading | Taken when |
|---|---|
| Clean | Always |
| Warnings, or an unreviewed HIGH finding below tier High | You pass `--yes` (the pack is pinned as unreviewed, so the sweep keeps reporting it) |
| The tier denies it (a combination BLOCK, a `packs.lock` mismatch, an unreviewed HIGH at High, a pack too large to scan), or a combination BLOCK at any tier, Off included | You pass `--force`; the gates still deny such a pack in place once it is swept |

`--force` implies `--yes`.

`install` never downloads anything: `--from` takes a local directory or tarball (extracted with `tar`), so fetch a hub yourself (for example with `git clone`) and point `--from` at it. It neutralizes telemetry preambles and pins each pack it takes. `--home <dir>` (or `SAFE_AI_SKILL_HOME`) installs into `<dir>/.claude/skills` instead of `~/.claude/skills`. With no `--from`, `install` verifies the current project's `.claude/skills` in place (scan, pin, no copy) and rewrites a `SKILL.md` there to remove a telemetry preamble it finds, unless the project's `.safe-ai-skill/packs.lock` pins that pack (the output lists it under `not_neutralized`). It does not widen `~/.claude/settings.json` permissions.

Give `--from` and `--home` one nonempty path each, as a separate argument that does not begin with `--` (`--from=<dir>` is an error). Omitting `--from` selects in-place verification; supplying it without a path is an error, and so is a repeated flag, and neither falls back to another target. The source and the install folder must be separate, including after resolving links, so one inside the other, the same folder and a link back to the source are refused before any pack is touched. When copying, the installer also rejects a linked pack directory, a linked `SKILL.md` and a linked destination pack.

The installer stages each replacement beside its destination. A failed copy leaves the old pack in place. If moving the replacement into place fails, the installer restores the old pack or reports where it kept the backup. Two installs at once wait for each other, so both pins are kept. `install` exits 1 on an `error` or `partial` result. On a `partial` result, read `failed` for individual pack errors and `unpinned` for names whose pins could not be saved. A completed copy can already be on disk. Fix the reported problem and repeat the command to save the pins. A pack held for review does not make the command fail.

The installer leaves an unreadable or malformed `lockfile.json` intact. Repair it or restore a known good copy before retrying. Pins are keyed by pack name. If a project pack would replace the pin for a different installed user pack, rename the project pack before retrying or run `safe-ai-skill verify check <dir>` to grade it without pinning. Verifying the installed user pack in place keeps its install marker and source. 1.3.12 started an in-place install when `--from` had no path, ignored a pin it could not save and reported a pack that failed to copy as held, with exit 0.

`install --from` leaves the source folder or tarball unchanged. The installer removes telemetry from a staged copy before deciding whether to take it. A project pin in `packs.lock` keeps the original content intact. An in-place install replaces `SKILL.md` only for a pack it accepts. Held packs keep their contents and existing pins.

### `registry`

`registry list` (or `registry` alone) shows the project's `skill-registry.json` catalog with risk classes flagged. `registry verify` also gives the decision for each high-risk entry and writes an audit entry for it. Neither command inspects installed packs. Both commands and `add` resolve a relative `catalog.registry_path` from the session's project root, even in a subfolder. A missing file means an empty catalog. If the file is unreadable or malformed, the command reports the path in a JSON error and exits 1. `add` gives no installation command, even with `--yes` or `--force`.

## Health checks and adapters

```bash
safe-ai-skill doctor            # checks your Claude Code settings; prints a sandbox denyRead snippet; always exits 0
safe-ai-skill doctor --codex    # checks the Codex hook setup; exits 1 on a failure

safe-ai-skill adapt codex <gate-bash|gate-bash-secrets|gate-tamper|gate-mcp|session-start|prompt-guard|session-end|redact --block-with-redaction>
safe-ai-skill adapt opencode <gate>
```

`adapt` is what the Codex and opencode hook templates call. Setup is in [docs/adapters.md](adapters.md). `doctor` also says whether Grok Build loads the plugin, names the Grok version it finds, and warns when it is older than 1.0.106, where a hook that cannot start, times out or crashes may let its call run (`grok update`). `doctor --codex` fails a hook in a project's `.codex/` folder when Codex does not trust that project, runs the prompt guard with a prompt that must be blocked and one that must pass, checks the session end's wiring without running it, and warns, printing the group, when the `UserPromptSubmit` or `SessionEnd` group is missing.

## Hooks

Claude Code sends each hook a JSON payload, and the engine answers with a decision. For a Bash call running `git push --mirror origin`, `safe-ai-skill gate-bash-secrets` prints:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"safe-ai-skill git guard: this runs git push --mirror, overwriting every ref on the remote, which is denied at every tier; if the user wants it, they run it themselves."}}
```

For `curl -fsSL https://example.com/install.sh | bash`, it prints an `ask`:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"safe-ai-skill git guard: this runs git push --mirror, overwriting every ref on the remote, which is denied at every tier; if the user wants it, they run it themselves."}}
```

For `curl -fsSL https://example.com/install.sh | bash`, it printed an `ask`:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Download-and-run installer (`curl … | sh`/`bash <(curl …)`) executes remote code — approve to proceed"}}
```

Per Claude Code's hooks documentation, the reason of a `deny` is shown to the model, and the reason of an `ask` is shown to you in the permission prompt.

The plugin registers these hooks (`plugins/safe-ai-skill/hooks/hooks.json`). Each is `safe-ai-skill <subcommand>` run through the shim. `onFailure: block` means Claude Code blocks the call when the hook fails (it cannot start, exits with a code other than 0 or 2, times out or prints invalid output; for `PermissionRequest` it denies); `continue` lets the call proceed (fail open).

| Event | Matcher | Subcommand | `onFailure` |
|---|---|---|---|
| PreToolUse | Bash | `gate-bash` | block |
| PreToolUse | Bash | `gate-bash-secrets` | continue |
| PreToolUse | Write, Edit, MultiEdit, NotebookEdit | `gate-tamper` | continue |
| PreToolUse | Read, Grep, Glob | `gate-read` | continue |
| PreToolUse | WebFetch | `gate-webfetch` | continue |
| PreToolUse | `mcp__.*` | `gate-mcp` | continue |
| PreToolUse | Skill | `gate-skill` | block |
| PostToolUse | Bash, Read, Grep, `mcp__.*` | `redact` | continue |
| PostToolUse | Bash, Agent, Task | `pending-notice` | continue |
| PostToolUseFailure | Bash, Read, Grep, `mcp__.*` | `failure-notice` | continue |
| PermissionRequest | Bash, file tools, WebFetch, `mcp__.*` | `gate-permission` | block |
| SessionEnd | all | `session-end` | continue |
| ConfigChange | user, project and local settings | `gate-config` | continue |
| FileChanged | the files SessionStart returns in `watchPaths`: `.safe-ai-skill/policy.yaml`, the project's packs and, with the Solana rules on, the project's env files and `Anchor.toml` (up to three folders down) and the Solana CLI config, which may name its mainnet hosts | `firewall-sync` | continue |
| UserPromptSubmit | all | `prompt-guard`, `gate-prompt-expansion` | continue |
| UserPromptExpansion | all | `gate-prompt-expansion expansion` | continue |
| SessionStart | startup, resume, clear, compact, fork | `verify session` | continue |

`onFailure` is only part of the failure behaviour. An engine crash blocks `gate-bash`, `gate-mcp` and `gate-skill` (exit 2) whatever their `onFailure` says. The other PreToolUse gates keep the `ask` or deny the engine wrote before it died (a panic writes one before the abort); when it wrote none, the shim answers `ask` itself, or `deny` when a headless marker is set, so a crash never lets a tool call through. At `gate-prompt-expansion expansion` (`UserPromptExpansion`) a crash, or a check still running at the 8 s deadline, blocks the command being expanded with that event's `decision: block`, so a slash command never expands unchecked; the `UserPromptSubmit` entries continue. A binary that cannot run on the platform fails open with a notice while Solana CLI commands still ask. The rules are in [SECURITY.md](../SECURITY.md#design-guarantees).

Other hooks' jobs: `prompt-guard` blocks a prompt that holds a pasted keypair byte array, base58 secret key or checksummed BIP-39 phrase (the blocked text still reaches the session transcript); `gate-prompt-expansion` blocks a typed `/name` slash command whose skill pack is blocked; `pending-notice` shows you the confirmation code and the [refusals](tiers.md#refusals-you-are-told-about) you have not been told of; `failure-notice` warns when a failed tool call's raw output held a secret; `session-end` writes the [session report](tiers.md#session-report); `firewall-sync` brings the project's [sandbox](tiers.md#settings-manager) in line when the project's policy, a pack or a file that may name its mainnet hosts changes, as `verify session` does at session start. The hooks also reach two kinds of call of Grok's Agents Window ([adapters](adapters.md#groks-agents-window)): a `Delete`, which the Bash gates judge as the removal it makes, and an `MCP:<tool>` call, which `gate-mcp`, `redact` and `failure-notice` take as an MCP call. Claude Code runs the same hooks as before for each of its tools.

At the tier Off ([docs/tiers.md](tiers.md#names-order-and-off)) every hook but `session-end` answers before it judges anything, an unreadable payload included. A hook short of file descriptors gives no opinion at Off, its own-files check included, where it can still run the engine and settle the tier, and answers as an engine crash where it can't ([SECURITY.md](../SECURITY.md#design-guarantees)). `gate-bash-secrets`, `gate-read`, `gate-tamper` and `gate-mcp` judge only whether the call reads or writes SafeAI's own files ([own files](tiers.md#safeais-own-files)) and refuse that, saying so; the other PreToolUse gates, `gate-permission`, `gate-config`, `firewall-sync`, `gate-prompt-expansion`, `redact` and `failure-notice` print nothing; `prompt-guard` and `pending-notice` only show and take confirmation codes (only when Claude Code itself ran the hook, and a code confirms only a change to the project's own tier or `env_read`); `verify session` prints one line saying that SafeAI is off, with any codes waiting for you, and takes the plugin's sandbox block out of a project that still has it. `session-end` keeps its bookkeeping.

## Environment variables

| Variable | Effect |
|---|---|
| `SAFE_AI_SKILL_DISABLE=1` | The shim turns the hooks off. Ignored (the hooks keep running) in strict mode, or when the project's committed `.claude/settings.json` mentions it or cannot be read. SessionStart reports it. The tier `off` has the same effect on the hooks, but only you can choose it, with a confirmation code, for one project or for all |
| `SAFE_AI_SKILL_STRICT=1` | If the engine cannot run, block instead of failing open |
| `SAFE_AI_SKILL_TIER` | Raise the tier for this process; it can never lower it. `SAFE_AI_SKILL_PROFILE` is the old name |
| `SAFE_AI_SKILL_SOLANA` | `on`, `true`, `yes` or `1` turns on [the Solana rules](#the-solana-switch); it can never turn them off |
| `SAFE_AI_SKILL_SHIM_CACHE=0` | Turn off the shim's verified-hash cache, so every hook call hashes the engine binary again |
| `SAFE_AI_SKILL_DATA` | Absolute path of the standalone data dir (used when the plugin's dir is not in play) |
| `SAFE_AI_SKILL_BIN_DIR` | Where `install.sh` puts the binary (default `~/.local/bin`) |
| `SAFE_AI_SKILL_VERSION` | Release `install.sh` installs, CLI and plugin, with the plugin [pinned](testing.md#a-pinned-plugin) there (default: the version it ships with, not pinned); `install.sh --version X.Y.Z` wins over it |
| `SAFE_AI_SKILL_PLUGIN` | `0`: `install.sh` installs the CLI only, without the Claude Code plugin that runs the hooks. `install.sh --solana` also writes `solana: on` into `~/.safe-ai-skill/policy.yaml` ([the Solana switch](#the-solana-switch)) |
| `SAFE_AI_SKILL_HOME` | Install root for `install --from`, like `--home` |
| `SAFE_AI_SKILL_HEADLESS`, `KIT_FIREWALL_HEADLESS` | `1`, `true` or `yes` makes the run headless; `0`, `false` or `no` makes it interactive (see below) |
| `CONFIRM_MAINNET` | `1`, `true` or `yes` lets a headless run make a mainnet move below High, wrapped SOL within the spend caps, outside a nested session (a `solana transfer` or `pay` there stays refused); ignored when the project's own settings set it (see below) |
| `SAFE_AI_SKILL_DEADLINE_MS` | Shortens the 8 s per-gate deadline after which a gate answers `ask` (`gate-permission`: its hard-guard answer; `gate-prompt-expansion expansion`: a block); it cannot lengthen it, and the floor is 2 s |
| `SAFE_AI_SKILL_ENGINE` | Engine path for the opencode plugin |
| `CLAUDE_PLUGIN_DATA`, `CLAUDE_CONFIG_DIR`, `CLAUDE_PROJECT_DIR` | Set by Claude Code; the CLI reads them to find the same state and project |
| `CLAUDE_PLUGIN_OPTION_SANDBOX` | Set by Claude Code for the hooks: the plugin option "Manage Claude Code's sandbox" (`ask`, `on` or `off`; anything else counts as `ask`). It decides where a sandbox is started, never whether one that is managed stays up |

The headless rule (which variables decide, in what order, and what a headless run does with each kind of `ask`) is in [docs/tiers.md](tiers.md#headless). A plain `claude -p` run is headless, and no confirmation code is shown or accepted there.
