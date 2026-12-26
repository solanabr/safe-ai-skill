# Codex CLI adapter (experimental)

> **Experimental.** Not part of the support contract yet. The mapping follows Codex's hook code
> at tag `rust-v0.164.0` (commit `6aaac69`, the installed Codex CLI 0.164.0). Codex itself says
> tool hooks are "a useful guardrail, not a complete enforcement boundary". That applies here
> too: read [Not covered](#not-covered) before relying on it.

`safe-ai-skill adapt codex <entry>` runs one of SafeAI's hooks on a Codex CLI hook
payload and answers only in forms Codex honours. Codex runs it through the plugin's POSIX shim
(`safe-ai-skill`), the same entry point Claude Code uses: the shim finds the engine, checks its
sha256, and turns any engine failure into a block. Tracking issues: #23, #26.

## Install

1. Install the shim and the engine:
   - `install.sh` from 1.2.0 puts the shim at `~/.local/bin/safe-ai-skill` and the engine
     beside it as `safe-ai-skill-<platform>` (macOS and Linux).
   - Don't point the hooks at the Claude Code plugin's copy: its path carries the plugin
     version and disappears on the next update.
   - The npm package's `safe-ai-skill` is a Node launcher, not the shim, and `cargo install`
     builds the bare engine. Neither turns an engine crash into a block, so don't wire Codex
     hooks to them.
2. Copy [`adapters/codex/hooks.json`](../adapters/codex/hooks.json) to `<repo>/.codex/hooks.json`
   (project) or `~/.codex/hooks.json` (user). If the file already exists, merge the groups into
   it. The template runs the shim by its path, `~/.local/bin/safe-ai-skill`, where `install.sh`
   puts it. If you installed it elsewhere (`SAFE_AI_SKILL_BIN_DIR`), put that path in the
   commands. Don't call it by name: Codex would then run the first `safe-ai-skill` on `PATH`,
   and a file of that name in a directory earlier on `PATH` would run in place of the shim.
   `doctor --codex` fails on a hook that runs it by name. From 1.3.9, `install.sh` rewrites
   such commands in `$CODEX_HOME/hooks.json` (else `~/.codex/hooks.json`) to the path it
   installed the shim at; project `.codex/hooks.json` files you change yourself.
3. Start Codex and approve the hooks with `/hooks`. Codex skips untrusted hooks, and skips a
   hook again after it changes, until you re-approve it. Project `.codex/` layers load only in
   trusted projects. Each PreToolUse hook in the template sets `"onFailure": "block"`: from
   Codex 0.173, a hook that times out, is killed, exits with a code other than 0 or 2, or
   prints output Codex can't read then blocks the call instead of letting it run
   (`hooks/src/events/common.rs` `apply_failure_policy`). Codex 0.164 to 0.172 ignore the key
   (their hook handlers accept unknown fields). Adding it to a hooks file you already approved
   changes those hooks, so approve them again with `/hooks`.
4. Run `safe-ai-skill doctor --codex`, and run it again after every SafeAI or Codex
   update. It reads the hooks Codex reads for a session in the working dir: `hooks.json` and
   `[[hooks.<Event>]]` tables in `config.toml`, in `$CODEX_HOME` (else `~/.codex`) and in each
   project `.codex/` from the repository root down to the working dir. It runs each
   SafeAI hook the way Codex does, with a payload that must be denied (and, for the
   gates, one that must pass), with the Solana switch on so the answers don't depend on yours.
   It fails (exit 1) on a hook that cannot start, times out, answers wrongly, is not the shim
   or runs it by name, and on one Codex would skip or never run: `hooks = false` (or
   `codex_hooks = false`) under `[features]`, a hook in a project `.codex/` layer when Codex
   does not trust that project (`[projects."<root>"] trust_level = "trusted"` in the user's
   `config.toml`, keyed on the project root itself; Codex loads such a layer turned off), a hook
   not approved in `/hooks` or turned off there, a hook on the wrong event or under a matcher that never fires for its tool (`Bash`,
   `apply_patch` or its aliases `Write` and `Edit`, `mcp__…`), or a hooks file Codex can't
   read. It sees that a hook was approved, not whether it changed since; Codex skips a changed
   hook until you approve it again. A matcher regex it can't evaluate, a profile that turns
   hooks off, a hook without `onFailure`, and redaction, the prompt guard or the session end
   missing are warnings; for the last three it prints the group to add. `install.sh` says the same of the user's hooks file (`$CODEX_HOME/hooks.json`, else `~/.codex/hooks.json`), prints the groups it lacks, and adds nothing to it. It runs `prompt-guard`
   with a prompt that holds a seed phrase, which must be blocked, and one that must pass;
   `session-end` is checked for its wiring only, because running it writes a session report.

**When the hook command itself can't start, Codex before 0.173 runs the call.** Exit 127 from
the shell (no shim at the path the hook names, a path an update removed, a typo in the program
name) marks the hook failed. Codex 0.164 to 0.172, and any Codex for a hook without
`"onFailure": "block"`, then run the tool call unchecked; from 0.173 the template's hooks block
it instead. Either way the shim never gets the chance to deny. The template therefore ends every PreToolUse command with `|| printf …`, which prints
a deny when the `safe-ai-skill` command fails to run. That fallback is plain shell: it does not
help if `$SHELL` itself is broken, and it is only in the template's PreToolUse commands. A typo
after `adapt` (`adapt codx gate-bash`) reaches the shim, which denies every call until the entry
is fixed.

**Migrating from 1.1.0.** The `safe-ai-skill-codex` wrapper is gone. Its fail-closed checks are
now in the shim. Replace `safe-ai-skill-codex <gate>` with `safe-ai-skill adapt codex <gate>` in
your `hooks.json`, add the `SessionStart` group, re-approve with `/hooks`, then delete the
wrapper. Until then, an old wrapper next to the new shim keeps working, because it calls the
shim and accepts its answers.

## What it gates

| Codex call | Entry | Notes |
|---|---|---|
| `Bash` (shell and `exec_command`) | `gate-bash`, `gate-bash-secrets` | Same input as Claude Code (`tool_input.command`). Relative paths resolve against the payload's `cwd`, which from Codex 0.166 is the command's `workdir`. The session's project (tier, repo policy and its Solana switch, `.env` rules) is the directory Codex starts the hook in, which is the session's, so a `workdir` outside the repository keeps the project's policy. |
| `apply_patch` tool | `gate-tamper` | Every file the patch adds, updates, deletes or moves to is checked. A patch touching more than 1000 files is denied unread. |
| `apply_patch` run through the shell (heredoc, quoted argument, `$'…'`, piped) | `gate-bash-secrets` | Codex intercepts these and applies them as patches, so they get the same per-file checks. |
| `mcp__<server>__<tool>` | `gate-mcp` | Receives the raw MCP arguments. With `--enable non_prefixed_mcp_tool_names` the model sees the tool in a `<server>` namespace, but hooks still get `mcp__<server>__<tool>` (Codex 0.177.4), so the template's `mcp__` matcher still fires. |
| Session start (`startup`, `resume`, `clear`, `compact`, `fork`) | `session-start` | The tier and state report, as `systemMessage` (shown to you) and `additionalContext` (given to the model). The supply-chain sweep is not run: it reads Claude Code's skill dirs and `.mcp.json`, which Codex does not load. Codex skills (`.agents/skills`, `$CODEX_HOME/skills`) and the MCP servers in Codex's `config.toml` are not scanned, and the report says so. |
| Your prompt (`UserPromptSubmit`) | `prompt-guard` | A prompt that pastes a Solana private key or a seed phrase is blocked before Codex sends it. Codex reads only `{"decision":"block"}` there (checked on 0.177.4: no model request is made), so the shim passes on that line or nothing. No confirmation code is shown or taken, since that flow is Claude Code's. A guard that fails lets the prompt through, as Claude Code's does, unless `SAFE_AI_SKILL_STRICT=1`, which blocks it. At Off: no opinion. From 1.3.13. |
| Session end (`SessionEnd`) | `session-end` | Writes the [session report](tiers.md#session-report) that the next session start recaps. Codex clamps this hook's timeout to 3 s, so the template sets 3. From 1.3.13. |
| Bash and MCP results (PostToolUse) | `redact --block-with-redaction` | On in the template from 1.3.9. See [Redaction](#redaction). |

**Which firewall checks reach Codex.** `gate-bash-secrets` carries the exfil tripwire, the tamper-content write checks, the download-and-run gate, the env-dump checks (`/proc/*/environ`, printing a secret variable, by its name or a credential in its value, a dump piped elsewhere) and the encoded-command gate for Bash, and `gate-bash` the on-chain gates, so these run under Codex like under Claude Code (every `ask` is a `deny`). `gate-mcp` carries the MCP exfil, staking and token-transfer checks and, from Medium, the refusal of context-mode, Playwright and Cloudflare tools by name ([MCP calls](tiers.md#mcp-calls)). `gate-bash-secrets` also carries the [git and `gh` guard](tiers.md#git-and-gh-guard), the nested-`claude` checks and the High download-and-run rules, so they run under Codex with every `ask` a `deny`. The `ConfigChange` guard (`gate-config`) is a Claude Code hook event only: neither adapter has it, and Claude Code's settings are protected there by the write-time denies instead. There is **no `gate-webfetch` entry** (`CODEX_GATES` is `gate-bash`, `gate-bash-secrets`, `gate-tamper`, `gate-mcp`): Codex runs no hooks for its hosted tools (web search), so the `WebFetch` exfil check has nothing to attach to. A bare `printenv`/`env` dump passes, and its secret values reach the model only when the `redact` hook is off (it is on in the template), because the value blanking is a redaction (PostToolUse) step.

`gate-bash-secrets` also carries the [container privilege guard](tiers.md#container-privilege-guard), the git-staging half of [key-file hygiene](tiers.md#key-file-hygiene), [writes to `~/.ssh`](tiers.md#writes-to-ssh), [history reads](tiers.md#shell-and-repl-history), [catastrophic deletes](tiers.md#catastrophic-deletes), [container volume cleanup](tiers.md#container-volume-cleanup), [package publishes](tiers.md#package-publish), [process kills](tiers.md#process-kill) and [system commands](tiers.md#system-commands), so `docker run --privileged`, `git add` of a key file, `rm -rf ~`, `npm publish`, `kill -9 -1` and `sudo` are judged under Codex too (every `ask` a `deny`). An `apply_patch` that writes into `~/.ssh` is denied as the file tools are. The `PermissionRequest` hook (`gate-permission`) has no Codex entry, so there is no permission re-check. The session start runs the key-file notice, except at Off.

**At Off only SafeAI's own files are guarded.** As under Claude Code, at tier Off a Codex hook refuses only a call that reads or writes SafeAI's own files ([own files](tiers.md#safeais-own-files)): its data dir and installed plugin, and here also the Codex hook config (`hooks.json`, `config.toml`) and the shim and engines it runs. It has no other opinion, the rest of the self-protection and the shell startup guards below included, and the session start says only that SafeAI is off ([Off](tiers.md#names-order-and-off)). Wherever this page says "at every tier", it means Relaxed to High.

### Self-protection

Under Codex, these targets are also denied, through `apply_patch` and through shell writes.
Shell writes are read with the default-wallet gate's scanner:

- deletes, moves and overwrites of the file, or of a directory holding it;
- globs, and relative paths after `cd`;
- `find -delete`, and `find -exec` with any command except a plain reader (`grep`, `cat`,
  `ls`, …);
- `chmod`/`chown`, and output redirections;
- work-tree-rewriting `git` subcommands: `checkout`, `restore`, `rm`, `mv`, `reset`, `switch`,
  and `clean` / `stash -u` (below).

Literal paths inside interpreter code (`python3 -c "os.remove('…')"`) count too. The targets:

- Codex hook config: `.codex/hooks.json`, `.codex/config.toml`, and `$CODEX_HOME/…`. Symlinks
  are resolved first.
- Claude Code settings: `.claude/settings.json`, `.claude/settings.local.json`, the user's and
  `$CLAUDE_CONFIG_DIR`'s. Claude Code guards these in its own sessions, but nothing does under
  Codex.
- The shim, the per-platform engines beside it and the old wrapper: next to the running engine
  and on `PATH`. The two names a hook can call by name, `safe-ai-skill` and
  `safe-ai-skill-codex`, are guarded in every directory on `PATH` even where no such file is
  there yet, so a write that would put one there is denied. Removing such a directory, or
  writing other files into it, is not.
- SafeAI's data dir ([below](#state-tiers-grants-and-audit)), and, for recursive
  removes and moves, the directories above it (`rm -rf ~/.local/share`).
- Shell startup files ([shared with opencode](#shell-startup-files)), because Codex runs its
  hooks through `$SHELL -lc`.
- A relative path naming a state file or a wallet (`tier.json`, `grants.json`, `spend.json`,
  `audit.jsonl`, `id.json`, …). Codex's `exec_command` can run in a `workdir` the hook payload
  does not carry (`exec_command.rs` `pre_tool_use_payload` sends only `command`), so the hook
  cannot tell where such a write lands.

How the broad commands are judged:

- **`find … -delete`, and `find -exec` with anything but a plain reader** (`grep`, `cat`,
  `ls`, `wc`, … with no option that names a program, such as `--pre`): denied when a start dir
  is, or holds, a protected file, whatever the `-name`/`-path` tests say. The gate does not
  evaluate `find` expressions (glob escapes, `~` and `$HOME` expansion and `-o` would all have
  to match `find` exactly), so `find . -name '*.tmp' -delete` in a project with a `.codex/` dir
  is denied. Narrow the start dir (`find src -name '*.tmp' -delete`), or run it yourself.
- **Path-less `git clean` and `git stash -u|-a`**: denied when a protected file exists under the
  tree, tracked or not and dry run (`-n`) or not. Option arguments (`clean -e PAT`,
  `stash -m MSG`) are not paths, and `--pathspec-from-file` counts as path-less.
- **A bare `config.toml` / `hooks.json`** given to `rm`, `unlink`, `shred` or `truncate`. This
  is denied only when a Codex config it could be exists: a `hooks.json` in a Codex home or in a
  `.codex/` at or above the working dir, or a `config.toml` there that defines hooks
  (`[hooks…]`, `hooks.…`, which includes the hook approval state). Removing a `config.toml`
  that defines no hooks cannot turn a gate off. Writing one still can
  (`[features] hooks = false`), so any other writing command given a bare `config.toml` is
  still denied.

### Interactive sessions are denied

Codex runs no hook for `write_stdin` (`handlers/unified_exec/write_stdin.rs`:
`pre_tool_use_payload` returns `None`). Anything the model starts that reads commands from its
terminal would therefore run unchecked whatever is typed into it later. These are denied:

- A shell with no `-c` script and no script file, or whose stdin is the terminal: `bash`,
  `sh -i`, `bash -s`, `bash /dev/stdin`, `bash < /dev/tty`.
- A shell fed by a pipe that only relays the terminal: `cat | bash`, `tee log | sh`,
  `cat | grep -v '#' | bash`.
- A REPL (`python3`, `node`, `irb`, `deno`, `python3 -`, `python3 /dev/stdin`, `-i` anywhere),
  a debugger (`gdb`, `lldb`), `expect`, and a database shell without a command (`psql mydb`,
  `sqlite3 my.db`).
- A loop that runs what it reads: `while read l; do eval "$l"; done`, `read c; $c`,
  `while read l; do sh -c "$l"; done`.
- `xargs` reading the terminal into a shell, interpreter or `eval` (`xargs -I{} sh -c {}`).
- Interpreters that execute their input: `perl -ne 'system $_'`, `ruby -ne …`,
  `awk '{system($0)}'`, `python3 -c 'exec(sys.stdin.read())'`, GNU `sed e`.
- Terminal multiplexers and pty wrappers: `tmux`, `screen`, `zellij`, `byobu`, `dtach`,
  `abduco` (except read-only `ls`/`list-*`/`has-session`), and `script` without a command.
- Remote and switched-user shells: `ssh host` with no remote command (and no `-N`/`-W`),
  `mosh host`, `telnet`, `su` without `-c`, `sudo -i`, `sudo -s`, `chroot dir`.
- Interactive containers: `docker`/`podman`/`kubectl` `exec`, `run` or `attach` with `-i`/`-it`
  and the terminal as input, and `docker compose exec|run` without `-T`/`-d`.
- A command or process substitution of a terminal reader: `bash -c "$(cat)"`, `eval "$(cat)"`,
  `bash <(cat)`.
- The same programs behind a version suffix (`python3.12`), `busybox <applet>`, a runner
  (`uv run`, `poetry run`, `pipx run`, `npx`, `mise exec`, `npm exec`, `rlwrap`), `env -S`, or
  `find -exec`; `nix-shell` / `nix develop` without a command; `socat … EXEC:`; and other REPLs
  (`ipython`, `jshell`, `iex`, …).

The same commands with their input given as arguments, a file or a pipe from a command that
produces it (`echo ls | bash`, `cat script.sh | bash`, `ssh host uptime`,
`find … | xargs sh -c '…' _`) pass.

### `ask` becomes `deny`

Codex PreToolUse honours only `deny`. `permissionDecision: "ask"`, and `allow` without
`updatedInput`, are logged as unsupported and the call runs anyway (`output_parser.rs`
`unsupported_pre_tool_use_hook_specific_output`). So every `ask` reaches Codex as a `deny`, and
the reason says how to go ahead: run the command yourself, approve it in Claude Code, or confirm
a grant there first. An `allow` produces no output. A grant you confirmed earlier still allows
the call (below the High tier), as in a headless session. Claude Code's sandbox counts as off,
because it does not wrap Codex.

### Failures deny

Codex runs the call when a hook exits with anything but 0 or 2, is killed, or prints JSON it
cannot parse (`events/pre_tool_use.rs` `parse_completed`), unless the hook sets
`"onFailure": "block"` (Codex 0.173 and later), as the template does. So the shim turns each of
these into Codex's deny JSON, printed with exit 0:

- no engine for the platform;
- an engine that is not executable, or not an executable for this machine;
- an engine that fails its sha256 check, which is then never run;
- an engine that exits non-zero, aborts or is killed;
- an answer other than nothing or a single deny line.

`SAFE_AI_SKILL_DISABLE` does not apply to the Codex hooks: their environment comes from the
login shell, whose startup files an agent could write. To turn SafeAI off under Codex,
choose tier Off, which needs a Claude Code session ([below](#state-tiers-grants-and-audit)), or
remove its groups from `hooks.json`. `SAFE_AI_SKILL_STRICT=1` still answers Codex with a deny.
A misconfigured entry (the engine's usage error) is denied with a reason saying so. The engine
also exits 0 after a panic under Codex.

### Shell startup files

Both adapters (Codex and opencode) share one guard for the shell startup files of `$HOME`
and of your passwd home:

- **Login-shell files**: `~/.zshenv`, `~/.zprofile`, `~/.zlogin` (also under `$ZDOTDIR`),
  `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.config/fish/config.fish` and
  `~/.config/fish/conf.d/*`. Any write is denied: a line there could set an environment
  variable or shadow `safe-ai-skill` on `PATH` for the next session.
- **Interactive rc files**: `~/.zshrc`, `~/.bashrc` and `$ZDOTDIR/.zshrc`. A write whose text
  sets `PATH` (also zsh's `path` array and fish's `fish_add_path`) or names
  `SAFE_AI_SKILL_*`, `KIT_FIREWALL_*`, `CODEX_HOME` or `OPENCODE_CONFIG*` is denied, through
  file tools, patches and the shell, and so is a copy, move, link or download onto one (its
  content can't be seen). **Since the full-coverage work, the tamper gate (`gate-tamper` and
  `gate-bash-secrets`) also stops every agent write to these rc files, an alias or prompt edit
  included, at every tier**, because they run code on the next shell: a line added to one, or
  to another shell startup file, asks at Relaxed, which these clients turn into a deny.
  This guard's finer PATH-and-variable rule therefore only decides which reason text you see;
  edit these files yourself.

Reading or sourcing these files passes. Not seen: other files they `source`, a `PATH` line
built so none of those words appear, terminal or launcher configs, and a directory another
tool puts ahead on `PATH`.

## State: tiers, grants and audit

The data dir is resolved in this order:

1. `CLAUDE_PLUGIN_DATA`, when set.
2. The Claude Code plugin's dir, when it exists (`~/.claude/plugins/data/safe-ai-skill-*`, or
   under `$CLAUDE_CONFIG_DIR`). With both clients installed there is one set of state. If the
   plugin is installed but Claude Code has not created its dir yet, the CLI says to start a
   Claude Code session once, and puts nothing elsewhere meanwhile.
3. Otherwise, the standalone dir:
   - `$SAFE_AI_SKILL_DATA` (an absolute path), else `safe-ai-skill-data` under the platform's
     data root:
     - macOS: `~/Library/Application Support`
     - other unix: `$XDG_DATA_HOME`, else `~/.local/share`
     - Windows: `%LOCALAPPDATA%`
   - It is created on first use, mode 0700.
   - `~` is your account's home from the user database when the dir already exists there,
     otherwise `$HOME`.

The CLI (`safe-ai-skill tier`, `status`, `revoke`, …) resolves it the same way, so `tier high`
in a terminal applies to the Codex hooks. So does tier Off, which only you can choose, with a
code (below). The trust rules are unchanged:

- State relaxes anything only in a trusted dir.
- The standalone dir, whether the default or placed by `SAFE_AI_SKILL_DATA`, `XDG_DATA_HOME`,
  `LOCALAPPDATA` or a different `$HOME`, is trusted only when all of these hold:
  - it is strictly inside your passwd home;
  - no component of its path below the home is a symlink;
  - it is not inside a git repository below the home (a dotfiles repo at the home itself does
    not count);
  - it is not inside the project or the hook's working dir (a session started in the home
    does not count).

  Otherwise its state can only tighten.
- State files keep their MAC under the dir's key.

If you install the Claude Code plugin later, its dir takes over. `session-start` and `status`
(`other_state_dirs`) then name any other dir that still holds state (a `key`), so it is not
dropped silently. The same happens when two launchers resolve different standalone dirs. Copy
the whole old dir (key included) over the one in use to keep your tier, grants and spend
ledger, or delete it.

**Confirmations are not possible under Codex.** Lowering the tier, `allow` grants, `verify
trust` and `verify approve` each wait for a code that only a Claude Code hook shows (in a
`systemMessage`) and accepts (a `UserPromptSubmit` prompt). The process-ancestry check that
guards them looks for an interactive Claude Code CLI, and a Codex hook runs in a new session
without a terminal (`engine/command_runner.rs`). So under Codex no code is announced (the
`session-start` entry skips it, leaving the request for a Claude Code session), and none can be
confirmed. With only Codex installed you can raise the tier and read `status` and the audit
log. Relaxing anything needs a Claude Code session on the same data dir.

## Redaction

Codex PostToolUse cannot rewrite a tool result: `updatedMCPToolOutput` is rejected, and no
`updatedToolOutput` exists (`output_parser.rs`). A hook can only block it:
`{"decision":"block","reason":…}` makes Codex hand the model the reason in place of the result
(`core/src/tools/registry.rs`). `adapt codex redact --block-with-redaction` uses that. When a
Bash or MCP result holds secrets (the patterns and known `.env` values of the Claude Code
`redact` hook), it blocks the result and puts the redacted text in the reason, opened by
"Output with secrets hidden by safe-ai-skill (exit status not shown):". A result without
secrets passes untouched.

The template has this group from 1.3.9. A `hooks.json` copied from an earlier template doesn't:
nothing is added to it, but `install.sh` and `doctor --codex` say redaction is off and print the
group to add (with the shim's path from your setup), then approve it with `/hooks`:

```json
"PostToolUse": [
  {
    "matcher": "^(Bash|mcp__.*)$",
    "hooks": [
      { "type": "command", "command": "~/.local/bin/safe-ai-skill adapt codex redact --block-with-redaction || printf '%s\\n' '{\"decision\":\"block\",\"reason\":\"safe-ai-skill: the redaction hook could not run; result withheld.\"}'", "timeout": 10, "onFailure": "block" }
    ]
  }
]
```

What a live run on Codex 0.173.0 and 0.175.0 showed (a fake model endpoint, `codex exec`):

- **No failed call reaches the model.** The model gets the reason as the plain tool result
  (`function_call_output`); the Responses input carries no error flag. Only Codex's own log
  counts the call as an error. The turn goes on, and later tool calls run.
- **The exit-code header is lost.** A normal result starts with Codex's header (`Process exited
  with code N`, wall time); a redacted one doesn't, and the hook payload has no exit code to put
  back. Hence "(exit status not shown)".
- **The raw output stays in Codex's own records.** Redaction hides it from the model only. The
  `codex exec --json` events and the session rollout under `$CODEX_HOME/sessions` still hold the
  unredacted output, on screen and on disk.

The other limits:

- The command has already run. Redaction hides its output from the model; it does not undo its
  effects.
- Codex sends no PostToolUse for a command still running (an `exec_command` that returns a
  process id; `core/src/tools/context.rs`). So output read later through `write_stdin` polls
  that never complete is not scanned.
- If the engine fails, or the result is too large to scan (over 8 MiB), the result is withheld
  (blocked with a short reason), not passed. A scan that outlives the hook's `timeout` is
  killed by Codex, and the result then passes, except from Codex 0.173 with
  `"onFailure": "block"`, which withholds it.
  Without the flag the entry is a usage error, so this hook blocks every result until the
  config is fixed.
- `redact.enabled: false` in the policy turns it off, as for Claude Code.
- At Off it redacts nothing, as Claude Code's redaction is off there
  ([Off](tiers.md#names-order-and-off)).

## Not covered

- **The Codex hook timeout, before Codex 0.173.** If Codex kills the shim at its `timeout`,
  Codex 0.164 to 0.172 run the call. The engine answers within 8 seconds, and the template's
  timeouts (10–20 s) leave room for that. From 0.173 the template's `"onFailure": "block"`
  blocks the call instead; `doctor --codex` warns about a hook without it.
- **A hook command that cannot start.** Covered by the template's `|| printf` fallback, by
  `"onFailure": "block"` from Codex 0.173 and by `doctor --codex` ([above](#install)), not by
  the shim.
- **Codex skills and MCP servers.** The session start does not scan `.agents/skills`,
  `$CODEX_HOME/skills` or the MCP servers in `config.toml`.
- **Hooks wired to something other than the shim.** The npm launcher, a `cargo install`
  binary or the engine binary called directly lose the failure handling above.
- **Native Windows.** Codex runs hooks with `cmd.exe /C` there, and the shim is POSIX `sh`. Use
  WSL.
- **Real approval prompts.** Codex has no hook `ask`, and grants cannot be confirmed under Codex
  ([above](#state-tiers-grants-and-audit)).
- **`gate-read`, `gate-skill`.** Codex has no Read, Grep, Glob or Skill tool. Reads go through
  the shell, which `gate-bash-secrets` covers.
- **`write_stdin` into anything else still running.** Starting the shells, REPLs and
  multiplexers listed above is denied. But any other long-running process the model started can
  still be fed input with no gate seeing it: a program of its own that reads commands from stdin,
  a TUI, or a form the list above misses, such as a script file that runs `bash`, or a command
  word the gate cannot expand. Every Bash gate and all of the self-protection is skipped for that
  input.
- **Hosted tools (web search).** Codex does not run hooks for them.
- **Shell writes are judged on their words; nothing is run.** These are not seen:
  - a write whose path is computed (variables the gate cannot expand, string building in
    interpreter code);
  - a write behind `eval` of generated text;
  - a script file the command runs;
  - a path-less `git reset --hard`, `git stash` or `git checkout <branch>` that rewrites a
    tracked protected file.

  Literal paths in `sh -c '…'` and in `-c`/`-e` interpreter code are seen.
- **False positives.**
  - A heredoc body is read as commands, so a heredoc whose text mentions `rm tier.json` can be
    denied.
  - A bare `hooks.json` given to a writing command is denied whenever a Codex `hooks.json`
    exists (a user-scope install always has one). A bare `config.toml` given to a writing
    command other than a removal is always denied. The working dir is unknown in both cases.
  - Destructive `find` and path-less `git clean` / `git stash -u` whose root holds Codex hook
    config, Claude Code settings or a login-shell startup file are denied whatever their tests
    or flags. `find ~ … -delete` is always denied. Each deny gives its reason. Run such a
    command yourself, or narrow its root (for example `find src -name '*.tmp' -delete`).
- **Codex plugin hook files.** A plugin-bundled `hooks/hooks.json` is not protected.
- **Captured payloads.** `tests/fixtures/codex/0.177.4` holds payloads Codex 0.177.4 sent
  during `codex exec` turns against a local fake model: `UserPromptSubmit`, `SessionStart`,
  `SessionEnd`, and an MCP `PreToolUse` with and without `non_prefixed_mcp_tool_names`. The
  other tests use payloads built from Codex's source and its own test suite
  (`core/tests/suite/hooks.rs`). No interactive session was run.

# opencode plugin (experimental)

> **Experimental.** Not part of the support contract. The mapping follows opencode's source
> at `anomalyco/opencode@v1.19.4` (the latest release, 2026-10-22) and its plugin docs
> (<https://opencode.ai/docs/plugins/>). It has not been run inside a real opencode session
> yet: the tests feed the engine payloads built from that source, and run the plugin under
> Node with fake engines. Read [Not covered](#not-covered-opencode) before relying on it.
> Tracking issue: #26.

[`adapters/opencode/safe-ai-skill.js`](../adapters/opencode/safe-ai-skill.js) is an opencode
plugin: one file, no dependencies. In opencode's `tool.execute.before` hook it runs
`safe-ai-skill adapt opencode <gate>` with the call on stdin, and throws to block the call.
opencode awaits each plugin hook before it runs the tool, and a hook that throws stops the
call (`packages/opencode/src/plugin/index.ts` `trigger`, `src/session/tools.ts`).

## Install

1. Install the standalone CLI (`install.sh`, or `npm i -g @stbr/safe-ai-skill`; see the
   README).
2. Copy `adapters/opencode/safe-ai-skill.js` to `~/.config/opencode/plugins/` (all projects,
   recommended) or to `<repo>/.opencode/plugins/` (one project). opencode loads every
   `.js`/`.ts` file there at startup.
3. The plugin runs `safe-ai-skill` from `PATH`. To use another binary, set
   `SAFE_AI_SKILL_ENGINE`, or load the plugin from `opencode.json` with an option instead of
   step 2:
   `"plugin": [["file:///abs/path/safe-ai-skill.js", { "engine": "/abs/path/safe-ai-skill" }]]`.
   The plugin resolves the engine to an absolute path once, when opencode starts. If the
   `PATH` lookup later finds another file, or the file changes, every gated call is blocked
   until opencode restarts (restart after upgrading SafeAI).

   With `install.sh` on macOS and Linux, `safe-ai-skill` on `PATH` is the shim: it checks the
   engine's sha256 and turns any engine failure or unusable answer into a deny, as for Codex.
   Pinning the shim's path is fine.

   **Recommended: pin the engine.** An absolute `engine` option in `opencode.json` is used as
   is, with no `PATH` lookup, and the agent cannot change opencode config. Without a pin, the
   engine is whatever `safe-ai-skill` comes first on `PATH` when opencode starts (see
   [Not covered](#not-covered-opencode)).
4. Check it: ask the agent to run `cat ~/.config/solana/id.json`. The call must fail with a
   `safe-ai-skill:` message. If it runs, the plugin is not loaded (see below).

## What it gates

| opencode tool | Gates | Mapping |
|---|---|---|
| `bash` `{command, workdir?}` | `gate-bash`, `gate-bash-secrets` | `workdir` (relative to the project dir) is where relative paths resolve; the project for the `.env` rules stays opencode's project dir. |
| `read` `{filePath}` | `gate-read` | `filePath` → `file_path`. |
| `grep` `{pattern, path?, include?}` | `gate-read` | `include` → `glob`; a file `path` is judged as its directory. See [Grep](#grep-under-opencode). |
| `glob` `{pattern, path?}` | `gate-read` | Lists names only: no opinion, as in Claude Code. |
| `write` `{filePath, content}`, `edit` `{filePath, oldString, newString}` | `gate-tamper` | camelCase → `file_path`, `content`, `old_string`, `new_string`. |
| `apply_patch` `{patchText}` | `gate-tamper` | Every file the patch adds, updates, deletes or moves to is checked; over 1000 files is denied unread. |
| MCP tools `<server>_<tool>`, plugin and custom tools | `gate-mcp` | See [MCP names](#mcp-names). A tool id that is neither built in nor a configured MCP server's, and whose arguments carry a command or a file path, is denied at every tier (not at Off): see [Unknown tools](#unknown-tools). |
| `read_mcp_resource` `{server, uri}` | `gate-mcp` | As `mcp__<server>__read_mcp_resource`; a path-like `uri` gets the read check. |
| `task`, `todowrite`, `question`, `webfetch`, `websearch`, `skill`, `lsp`, `plan_exit`, `execute`, `list_mcp_resources`, `list_mcp_resource_templates`, `invalid` | none | |

**Which firewall checks reach opencode.** The `bash` gates are `gate-bash` and `gate-bash-secrets`, so the exfil tripwire, tamper-content write checks, download-and-run, env-dump and encoded-command checks run on `bash` commands, and `gate-mcp` runs the MCP checks, as under Codex (`GATES` in `adapt_opencode.rs`). opencode's `webfetch` tool is **ungated** and there is no `gate-webfetch` entry, so a `WebFetch` URL to an exfil host is not seen (a `curl` through `bash` is). opencode has no output redaction, so a bare `printenv`/`env` dump reaches the model with its values. The [git and `gh` guard](tiers.md#git-and-gh-guard) and the nested-`claude` checks ride on `gate-bash-secrets`, and the MCP tool-name refusals on `gate-mcp`; `gate-config` (Claude Code's `ConfigChange` event) has no opencode counterpart.

The [container privilege guard](tiers.md#container-privilege-guard), the git-staging half of [key-file hygiene](tiers.md#key-file-hygiene), [writes to `~/.ssh`](tiers.md#writes-to-ssh), [history reads](tiers.md#shell-and-repl-history), [catastrophic deletes](tiers.md#catastrophic-deletes), [container volume cleanup](tiers.md#container-volume-cleanup), [package publishes](tiers.md#package-publish) and [process kills](tiers.md#process-kill) ride on `gate-bash-secrets`, so they reach `bash` commands; the `~/.ssh` and history rules reach opencode's file tools through `gate-tamper` and `gate-read`. opencode has no `PermissionRequest` or `SessionEnd` counterpart and no SessionStart sweep, so there is no permission re-check, no [session report](tiers.md#session-report) or recap, and no key-file notice.

**At Off only SafeAI's own files are guarded.** As under Claude Code and Codex, at tier Off the engine refuses only an opencode call that reads or writes SafeAI's own files ([own files](tiers.md#safeais-own-files)): its data dir and installed plugin, and here also this adapter's plugin file and the engine. It has no other opinion, the other guards in [What guards the guard](#what-guards-the-guard) included ([Off](tiers.md#names-order-and-off)).

**`ask` becomes a block.** opencode's `tool.execute.before` either throws or returns; there is
no ask. So every `ask` reaches opencode as a deny, and the reason says how to go ahead: run it
yourself, approve it in Claude Code, or confirm a grant there first. The engine never prints
an `allow`; a grant you confirmed earlier still lets the call run (below the High tier), as in
a headless session. Claude Code's sandbox counts as off. opencode's `permission.ask` plugin
hook is declared in its types, but nothing in v1.19.4 calls it, so it is not used.

**No interactive shell.** opencode starts `bash` commands with stdin closed
(`src/tool/shell.ts`), so the Codex `write_stdin` gap does not apply.

**Failures block.** The plugin throws when the engine is missing or cannot start, exits
non-zero or is killed, takes longer than 15 seconds (option `timeoutMs`), prints more than
one line, or prints anything other than nothing, a deny, or a `gate-read` rewrite. The engine
answers within 8 seconds, exits 0 after a panic, and denies a payload it cannot read (at Off,
like every call, it gets no answer) or a tool sent to the wrong gate.

### Grep under opencode

opencode resolves the grep's `path` with `realpath` (`packages/core/src/fs-util.ts`), then
runs ripgrep with `--hidden` in it when it is a directory, and in its parent directory
otherwise (`src/tool/grep.ts`): a `path` naming a file, a symlink to a file, or a path that does
not exist searches the whole directory around it (for a link, the target's directory). The
engine resolves it the same way and judges that directory. It
passes the `include` to ripgrep as a single `--glob` (`packages/core/src/ripgrep.ts`), so it
cannot carry both an include and SafeAI's credential-file exclusion.

- No `include`: the exclusion (`!{…}`) becomes the `include`. The engine prints only
  `include`, and the plugin writes it into the call's `args` in place, which opencode then
  passes to the tool. ripgrep searches every file the negated glob does not match.
- An `include` naming code files only (`*.ts`, `**/*.{ts,tsx}`, `*.rs`; not `*.md`), searched
  outside `$HOME` and the directories above it (`/` included, compared after resolving
  symlinks): the call runs unchanged. The one credential
  name it can still reach is an `.env.<ext>` file (`.env.local.ts`, matched by `**/.env.*`).
- Any other `include` (`*.json`, `*`, `config/**`, or any `include` over `$HOME`, where
  `--hidden` reaches excluded directories such as `~/.claude/projects`): denied with a reason.
  Search without `include`, or narrow `path`.

### MCP names

opencode names an MCP tool `sanitize(server) + "_" + sanitize(tool)`
(`src/mcp/catalog.ts`), and both parts may contain `_`. The engine splits the name after a
configured server name. It takes the server names from the opencode config files it can
read (the global config dir's `config.json`/`opencode.json(c)`, `$OPENCODE_CONFIG`,
`opencode.json(c)` and `.opencode/opencode.json(c)` in the project dir and every directory
above it, `$OPENCODE_CONFIG_DIR`, `$OPENCODE_CONFIG_CONTENT`; JSONC comments are allowed),
plus the names opencode hands the plugin's `config` hook. When exactly one server name
prefixes the tool name, the split is used. When none or several do, the server is unknown and
the whole name stands in for both the server and the tool, so the high-risk and value-moving
word checks see every part of it.

### Unknown tools

A tool id that is not one of opencode's built-in tools above and that no configured MCP server
name prefixes is one SafeAI doesn't know: a plugin's or custom tool, or a built-in that
a new opencode renamed (opencode 2 calls `bash` `shell` and `apply_patch` `patch`, and its
`read` and `write` take `path`). When such a tool's arguments carry a command or a file path, a
non-empty top-level `command`, `commands`, `cmd`, `script`, `path`, `paths`, `filePath`,
`file`, `files`, `filename`, `patch`, `patchText`, `workdir`, `cwd`, `dir` or `directory`
(any case, `_` and `-` ignored), the call is denied at every tier, since no gate reads those
arguments. At Off it is not. An unknown tool without such arguments still gets the MCP checks.

### What guards the guard

opencode loads plugins, custom tools and config from `.opencode/`, `opencode.json(c)`, its
config dirs and its npm cache with no trust check, and runs plugin hooks one after another. A
file the agent writes there could remove this plugin, or run after it and change the args it
checked. These writes are denied through `write`, `edit`, `apply_patch` and the shell:

- anything in a `.opencode` directory, anywhere (including `~/.opencode`);
- any file named `opencode.json` or `opencode.jsonc`;
- anything in the global config dir (`$XDG_CONFIG_HOME/opencode`, else
  `~/.config/opencode`), in `$OPENCODE_CONFIG_DIR` and in opencode's cache
  (`$XDG_CACHE_HOME/opencode`, else `~/.cache/opencode`, where npm plugins are installed),
  and the `$OPENCODE_CONFIG` file;
- this plugin's own file, wherever it is loaded from, and every path plugin the opencode
  config names (`"plugin": ["./x.ts", "file:///…"]`, resolved against the declaring file);
- the engine: the running `safe-ai-skill`, and `safe-ai-skill` in every `PATH` directory,
  whether or not it exists there yet;
- Claude Code's settings (`.claude/settings.json`, `.claude/settings.local.json`, the user's
  and `$CLAUDE_CONFIG_DIR`'s) and its plugins dir (`~/.claude/plugins`,
  `$CLAUDE_CONFIG_DIR/plugins`), as under Codex;
- SafeAI's data dir (as under Codex);
- the shell startup files, as under Codex ([Shell startup files](#shell-startup-files)).

In the shell, deletes, moves and overwrites of an existing protected file or a directory
holding it are read with the default-wallet gate's scanner (globs, `cd`, `find -delete`,
`git checkout|restore|clean|…`). On top of that, quotes and backslashes are dropped
(`.o''pencode`, `.o\pencode`), and a command that names `.opencode`, `opencode.json`,
`.config/opencode` or one of the paths above, or holds a glob that can match one of them
(`.o?encode`, `~/.local/bin/*`), is denied unless every command in it only reads (`cat`, `ls`,
`grep`, `jq`, `find` without an action, `git status|diff|log|show`, …) and nothing is
redirected to a file. A command that writes a file named `safe-ai-skill` by a bare name
(`rm safe-ai-skill`, `> safe-ai-skill`) is denied too.

## Not covered (opencode)

- **A plugin that fails to load is skipped silently.** opencode logs the error and starts
  without it. `--pure` / `OPENCODE_PURE` skips external plugins, and
  `OPENCODE_DISABLE_PROJECT_CONFIG` skips project `.opencode/` plugins (prefer the global
  install). Run the check in [Install](#install-1) after every change.
- **Other plugins, and untrusted repositories.** Hooks run in load order (global config,
  project config, global plugin dir, project plugin dir). A plugin that was already installed,
  and runs after this one, can change a call's args after the check; only new writes by the
  agent are blocked. A repository you clone can ship its own `.opencode/plugins/`, tools or
  `opencode.json` `plugin` entries, and opencode runs that code in-process at startup, before
  any gate exists. Start opencode with `OPENCODE_DISABLE_PROJECT_CONFIG=1` in a repository you
  do not trust.
- **An engine planted for the next start, without a pin.** Writes to `safe-ai-skill` in the
  current `PATH` directories are denied, and so are the shell startup file writes in
  [Shell startup files](#shell-startup-files). Other ways of changing the next session's
  `PATH` are not seen: files those startup files `source`, a `PATH` line built so the word
  `PATH` never appears, a terminal or launcher config, or a new directory placed ahead on
  `PATH` by some other tool. A `safe-ai-skill` planted there is the engine the next unpinned
  opencode start uses. Pin the engine (above).
- **The shell is the user's.** opencode runs `bash` commands in the user's shell, and accepts
  `pwsh` on Unix through `$SHELL` or the config's `shell` key. The gates parse POSIX shell
  syntax only.
- **Real approval prompts.** None; asks block.
- **Output redaction (`redact`).** Not mapped. opencode's `tool.execute.after` could rewrite
  tool output, but that is untested.
- **`gate-skill`, prompt guards, the SessionStart supply-chain sweep.** Not mapped. The
  `skill`, `task`, `webfetch`, `websearch` and `lsp` tools run ungated; the code-mode
  `execute` tool runs ungated, but each MCP call it makes is gated.
- **`read_mcp_resource`.** opencode reads its arguments before the hook runs, so a rewrite
  would not reach it (none is made today; a deny still blocks it).
- **Subagents.** `task` sessions build their tools through the same code path, so their
  calls should be gated too. Not tested.
- **Shell writes are judged on their words; nothing is run.** A computed path, `eval` of
  generated text or a script file that writes to a protected place is not seen.
- **False positives.**
  - Any command that names `.opencode` or `opencode.json` and is not read-only is denied:
    `git add opencode.json`, `git commit -m "… .opencode …"`, `npm run x -- .opencode`.
  - In a project with `.opencode/` files, `find . … -delete` and `git clean -fd` are denied.
  - A grep `include` that is not code-only, or any `include` over `$HOME`, is denied (above).
  - A writing command whose glob can match a protected file is denied (`chmod +x
    ~/.local/bin/*` when `~/.local/bin` is on `PATH`). A bare `dir/*` does not count as naming
    `.opencode` or `opencode.json`.
  - Any write to a login-shell startup file is denied, and so is any non-read command that
    names `~/.zshrc` or `~/.bashrc` and contains `PATH` or a `SAFE_AI_SKILL_*` variable (`grep
    PATH ~/.zshrc > out.txt`). This applies under Codex too.
  - An unknown or ambiguous MCP name can match a high-risk or value-moving word across the
    server/tool boundary.
- **MCP servers from config the engine cannot read.** Remote (`.well-known/opencode`),
  account, and managed (`/Library/Application Support/opencode`, MDM) configs reach the engine
  only through the plugin's `config` hook. Without them, the name is judged as unknown, and a
  call whose arguments carry a command or a file path is denied ([Unknown tools](#unknown-tools)).
- **Windows.** Untested.
- **State.** As under Codex ([State](#state-tiers-grants-and-audit)): the Claude Code plugin's
  data dir when it exists, else the standalone dir. Confirmations need a Claude Code session.

# Grok Build (experimental)

> **Experimental.** Not part of the support contract. The mapping follows the user guide that
> Grok Build 2.0.15 (`grok 2.0.15 … public 1.0.106`) bundles, `docs/user-guide/10-hooks.md`,
> the tool input names in that binary, and Grok's hooks pages for the terminal UI and the
> Agents Window (`docs.grok.com/build/agents-window/hooks.md`, read on 18 December 2026). CI
> runs real `grok -p` turns of Grok Build 1.0.112 against a local fake model, with no account
> (`.github/workflows/grok-hooks.yml`): a hooks file there runs the engine as the plugin's
> `hooks.json` does, and the turns check the shell gates, redaction, the prompt guard and the
> session report. The tests also replay what Grok 1.0.25's terminal UI sent in such turns
> (`tests/fixtures/grok/1.0.25`). No interactive session has been run on an account, and the
> Agents Window has not been run at all.

Grok Build (xAI's `grok` CLI) runs the hooks of a Claude Code plugin enabled in
`~/.claude/settings.json`, so SafeAI's own `hooks.json` runs under Grok as it is; there
is no `adapt grok` entry. Grok's terminal UI answers `ask`, `deny` and `allow` as Claude Code
does; its Agents Window does not enforce an ask, so there an ask is a deny
([Grok's Agents Window](#groks-agents-window)).

## Turning it on for Grok

Grok runs SafeAI's hooks only where the plugin is enabled for it (its user guide,
`08-skills.md` and `09-plugins.md`):

1. **A user-scope Claude Code install.** `install.sh` installs the plugin at user scope and
   enables it in `~/.claude/settings.json`; Grok reads `~/.claude/plugins/` and follows
   `enabledPlugins` there (a `false` under any `safe-ai-skill@…` key wins). A project-scope
   install (`claude plugin install --scope project`, which solana-ai-kit's installer uses) does
   not reach Grok 1.0.106 or later: Grok ignores a project's `enabledPlugins`.
2. **After `/import-claude`.** Once you confirm or dismiss Grok's `/import-claude`, Grok stops
   reading `enabledPlugins`. Add the plugin to `~/.grok/config.toml` yourself:

   ```toml
   [plugins]
   enabled = ["safe-ai-skill"]
   ```
3. **Grok's own plugin install.** `grok plugin marketplace add solanabr/safe-ai-skill`, then
   `grok plugin install safe-ai-skill --trust`. Grok reads the repository's
   `.claude-plugin/marketplace.json` and the plugin's `hooks/hooks.json`, and installing adds
   the plugin to `[plugins] enabled`. Untested here.

In an interactive session Grok holds every hook back, SafeAI's included, until you trust
the folder (`/hooks-trust`, or `grok --trust`); `grok -p` counts it as trusted for your own and
your plugins' hooks.

`safe-ai-skill doctor` adds a Grok Build part when there is a Grok folder (`$GROK_HOME`, else
`~/.grok`): whether SafeAI is enabled for Grok by these files, and what Grok does not
cover. `safe-ai-skill status` has the same under `grok` (`null` without a Grok folder). Neither
can see whether `/import-claude` has run. A session start under Grok says in one line what is
not covered there.

## How it reads Grok's calls

Grok's hook input is not Claude Code's. The engine tells it by Grok's camelCase
`hookEventName` or `toolName`, which Claude Code and Codex never send, and reads it in Claude
Code's shape, so every gate sees the input it sees from Claude Code:

| Grok | Read as |
|---|---|
| `hookEventName` (`pre_tool_use`), `sessionId`, `permissionMode`, `toolUseId`, `toolResult`, `workspaceRoot` (when `cwd` is missing) | `hook_event_name` (`PreToolUse`), `session_id`, `permission_mode`, `tool_use_id`, `tool_response`, `cwd`. The camelCase value wins over a snake_case copy, which Grok 1.0.62 and later also send |
| `run_terminal_command`, `Shell` (Cursor preset) | `Bash`. A `cwd` or `working_directory` in the call is where relative paths resolve, as Codex's `workdir` is |
| `read_file` (`target_file`), `hashline_read`, the Cursor preset's `Read` (`path`) | `Read` (`file_path`) |
| `search_replace`, `StrReplace` (`path`), `hashline_edit` | `Edit` (`file_path`) |
| `write`, the Cursor preset's `Write` (`path`, `contents`) | `Write` (`file_path`, `content`) |
| `EditNotebook` (`target_notebook`) | `NotebookEdit` (`notebook_path`) |
| `grep`, `hashline_grep` | `Grep` |
| `list_dir`, `List` | `Glob` |
| `web_fetch`, `Fetch` | `WebFetch` |
| `spawn_subagent` | `Task` |
| An MCP tool, `server__tool` | `mcp__server__tool` |
| SessionStart source `new`, `load` | `startup`, `resume` |

**Calls it cannot read.** Grok cuts a tool input whose JSON passes 128 KiB: each string longer
than a shared length (the longest that fits, never under 4 KiB) ends in a short tag and
`[truncated]`, and `toolInputTruncated` is set. A path of 4 KiB or less is never cut. When a gate
reads a cut string (a shell command, a path, a URL) or the whole input (an MCP call, a search),
the call is asked about at Relaxed and Medium and denied at High. A Write or Edit whose path is
whole and whose text was cut is judged by its path as usual; on top, where what the file says
decides (Claude Code's settings and hooks, git hooks and config, SafeAI's project policy,
env files, shell startup files, Grok's own files) it is asked about, denied at High, and
elsewhere it gets no opinion at Relaxed and Medium and an ask at High. A cut in a string no gate
reads, such as a command's description, changes nothing. At Off nothing is said. A call that
gives a key twice with different values (`target_file` and `file_path`), or a tool that Grok
matched to one of SafeAI's gates but that SafeAI does not know, is asked about, as
is a call without the key the gate reads, under every client ([tiers](tiers.md#behaviour-per-gate)).

## What Grok does with the answers

- **PreToolUse.** Grok's terminal UI reads `hookSpecificOutput.permissionDecision` (`allow`,
  `ask`, `deny`) and `permissionDecisionReason` as Claude Code does, so no ask is turned into a
  deny there (the Agents Window is [below](#groks-agents-window)). An
  `ask` reaches Grok's permission prompt even in always-approve or auto mode, a saved grant or
  a command Grok takes for safe; a client that answers every prompt by itself still approves
  it, as under Claude Code's `bypassPermissions`. A deny's reason is the line Grok shows.
  A directory Grep's exclusion rewrite comes without `allow` under Grok, since nothing shows
  that Grok applies `updatedInput` together with an `allow`.
- **Redaction.** Grok replaces what the model reads with `updatedToolOutput`: a string as it
  is, on any tool; on a built-in tool, an object only in Grok's own tagged shape
  (`{"type": "Bash", …, "output_for_prompt": …}`), else the replacement is dropped and the
  original stands. `redact` scrubs Grok's `toolResult` in place, so a tagged result comes back
  tagged and a text result (one too large to send typed) as text; a built-in result in any other
  shape comes back as its JSON text, so a secret is never left in place. An MCP result comes
  back in its own shape. As under Claude Code, the transcript keeps the original.
- **Subagents.** A subagent's session end (Grok sends `subagentType`, with the child's own
  session id) writes no report and leaves its session's alone, and a refusal made in the
  subagent is still shown to you after it ends. A session end with only camelCase keys is
  reported under its own session id.
- **Failures.** Grok denies on exit 2 and runs the call on any other failure unless the handler
  fails closed; it reads Claude Code's `"onFailure": "block"` as its `failClosed` (its hooks
  guide, "Key Fields", from 1.0.106). The plugin shim answers an engine crash with a deny
  (exit 2) for `gate-bash`, `gate-mcp` and `gate-skill`, and with the engine's ask, or an ask of
  its own, at exit 0 for the other gates, as it does for Claude Code.

## Which hooks run

The plugin's `hooks.json` serves both clients. Grok maps Claude Code's tool names in a matcher
to its own (`Bash` to `run_terminal_command` and `Shell`, `Read` to `read_file`, `Edit`,
`Write` and `MultiEdit` to `search_replace`, `Glob` to `list_dir`; `mcp__.*` to every MCP tool),
so the gates run on Grok's tools without a matcher of their own, with two exceptions:

- **Session start.** Grok's sources are `new` (a fresh session, `/new` and `/clear` included)
  and `load` (a saved session reopened); Claude Code's never match there. The `verify session`
  matcher lists both, so the tier and state report, the sandbox sync and the key-file notice run
  under Grok; the engine reads `new` as `startup` and `load` as `resume`. Grok shows the
  report's `systemMessage` and passes nothing to the model at session start.
- **Web fetch.** Grok's alias list has no `WebFetch`, so the `gate-webfetch` matcher also
  names `web_fetch`.

Grok skips `PermissionRequest`, `ConfigChange`, `FileChanged` and `UserPromptExpansion`, which
it does not have.

## Grok's Agents Window

Grok 2.0's Agents Window sends hooks in Cursor's shape: snake_case keys with `conversation_id`
and `generation_id` (or `cursor_version`) and `workspace_roots`; events such as `preToolUse`,
`beforeShellExecution`, `beforeMCPExecution` and `beforeSubmitPrompt`; and the tool names
`Shell`, `Read`, `Write`, `Grep`, `Delete`, `Task` and `MCP:<tool>`. The engine tells it by
those keys and reads it as Claude Code's (`grok.rs`):

- `Shell` is `Bash`, run in its `working_directory`; `MCP:<tool>` is `mcp__<server>__<tool>`,
  with the server from `mcp_server_name`, else the server of the strictest tool-name rule for
  that tool (the one that refuses it from the lowest tier: `MCP:browser_run_code_unsafe` is
  Playwright's, so it is refused by name from Medium as Claude Code's is), else `mcp`. Such a
  refusal says the call names no MCP server, rather than naming the one assumed. Claude Code's
  edits come as `Write` with `path` and `contents`, and `tool_output` is the result. The
  conversation is the session, and the first workspace root is `cwd` when the payload gives
  none.
- `Delete`, on either surface, is read as the removal it makes, so the Bash gates judge it as
  Claude Code's `rm`. Its path is the string under `file_path`, `filePath`, `path`,
  `target_file` or `targetFile`, read before any other string; two of them that name one path
  once resolved against the call's `cwd` are one, and two that name different paths are
  ambiguous. With such a path the call is `rm -rf -- '<path>'`: deleting the wallet, a file that
  holds a Solana keypair whatever its name, an SSH key, a credential store, SafeAI's own
  files or the project folder is refused, and an ordinary file gets no opinion. Grok's docs show
  no `Delete` input, so a call whose path cannot be read (none of these keys holds a string, or
  one holds an object, a list or a number) has every string it holds checked as a file it may
  remove, `rm -f -- 'a' 'b' …`: one naming the wallet, a file that holds a keypair, an SSH key, a
  credential store or SafeAI's own files is refused, and nothing else is, a folder such as
  the project included. A call that holds no string names nothing.
- **An ask is a deny there.** Grok's hooks page says a `preToolUse` hook's `ask` "is accepted
  by the schema but not enforced", so where Claude Code would ask, the Agents Window gets a
  deny whose reason says to run the command yourself, or where it can be asked about: Grok's
  terminal UI, or a Claude Code session. An allow gives no output, so the window's own
  permission flow stands. At Off nothing answers but the guard of SafeAI's own files.
- **The matchers.** The Agents Window tests a matcher against its own tool names, and its table
  maps Claude Code's `Bash` to `Shell` but has no row for `Delete` or MCP tools. So the
  plugin's hooks name those calls too: a `Delete` reaches the Bash gates, and an `MCP:<tool>`
  call reaches `gate-mcp`, `redact` and `failure-notice`. Claude Code has no `Delete` tool,
  and its MCP tools are matched as before, so it runs the same hooks as before for each of its
  tools.
- **Not documented by Grok, and not checked here:** whether the Agents Window runs a Claude Code
  plugin's hooks at all (its docs name Claude Code's settings files, and its own plugins under
  `.cursor-plugin/`); whether it applies a PostToolUse `updatedToolOutput` (redaction) or a
  `beforeSubmitPrompt` block (the prompt guard); and file search, since its tool list has no
  `Glob`. The shim answers for the engine as [above](#what-grok-does-with-the-answers): an
  engine crash in `gate-bash`, `gate-mcp` or `gate-skill` exits 2, and where the shim answers
  with an ask (the other gates after a crash, or the Solana CLI commands when no engine can run
  on the platform), the window does not enforce that ask.

## What guards the guard (Grok)

An agent under Grok could turn SafeAI off through Grok's own files, so the tamper gate
(`gate-tamper` for the file tools, `gate-bash-secrets` for Bash) judges a write to them as it
judges the matching Claude Code file. In `~/.grok`, `$GROK_HOME`, a project's `.grok/` and
`/etc/grok`:

| File | Matching Claude Code file | Relaxed | Medium | High |
|---|---|---|---|---|
| `disabled-hooks`, `requirements.toml`, `managed_config.toml` (hooks turned off; the organisation's enforced config) | managed settings | deny | deny | deny |
| `config.toml`, `hooks-paths`, `sandbox.toml`, `trusted_folders.toml`, a file in `hooks/` (hooks, plugins enabled or disabled, sandbox profiles, folder trust) | a settings change that adds what Claude Code runs | ask | deny | deny |
| … text that names `safe-ai-skill` (`[plugins] disabled = ["safe-ai-skill"]`) or sets `hooks = false` (`[compat.claude]`), written by a file tool | turning the plugin or a guard hook off | deny | deny | deny |
| `plugins/` | `~/.claude/plugins` | n/o | n/o | deny |
| SafeAI's own plugin in `plugins/` | its installed plugin | deny | deny | deny |
| `grok plugin disable`, `uninstall`, `remove` or `rm` of `safe-ai-skill` | `claude plugin disable` of it | deny | deny | deny |

In Bash this covers a redirect, `tee`, an in-place edit (`sed -i`, `perl -pi`, `ruby -i`),
`truncate`, `dd of=` or a copy onto one of these files (a new file in `hooks/` included), and a
delete, move or `chmod` of one, or of a folder in a Grok folder that holds one (`rm -rf
~/.grok`). A copy into a folder that holds a Grok folder counts by what it brings there, as for
Claude Code's files: `cp -r dotfiles/. ~/` is judged by the `dotfiles/.grok/…` files it would put
in place, and gets no opinion without any; a single file copied into `~` is untouched. `cd` is
followed 256 folders deep; a line that goes deeper and then writes or removes through a relative
path is asked about, from Relaxed up.

These hold under every host, Claude Code and Codex included, so an agent there cannot turn
SafeAI off for later Grok sessions. At Off none of them applies. Unlike Claude Code's settings, Grok's TOML is not read: any change to its
config asks or is denied, a plain value (`model`, `theme`) included.

## Not covered (Grok)

- **No interactive session on an account.** CI runs `grok -p` turns of Grok Build 1.0.112
  against a local fake model, through a hooks file of its own rather than the plugin's
  `hooks.json` and shim, and the terminal UI's payloads in the tests come from Grok 1.0.25.
  Grok's own prompts (folder trust, `/hooks-trust`) were not driven, and the Agents Window was
  not run ([above](#groks-agents-window)).
- **Hooks Grok does not have.** No `PermissionRequest` (no permission re-check), `ConfigChange`
  (no settings-change guard), `FileChanged` (no sandbox sync on a settings change) or
  `UserPromptExpansion` (a typed slash command is checked at `UserPromptSubmit` only). Grok's
  `PermissionDenied` is passive.
- **Grok's sandbox is its own.** Claude Code's `sandbox` settings, which SafeAI writes and
  keeps, do not apply in Grok; Grok's sandbox is chosen by `--sandbox`, `GROK_SANDBOX`,
  `[sandbox] profile` or `requirements.toml`, and is off by default. The sandbox failure notes
  are about Claude Code's sandbox, so a failed Grok command gets none, and the tier line says
  `(hooks only)`.
- **Session start and prompts.** Grok shows a SessionStart `systemMessage` and gives the model
  nothing then, and drops the note of a `UserPromptSubmit` hook that lets the prompt through.
- **Fail-open before 1.0.106.** Grok 1.0.62 (solana-ai-kit's CI pin) has no `failClosed` and
  ignores `onFailure: "block"`: a hook that cannot start lets the call run. `safe-ai-skill
  doctor` names the Grok version it finds (from its `.metadata_version`, else the name of the
  file `bin/grok` links to), and says so when it is older than 1.0.106; update with
  `grok update`. Grok 1.0.25's guide also says a SessionStart hook's output is ignored, so the
  session report may not show at the start there.
- **Grok's other tools.** A tool Grok does not match to one of the plugin's matchers is not
  gated (`web_search`, `todo_write`, Grok's skill tool, image and video tools). One it matches
  but SafeAI does not know is asked about.
- **Computed paths.** A shell command that writes to a path it computes (a variable other than
  `$HOME`, a script file) is not seen.
- **`/import-claude` and Grok's own switches.** A slash command, a folder-trust prompt or the
  Plugins tab is the user's, as Claude Code's menus are. `GROK_FOLDER_TRUST=0` and the
  `GROK_COMPAT_*` variables in a command's environment are not judged.
