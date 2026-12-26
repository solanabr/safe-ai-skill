<p align="center">
  <img src="assets/banner.png" alt="SafeAI — security firewall and supply-chain verifier for Claude Code skills and MCPs" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/solanabr/safe-ai-skill/actions/workflows/ci.yml"><img src="https://github.com/solanabr/safe-ai-skill/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/version-1.3.13-blue" alt="Version">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="License">
  <img src="https://img.shields.io/badge/Claude_Code-plugin-purple" alt="Claude Code plugin">
</p>

# SafeAI

SafeAI checks what Claude Code is about to do, and stops what you'd regret or asks you first: deleting your files, reading your keys, sending secrets away, moving money. Most of the time you won't notice it.

It is a Claude Code plugin with a Rust engine. Before a tool call runs, SafeAI reads it and lets it pass, asks you, or refuses it. When a session starts, it also checks and pins the project's skill packs, and `safe-ai-skill add` checks a new skill or MCP before you install it. The Solana rules are off until you turn them on ([below](#the-solana-rules)); [solana-ai-kit](https://github.com/solanabr/ai-kit) turns them on in its projects.

## Quick start

**Requires** Claude Code 2.1.295 or newer (older versions ignore the hooks' `onFailure` setting). On Windows, Claude Code must use Git Bash: `PowerShell` tool calls are not gated.

```bash
curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh
```

This installs the `safe-ai-skill` CLI and, when `claude` is on your `PATH`, the Claude Code plugin that runs the hooks. From the next session on, SafeAI checks what Claude Code does, in every project. It starts at `relaxed`, the lightest of its three levels. A clean session starts in silence, apart from one line the first time, which offers [Claude Code's sandbox](#the-sandbox-firewall). To see the hooks work, ask Claude to run `echo "$DEMO_API_KEY"`. It is denied, though no such variable exists: the name says that it would hold a secret. Other ways to install, and what the script does, are under [Install](#install).

Then try:

```bash
safe-ai-skill status                    # tier, live grants, spend caps, recent decisions
safe-ai-skill doctor                    # check your Claude Code settings, print a denyRead snippet
safe-ai-skill tier medium               # raise the user-scope tier for every project (--project: this repo only)
safe-ai-skill firewall apply -n         # preview the sandbox settings for this project (-n: write nothing)
```

Drop the `-n` to turn on Claude Code's sandbox for the project at your tier. A running session picks it up within seconds, and the plugin keeps it up from then on. See [The sandbox](#the-sandbox-firewall).

### What it looks like

When Claude tries to run `rm -rf ~/Documents`, the command doesn't run, and Claude is told why:

> safe-ai-skill delete guard: this deletes `~/Documents` recursively, a folder of the home directory that holds documents, keys or settings, which cannot be undone; delete a specific path inside it, or ask the user to run it.

Before `npm publish`, Claude Code asks you, with this reason:

> safe-ai-skill publish gate: this runs `npm publish`, which uploads a package to a registry that keeps every published version; confirm the package, the version and the registry before approving.

### Turn it off or remove it

- **Off:** run `safe-ai-skill tier off` in a terminal. At your next prompt, Claude Code shows you a code; type `safe-ai-skill confirm <code>` as your entire next prompt. With `--project`, it is off in this project only. `safe-ai-skill tier relaxed` turns it back on, without a code. [More ways, and what stays on](docs/testing.md#turning-it-off).
- **Remove:** take its sandbox settings out of your projects, then run `claude plugin uninstall safe-ai-skill@safe-ai-skill` in your own terminal and restart open sessions. [The steps, one by one](docs/testing.md#removing-it).

**On this page:** [Features](#features) · [Install](#install) · [Usage](#usage) · [Verify skills and MCPs](#verify-skills-and-mcps-before-you-install-them) · [Configuration](#configuration) · [Integrations](#integrations) · [Security model](#security-model-and-limitations) · [Upgrading](#upgrading) · [Docs](#documentation) · [License](#license)

## Features

"Asks" means Claude Code shows you a permission prompt. "At every tier" means Relaxed to High: the tier [`off`](#firewall-tiers) turns the hooks off, but for SafeAI guarding its own files. Each link goes to the per-tier rules in [docs/tiers.md](docs/tiers.md#tripwire-gates-by-tier).

| Area | Guard | What happens |
|---|---|---|
| **On-chain (Solana)**, [when on](#the-solana-rules) | [Irreversible actions](docs/tiers.md#on-chain-unrecoverable-vs-counterparty): `program close`, `spl-token close-mint` and `burn`, `authorize --disable`, `anchor idl close`, `--final` | Denied on mainnet or an unknown cluster. On localnet, devnet or testnet it asks (denied at High), except at Relaxed where the loss costs nothing (test tokens; `--final` on localnet). No grant relaxes it |
| | [SOL transfers on mainnet](docs/tiers.md#class-c-value-or-capability-to-a-counterparty) (`solana transfer`, `pay`), or on a cluster the command doesn't name for certain | Denied, whatever the amount, a grant or `CONFIRM_MAINNET`, signed only (`--sign-only`) too. The message says how to name a test cluster |
| | Other transfers, deploys and authority changes (`solana`, `spl-token`, `anchor`) | Asks on mainnet or an unknown cluster (denied at High); a time-boxed grant can cover a deploy whose rent and fees fit its limits, never a token amount or an authority change. On localnet, devnet or testnet, deploys pass, transfers pass within the caps, and authority changes pass at Relaxed; at High every write there asks, `anchor test` on devnet or testnet included |
| | [MCP tools that move value](docs/tiers.md#mcp-calls) (`transfer`, `swap`, `stake`, `withdraw`, …) | Asks on any connected MCP (denied at High), with the Solana rules off too; a grant relaxes a plain SOL send only with them on |
| **Secrets** | [Keys and credential stores](docs/tiers.md#key-material-and-home-credential-stores): `~/.ssh`, `~/.aws`, keychains, wallets, Solana keypairs, other projects' transcripts | Read denied at every tier |
| | [Shell and REPL history](docs/tiers.md#shell-and-repl-history): `~/.zsh_history`, `~/.bash_history`, fish, `.python_history`, `.psql_history`, … | Read denied at every tier |
| | [Project `.env` files](docs/tiers.md#project-env-files) | The agent's raw reads are denied from Medium (templates and `.env.schema` stay readable); `.env.production`, `.env.prod*`, `.env.prd` and `.env.live` from Relaxed. `safe-ai-skill env` lets the agent work with keys, never values |
| | Tool output and prompts | Keys, seed phrases, PEM blocks and tokens are redacted from successful Bash, Read, Grep and MCP results. A prompt that pastes a Solana keypair (bytes or base58) or a seed phrase is blocked; a PEM or OpenSSH key in a prompt is not |
| | [Environment dumps](docs/tiers.md#environment-dumps): `/proc/*/environ`, `echo $SECRET` | Denied, also for a variable whose value holds a credential (an RPC URL with its key), whatever its name; `printenv` runs with secret values blanked |
| | [Key files git would commit](docs/tiers.md#key-file-hygiene) | Listed at session start; `git add` of one asks (denied from Medium) |
| | [Exfiltration](docs/tiers.md#exfiltration-tripwire) | Request-bin, tunnel and paste hosts are denied from Relaxed; a key or env file sent by path is denied; a `curl` or `wget` POST to another host asks from Medium, and at Relaxed only when it carries secret material (a secret variable in its body, an env dump, a project env value) |
| **Repo and machine** | [Destructive git](docs/tiers.md#git-and-gh-guard): `push --mirror`, `reflog expire`, `prune`; discarding uncommitted work (`reset --hard`, `checkout .`, `git clean`) | History loss is denied at every tier, as is a `git config` key that names a program (`core.hooksPath`, `core.sshCommand`, `!` aliases); a `git -c` whose value the line doesn't give asks at Medium (denied at High). A discard over the whole tree asks (denied from Medium, not asked in CI), and not at Relaxed when it would lose nothing; undoing an edit on named files (`git restore <file>`) is not gated below Medium. Force push and `gh pr merge` ask from Medium (denied at High) |
| | [Catastrophic deletes](docs/tiers.md#catastrophic-deletes): `rm -rf` of `/`, `~`, `~/Documents`, the project or its `.git`; `find ~ -delete` | Denied at every tier, `rm -rf *` in the project (not in CI) and one other folder in your home included. Build folders, caches, temporary folders and fresh clones are not gated |
| | [Writes to `~/.ssh`](docs/tiers.md#writes-to-ssh): `authorized_keys`, `rc`, an existing key | Denied at every tier, and so is a program set in `config`; from Medium every write but to `known_hosts` is denied |
| | [Containers and volumes](docs/tiers.md#container-volume-cleanup): the named volumes of every project (`docker volume prune --all`); one project's (`compose down -v`); containers and images (`docker rm`, `rmi`, `system prune`) | Every project's volumes are denied (not in CI at Relaxed); the rest is denied from Medium |
| | [Download-and-run](docs/tiers.md#download-and-run): `curl \| sh`; from Medium, a one-shot `npx` or `uvx` of an undeclared package | Asks (denied at High) |
| | [Package publish](docs/tiers.md#package-publish): `npm publish`, `cargo publish`, `twine upload`, … | Asks (denied from Medium); a dry run passes |
| | [Encoded commands](docs/tiers.md#encoded-commands): `base64 -d \| sh`, hex `printf`, `$'…'` | Decoded and judged like the plain command; one that can't be decoded asks |
| | [Privileged containers](docs/tiers.md#container-privilege-guard) and host mounts | Asks (denied at High) |
| | [Process kill](docs/tiers.md#process-kill): `kill -9 -1`, `pkill -f claude`, `killall -u me` | Denied at every tier; killing one process or a worker by name is not gated at Relaxed, and from Medium SIGKILL, `killall` and `pkill` are denied |
| | [System commands](docs/tiers.md#system-commands): `sudo`, `su`, a crontab installed, `launchctl load`, `dd` onto a device, `mkfs`, `diskutil eraseDisk`, `shutdown`, `reboot` | Denied from Relaxed up; `sudo` passes in CI at Relaxed (what it runs keeps its own verdict) |
| **The firewall itself** | [Tamper](docs/tiers.md#tamper-settings-hooks-and-config-content): settings that turn it off (`disableAllHooks`, `bypassPermissions`, …), shell startup files, managed settings, the plugin's own files | Denied. Git hooks, `.mcp.json` servers, `package.json` lifecycle scripts, a new hook or plugin in a settings file, and a write that leaves a repo's `policy.yaml` less strict ask; so does turning [the Solana rules](#the-solana-rules) on, from Medium |
| | [Claude Code's sandbox](docs/tiers.md#settings-manager), whose settings a plugin can't ship | On at every tier but Off, turned on at session start; follows the tier, restores what goes missing, and an agent can't turn it down |
| | [Session report](docs/tiers.md#session-report) | A summary at session end and a one-line recap at the next start |
| **Supply chain** | [Skill packs](docs/tiers.md#supply-chain) in `.claude/skills` | Graded and pinned at session start; a risky pack is blocked in place, and a changed one is re-pinned at Relaxed |
| | [New skills, MCPs and repos](#verify-skills-and-mcps-before-you-install-them) | `safe-ai-skill add` checks one before you install it |

The hook table (event, subcommand, fail-open or fail-closed) is in [docs/cli.md](docs/cli.md#hooks).

## Install

Requires Claude Code 2.1.295 or newer. Older versions still run the hooks but ignore their `onFailure` setting, so a hook that can't start never blocks anything. The prebuilt engine covers macOS (arm64, x64), Linux (x64, arm64; static musl builds, so any distribution) and Windows (x64, also used on ARM). On Windows, Claude Code must use Git Bash: the shell gates cover the `Bash` tool only, `PowerShell` tool calls are not gated, and PowerShell-only setups fail open with a notice. SessionStart warns when the plugin is installed from more than one marketplace (only one copy's hooks run) and when it can tell Claude Code is older than 2.1.295.

Until 1.4 the command, the plugin id (`safe-ai-skill@…`), the npm and crates packages, the `SAFE_AI_SKILL_*` variables, `.safe-ai-skill/policy.yaml` and the data folder keep the name `safe-ai-skill`.

The hooks run from the Claude Code plugin. The CLI (`tier`, `status`, `doctor`, `firewall`, `env`, `add`) is a separate binary. `install.sh` sets up both.

### install.sh: plugin and CLI (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh
```

This installs the latest release. The plugin takes later releases when you [update it](docs/testing.md#updating).

To install one release and stay on it, name it: `curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh -s -- --version 1.3.13`. The CLI and the plugin are both that release, and updates leave the plugin there until you [unpin it](docs/testing.md#a-pinned-plugin). These addresses exist from 1.3.13 on. For an older release, use `curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh -s -- --version 1.3.12`.

1. It downloads the prebuilt binary for your platform and checks its SHA-256 against the release's `SHA256SUMS`; on a mismatch it installs nothing. On macOS and Linux it also installs the shim as `safe-ai-skill`, with the binary beside it as `safe-ai-skill-<platform>`. The shim checks the binary's sha256 and is the entry point the [Codex hooks](docs/adapters.md) need.
2. When `claude` is on `PATH`, it installs the plugin with the same two commands as [Plugin only](#plugin-only); for a release you name, it adds the marketplace at that release's tag and checks the plugin's version afterwards. If a copy is already installed (for example `safe-ai-skill@stbr` from solana-ai-kit), it leaves that copy alone, because only one copy's hooks run.

`SAFE_AI_SKILL_BIN_DIR` sets the location (default `~/.local/bin`), `SAFE_AI_SKILL_VERSION` the release, pinned as with `--version` (which wins over it), and `SAFE_AI_SKILL_PLUGIN=0` skips the plugin. `--solana` turns on [the Solana rules](#the-solana-rules) for every project (`curl -fsSL …/install.sh | sh -s -- --solana`). It runs on macOS, Linux and Git Bash on Windows. If the shim cannot be replaced after the engine is installed, rerun the installer. An older shim can reject the new engine on a checksum mismatch. If the user copy is disabled, the installer shows how to enable it. If Claude Code cannot provide a readable plugin list, the installer keeps the CLI and exits 1 without adding a plugin. Check `claude plugin list` for an existing copy before using the manual commands.

### Plugin only

```bash
claude plugin marketplace add https://github.com/solanabr/safe-ai-skill.git
claude plugin install safe-ai-skill@safe-ai-skill
```

Dev install: `claude plugin marketplace add .` from the repo root, then the same `install` command.

No `settings.json` merge is needed: Claude Code merges plugin hooks with project hooks automatically, and a `deny` from these hooks survives `bypassPermissions` and `enableAllProjectMcpServers: true`.

**solana-ai-kit users: do nothing.** The kit's `stbr` marketplace already installs SafeAI. With two copies installed, only one copy's hooks register and you can't tell which.

**Moving from `safe-ai-skill@stbr`.** The kit's marketplace is also named `stbr`, and removing it uninstalls the kit and deletes its data. Run `claude plugin marketplace list` first and read the steps in [docs/upgrading.md](docs/upgrading.md#moving-from-safe-ai-skillstbr) before you remove anything.

### CLI only: npm or cargo

These install the CLI without the hooks. For the hooks, also run `install.sh` or the [Plugin only](#plugin-only) commands.

```bash
npm install -g @stbr/safe-ai-skill    # command: safe-ai-skill (or npx @stbr/safe-ai-skill <command>)
```

`postinstall` downloads the binary for the package's release tag and aborts on a checksum mismatch. It installs the binary only, with no shim; use `install.sh` for Codex.

npm 12 doesn't run install scripts you haven't approved (npm 11.16 and later 11.x releases run them and warn), and `--ignore-scripts` skips them. When the script didn't run, the first `safe-ai-skill` command downloads and checks the binary the same way. To let npm run it at install time instead, use `npm install -g --allow-scripts=@stbr/safe-ai-skill @stbr/safe-ai-skill`, or, in a project, `npm install-scripts approve @stbr/safe-ai-skill`.

From 1.3.1, every release is also published to crates.io (before that it carried only 1.0.0). Name the release, so cargo doesn't pick another one, and build with its lockfile:

```bash
cargo install safe-ai-skill --version <version> --locked
```

This installs the binary only, with no shim; use `install.sh` for Codex. To build from a checkout of the release tag instead (CI builds with Rust 1.98.1; the project declares no minimum version):

```bash
git clone --branch v1.3.13 https://github.com/solanabr/safe-ai-skill && cd safe-ai-skill
cargo install --locked --path crates/engine
```

## Usage

### Firewall tiers

The tier is an input to the gates: `off < relaxed < medium < high`, default `relaxed`. `off` turns the hooks off, as `SAFE_AI_SKILL_DISABLE=1` does, except that SafeAI still guards its own files ([details](docs/tiers.md#names-order-and-off)).

| Tier | What it does (not cumulative; see the notes) |
|---|---|
| `off` | The hooks are off: nothing is denied, asked, redacted or checked at session start, and the plugin takes its sandbox block out of the project. One check stays: the agent's tool calls can't read the plugin's state key or write its own files (its data dir with the state key, grants and tier, and the installed plugin). Choosing Off takes your confirmation code, which stops the model from lowering protection by itself while its commands run inside the sandbox. At Off the sandbox block is out, and code that runs outside the sandbox as you can change the plugin's state: the sandbox is the boundary. A tier a repo's `.safe-ai-skill/policy.yaml` names (solana-ai-kit's `/firewall` writes it there) or `SAFE_AI_SKILL_TIER` still raises it, and the hooks act at that tier there |
| `relaxed` (default) | Credential stores, key material, irreversible mainnet actions, SOL transfers on mainnet, default-wallet destruction, `.env.production` reads and system commands (`sudo`, a crontab, `shutdown`, …) denied; the tamper tripwire, the prompt guard and redaction on; blocked skill packs denied in place (a changed pack is re-pinned, and a scan a busy machine cuts short is finished later); the exfil host list. Other value-moving mainnet actions ask |
| `medium` | As Relaxed, plus project `.env` reads and writes denied, any skill-pack drift denied until approved (one code covers every clean one), packs not fully scanned in time denied until scanned, MCP tool-name denies, SIGKILL, `killall`, `pkill` and container, image and volume removal denied, force push and `gh pr merge` asks, `gh api` denied unless it only reads, and `git add` of key files denied |
| `high` | As Medium, except that project `.env` writes are open again (the model can no longer read the file back; reads stay denied). Value-moving mainnet actions, MCP tools, force push and `gh pr merge` deny instead of ask; every on-chain write on a test cluster asks and an irreversible one there is denied; unreviewed-HIGH packs are denied; many other asks become denies; the engine never emits `allow` |

**Switching tiers in a running session.** No restart needed. A higher tier applies at once. A lower one needs your confirmation code, then applies in the same session. Leaving High is the one exception: the file tools keep refusing reads outside the project until you restart Claude Code.

The full per-gate table is in [docs/tiers.md](docs/tiers.md#behaviour-per-gate), and the gates it does not list are in [Tripwire gates by tier](docs/tiers.md#tripwire-gates-by-tier). Only a user-scope tier, written by `safe-ai-skill tier` and confirmed by you, can go below the default. A tier named by a repo's `.safe-ai-skill/policy.yaml` (where solana-ai-kit's `/firewall` writes it) or `SAFE_AI_SKILL_TIER` can only raise it. Without Claude Code's sandbox declared on, the label reads `relaxed (hooks only)`.

### Everyday commands

`safe-ai-skill --help` lists the commands, and `safe-ai-skill help <command>` (or `<command> --help`) prints one command's usage without running it. Every subcommand and flag is in [docs/cli.md](docs/cli.md).

```bash
safe-ai-skill tier                       # show the tier, where it came from, the sandbox state
safe-ai-skill tier high [--project]      # off | relaxed | medium | high; --project scopes it to this repo
safe-ai-skill allow --scope transfer --for 30m --max-tx 1 --budget 5 [--to <addr>]   # time-boxed grant
safe-ai-skill revoke                     # drop every grant at once
safe-ai-skill status                     # tier, grants, pending requests, spend, recent decisions
safe-ai-skill doctor                     # settings check; --codex checks the Codex hooks
safe-ai-skill firewall apply|show|check  # Claude Code's sandbox for this project
safe-ai-skill env keys|set|unset|init-schema   # work with .env files without printing values
```

Grant scopes are `transfer`, `swap` and `deploy`. `allow` refuses `authority` and `destructive`, because every authority or destructive verdict is a hard guard that no grant relaxes. A grant covers one action of its scope, and a command line chaining several gated actions is never covered. `--max-tx` and `--budget` default to 0, and a grant covers an action only when its SOL fits both, so give both: a deploy counts the rent it leaves locked and its fees, and its ask says how much.

**Spend caps.** The default policy asks above 1 SOL per transaction, denies above 10 SOL, and caps the day at 5 SOL; `status` prints them. Only a repo policy can lower them.

**Session keys.** `safe-ai-skill session init --cap <SOL>` makes a keypair for a session to sign with. With the Solana rules on, the gates refuse SOL sent to it, or from it, past its cap ([docs/tiers.md](docs/tiers.md#session-keys)).

### Confirming a relaxation and headless runs

`allow`, a `tier` lowering and an `--env-read` loosening only record a request; Claude Code shows **you** a code that never enters the agent's context, and the change takes effect when your next prompt is exactly `safe-ai-skill confirm <code>`. Rules, including where confirmation is unavailable: [docs/cli.md](docs/cli.md#confirming-a-relaxation). A headless run (CI, a headless switch, or `claude -p`) confirms nothing. At Relaxed a routine `ask` gives way to Claude Code's own permissions. At Relaxed and Medium, a mainnet action passes only with `CONFIRM_MAINNET=1` in the run's environment (never from the project's own settings), and wrapped SOL only within the spend caps; a `solana transfer` or `pay` on mainnet stays refused. Every other `ask` is a `deny`. At Off the hooks are off in a headless run too. Rule: [docs/tiers.md](docs/tiers.md#headless).

### Working with secrets

The agent's raw reads of the project's `.env` and `.env.*` are denied from Medium, so at Relaxed the model sees the values (production files aside), and at Off nothing is checked. Templates and `.env.schema` stay readable, and below High a build or test can still load the file itself (`node --env-file=.env <script>`, `dotenv -e .env -- npm run <name>`). `safe-ai-skill env keys|set|unset` lets the agent work with keys and never values, and `env init-schema` writes a committed `.env.schema` it can read instead. `safe-ai-skill tier --env-read deny` denies project `.env` reads at every tier. The three ways to handle secrets are in [docs/cli.md](docs/cli.md#environment-files); the rules are in [docs/tiers.md](docs/tiers.md#project-env-files).

### The sandbox (`firewall`)

Claude Code's sandbox limits what a command can read, write and connect to once it runs, which no hook can. A plugin can't ship its settings, so SafeAI writes them per project, into `.claude/settings.local.json` (kept out of your commits), and leaves your own rules there alone.

- **At every tier but Off** the first session turns it on, in every project: at your tier, or at the one the project's `.safe-ai-skill/policy.yaml` names when that is higher ([solana-ai-kit](https://github.com/solanabr/ai-kit)'s `/firewall` writes it there). Nothing is written where `sandbox.enabled` is false in the settings that count there, or into a settings file git tracks. "Manage Claude Code's sandbox" in `/config` set to `off` stops that first write everywhere; `on` writes also where a settings file turns the sandbox off.
- **From then on** it follows the tier: a higher one applies at once, in the running session, and a lower one needs your confirmation code. Settings that go missing are put back, and you are told. To have it off in a project, pick No Sandbox in `/sandbox`: the plugin leaves that choice alone and says no more about it.
- **At Off** the plugin neither writes nor keeps up its block. Confirming Off takes the block out of the session's project at once, and a session start at Off takes its own project's block out when it is still there, saying so each time; no session touches another project's settings. Raise the tier again and the next session start puts it back.
- **At Relaxed most daily commands work as before in the sandbox,** in a headless run too. Installs, builds, scripts and dev servers run inside. `docker`, `git clone`, `gh`, `ssh` and others that need your logins or can't work inside run outside from the start, when nothing else is in their line; when one fails inside all the same, Claude is told that the sandbox caused it. Every host is open but those that take anybody's data and Solana's mainnet RPC hosts, so a script that sends a mainnet transaction runs outside, where the plugin's gates read it. Devnet and testnet are open; from Medium they are closed too. [The whole list, what can't work, and how to close one again](docs/tiers.md#your-commands-in-the-sandbox).
- **The default Solana wallet** (`~/.config/solana/id.json`) is closed to sandboxed reads at every tier but Off, and from Medium every keypair beside it. With [the Solana rules](#the-solana-rules) on, what signs with them runs outside at Relaxed and Medium: `solana`, `spl-token`, `anchor deploy`, `anchor upgrade` and the `anchor idl` writes. At High the block also asks before the Workflow tool and a call outside the sandbox, denies the agent's edits of the project's Claude Code settings and `.mcp.json`, and closes the project's `.env` files to sandboxed builds.
- **On Linux and WSL2** it needs `bubblewrap` and `socat`; the session start names the install command when one is missing. At High, Claude Code doesn't start without a working sandbox. Native Windows has none.
- **Before you uninstall the plugin,** run `safe-ai-skill firewall apply off --project` in each of these projects and confirm it: the settings stay otherwise ([why](docs/tiers.md#taking-it-back)).

Naming a tier (`firewall apply high`) also sets the plugin tier, for every project unless you pass `--project`. Syntax and details: [docs/cli.md](docs/cli.md#settings-manager) and [docs/tiers.md](docs/tiers.md#settings-manager). To force the plugin and the sandbox on for an organization, see [SECURITY.md](SECURITY.md#admin-lock-down).

## Verify skills and MCPs before you install them

```bash
safe-ai-skill add skill <owner/repo|url|dir>   # check a skill; prints the install command
safe-ai-skill add mcp <pkg|url|dir>            # check an MCP server: provenance and known CVEs
safe-ai-skill add repo <owner/repo|url|dir>    # same for a repository
safe-ai-skill install [--from <dir|tarball>] [--yes|--force]   # verified install from a local source
safe-ai-skill verify check <dir>         # grade one directory as the sweep would, every finding listed
safe-ai-skill verify                     # the session sweep: grade and pin installed packs
safe-ai-skill verify approve <name>      # re-pin a drifted pack after you reviewed it
safe-ai-skill verify approve --drifted   # one request for every pack that drifted with no high-severity finding
safe-ai-skill registry list|verify       # the opt-in skill-registry.json catalog and its risk classes
```

`add` installs nothing and pins nothing: it checks the source and prints the install command (`npx skills add …`, `claude mcp add …` or `git clone …`) for you to run. A local directory, for every kind, is graded by the same rule engine as the SessionStart sweep. Remote content is not fetched or scanned. **Only a source you pinned yourself can pass:** a GitHub source naming a full commit (`owner/repo#<sha>`, or a `tree/<sha>` or `commit/<sha>` URL) or an npm package with an exact `x.y.z` version. **Everything else is held until you pass `--yes`:** a branch, tag or missing version (online, `add` first resolves it to the commit or version it names now, and the printed command installs exactly that), a source that isn't GitHub, npm or a local directory (a GitLab or tarball URL, a remote MCP server), and an osv.dev lookup that fails or comes back incomplete. An npm version, named or resolved, is checked on osv.dev for known advisories; a high-severity one, or a typosquatted npm name, blocks. A high-risk catalog entry (wallet signing, key custody, installer script) also needs `--yes`, however its package or repository is spelled. `install` never downloads and does no CVE lookup: fetch a hub yourself and pass `--from`. The command `add` prints for each kind of source, and its flags: [docs/cli.md](docs/cli.md#verify-add-and-install).

`install` and `verify approve` change what the firewall pins, so the agent can't run them; run them in your own terminal. The agent may run `add`: it only checks a source, and the command it prints is judged when it runs.

## Configuration

A repository can tighten the policy with `.safe-ai-skill/policy.yaml`. A setting that would loosen it is ignored and listed at SessionStart. The full schema, with defaults, is [`default.policy.yaml`](plugins/safe-ai-skill/policy/default.policy.yaml). Common keys:

```yaml
version: 1
tier: high                       # may only raise the tier
solana: on                       # turn on the Solana rules (below) for this repository
spend:
  per_tx_sol_max: 0.5            # caps take the lower value
secrets:
  env_read: deny                 # project .env reads denied at every tier
  exfil_hosts_extra: []          # extra hosts for the exfil tripwire
supply_chain:
  verify_skills_dirs: [ ".claude/skills", "~/.claude/skills" ]   # the only dir outside the project a repo may add
```

A project may also commit `.safe-ai-skill/packs.lock` to pin skill-pack contents for everyone.

Environment variables are listed in [docs/cli.md](docs/cli.md#environment-variables). `supply_chain.on_block: move` (quarantine instead of deny in place) is a user opt-in that a repo policy cannot set.

### The Solana rules

The Solana rules are off by default: the on-chain gates (mainnet asks and denies, spend caps, grants, transfers allowed within the caps on devnet), the handling of the `solana`, `spl-token` and `anchor` CLIs, the mainnet script check and the Solana carve-outs in the [sandbox block](#the-sandbox-firewall). An MCP call that moves value asks either way; with the rules off no grant relaxes it. Any one of these turns them on, and nothing turns them off once one does:

- `solana: on` in `~/.safe-ai-skill/policy.yaml` (every project; `install.sh --solana` writes it) or in a repository's `.safe-ai-skill/policy.yaml` (a solana-ai-kit install writes it there);
- `SAFE_AI_SKILL_SOLANA=on` in the environment.

Key files are protected either way, the Solana wallet included. A project that looks like Solana work (an `Anchor.toml`, or a `solana` or `anchor` command) while the rules are off gets one line at the next session start saying how to turn them on, once. `safe-ai-skill status` shows `solana` and where it was turned on. Details: [docs/tiers.md](docs/tiers.md#the-solana-switch).

## Integrations

### solana-ai-kit

The kit's `stbr` marketplace installs this plugin at a commit the kit pins, so a release here reaches kit users when the kit moves the pin. The kit uses this plugin and sets it up through the plugin's own settings; the plugin looks for no kit file and runs the same without the kit ([ai-kit#264](https://github.com/solanabr/ai-kit/issues/264), [ai-kit#265](https://github.com/solanabr/ai-kit/issues/265)):

- **The kit owns:** its permission rules (an allow list, and the few denies this plugin has no counterpart for), `/firewall`, and what it writes into the project's `.safe-ai-skill/policy.yaml`: the project's tier (`tier:`), `solana: on`, which turns [the Solana rules](#the-solana-rules) on, and a few tightenings. Kit releases from before its rule set 17 also write sandbox settings into `.claude/settings.json`; Claude Code merges them with the ones this plugin writes.
- **This plugin owns:** [the sandbox](#the-sandbox-firewall), the Solana gates (cluster, amounts, irreversible and authority actions, grants), secrets, supply chain, the tier as an input, an exfil tripwire, and the tamper, git and `gh`, download-and-run, publish, env-dump, encoded-command, container, key-file and MCP tool-name gates, several of which started as ports of the kit's rules. It also owns the versioned list files in [`policy/shared/`](docs/tiers.md#shared-lists), first seeded from the kit's rules, a conformance corpus, and the Solana exceptions the sandbox needs ([docs/tiers.md](docs/tiers.md#settings-manager)). The `tier:` a project's policy names sets the sandbox's tier, and can only raise the hooks' tier.

The kit's `/firewall` skill and this CLI's `safe-ai-skill firewall` are different things. `/firewall` writes the project's tier into `.safe-ai-skill/policy.yaml`, and the plugin brings the sandbox in line with it in the running session. The hooks' own tier only goes up with it; to lower that, run `safe-ai-skill tier <t> --project`. Kit releases that kept the tier in `.claude/security.json` need the kit's `/update`, which moves it into the project's policy: this plugin no longer reads that file.

### Codex CLI, opencode and Grok Build (experimental)

`safe-ai-skill adapt codex <entry>` runs the Bash, file-edit and MCP gates, a session-start report, the prompt guard, the session report and redaction of Bash and MCP results as Codex hooks, turning every `ask` into a `deny` because Codex hooks can't ask. A small plugin in [`adapters/opencode/`](adapters/opencode/) runs the Bash, Read/Grep, file-edit and MCP gates for opencode, without `WebFetch` or output redaction. Grok Build runs the plugin's own hooks where the plugin is enabled for it ([setup](docs/adapters.md#turning-it-on-for-grok)) and asks as Claude Code does in its terminal UI. The calls of its Agents Window are read too, with an ask turned into a deny since the window does not enforce one; that is checked in offline tests only, the window has not been run live, and Grok does not document whether it runs a Claude Code plugin's hooks. Grok has no `PermissionRequest`, `ConfigChange`, `FileChanged` or `UserPromptExpansion` hook, and its sandbox is its own, so SafeAI's sandbox block doesn't apply there. The Grok support follows Grok's hook documentation; CI runs real `grok -p` turns through the engine's hooks against a local model, and no interactive session has been run on an account. Grants can only be confirmed in Claude Code. All three have known gaps; run `safe-ai-skill doctor --codex` after setup and every update, because Codex before 0.173 runs the call when a hook command can't start. Setup and limits: [docs/adapters.md](docs/adapters.md).

## Security model and limitations

SafeAI protects against a careless model and prompt-injected instructions. Every gate decides from the text of a tool call, not from what the call does once it runs, so a determined or prompt-injected model can get past them. It is not a sandbox: code that runs unsandboxed as your user can rewrite the plugin's state, so the Claude Code sandbox is the hard boundary. State (grants, tier, spend ledger) is signed with a per-install key, which makes tampering evident, not impossible. Hard guards (authority changes, account closes, irreversible on-chain actions, key-material and credential-store reads) are not relaxed by any tier above Off, grant, flag or repo policy; the tier `off` turns every hook off but the one that guards SafeAI's own files.

**Recommended setup.** Hooks alone can't lift the limits below; Claude Code's sandbox closes most of them. Let SafeAI [turn it on](#the-sandbox-firewall), and run [solana-ai-kit](https://github.com/solanabr/ai-kit) alongside, at Relaxed or above, for its permission rules. To set the sandbox up yourself for every project instead, see [SECURITY.md](SECURITY.md#recommended-setup); `safe-ai-skill doctor` checks your settings and prints a `denyRead` snippet.

<a id="known-holes"></a>

### Known limits

In short; the full table, with what closes each, is in [SECURITY.md](SECURITY.md#known-limits).

- **Cross-call write-then-run:** a script written in one call and run in a later one.
- **Encoded and indirect forms:** `base64 -d`, `$'…'`, variables, runtime-built paths, `python3 -c` one-liners. The encoded-command gate decodes literal payloads; one it can't decode asks (deny at High). A shell fed what a command substitution prints, through a pipe, a here-string or a process substitution, asks the same way, unless the substitution only prints a literal, which is read.
- **Project `.env` values below Medium:** at Relaxed the model can read `.env` and `.env.*` (at Off nothing is checked). A value it has seen can leave through channels the hooks can't fully gate (a `WebFetch` URL or MCP argument to a host the exfil list doesn't name, MCP servers, DNS). The control is the sandbox's `deniedDomains`; Medium or High, or `safe-ai-skill tier --env-read deny`, keeps the values out of the transcript. `.env.production`, `.env.prod*`, `.env.prd` and `.env.live` are denied from Relaxed, but not when reached through a glob, a differently named symlink or a directory Grep.
- **Bash writes to `.env` the hooks can't follow** (a script written earlier, encoded or runtime-built commands): only the sandbox's `denyWrite` closes them.
- **Any process running as you outside the sandbox:** test suites, `build.rs`, postinstall scripts, MCP server processes.
- **Values already in context:** a secret that was read has reached the model provider and the transcripts; nothing recalls it.
- **Failed tool calls are not redacted:** Claude Code gives the model their raw output and offers hooks no way to replace it.
- **Egress:** the exfil tripwire does not stop a host that isn't on its list (a fresh tunnel domain), an IP literal that carries no secret-shaped data, redirects, DNS, `WebSearch`, a secret without a recognisable shape, a remote configured in an earlier call, or a command built at runtime. The sandbox's `deniedDomains` closes what the hook can't see.
- **Code run through an MCP executor** (for example context-mode's `ctx_execute`): shell code gets the Bash checks, but code in other languages gets only its string literals checked. Anything built at runtime gets through, as in Bash.
- **Directory search through Bash `grep`/`rg`:** only a pattern nudge applies.
- **Environment-dump and tamper limits:** a `/proc/<pid>/environ` path built at runtime, a secret printed by a tool other than `echo`/`printf`/`print`/`printenv`/`declare -p`, a write through an existing hard link, a base64-decoded write whose target never names a `.claude` path. The sandbox is the control for tamper: sandboxed commands can't write Claude Code's settings files.
- **Engine crash or tampering by code running as you:** a crash never lets a tool call through (the on-chain, MCP and Skill gates block; the confidentiality gates ask, or deny in a headless run) and blocks a typed `/name` where Claude Code has the `UserPromptExpansion` hook, but output redaction and the prompt guard are skipped until it is fixed. The state's HMAC makes tampering evident, not impossible.

The sandbox closes most of these because it enforces file and network policy on every sandboxed process, not on command text; the kit's permission rules close a few more. **Neither layer closes** values already in context, a `WebFetch` URL to a host neither list names [unverified for `deniedDomains`], DNS, MCP server processes, or the commands that run outside the sandbox because they can't work in it (`anchor test*`, `surfpool start*`, `git push` and the like, `gh pr` and the like, and at Relaxed [more](docs/tiers.md#your-commands-in-the-sandbox), `docker` and `ssh` among them).

### When the engine can't run

If it has no binary for the platform, a wrong executable format or an exec failure (exit 126/127), the hooks fail open with a one-line notice, and SessionStart reports the firewall INACTIVE. That SessionStart message is the only place you see it, because Claude Code keeps an exit-0 hook's stderr in its debug log. `solana`, `spl-token` and `anchor` commands still ask. An engine crash is different: it blocks every Bash call, MCP call and Skill call, and every `/name` skill or command you type, until fixed. `SAFE_AI_SKILL_STRICT=1` turns the fail-open cases into blocks. `SAFE_AI_SKILL_DISABLE=1` switches the hooks off; it is ignored in strict mode, or when the project's committed `.claude/settings.json` mentions it or can't be read. The tier `off` switches them off too, all but the check that guards SafeAI's own files, for one project or for all, and only with your confirmation code. Read [SECURITY.md](SECURITY.md) for the threat model and guarantees.

To report a vulnerability, email tech@superteam.com.br; [SECURITY.md](SECURITY.md#reporting-a-vulnerability) says what to include.

<a id="upgrading-from-10x-to-130"></a>

## Upgrading

Upgrading from 1.3.12? Read [From 1.3.12 to 1.3.13](docs/upgrading.md#from-1312-to-1313): in Claude Code there is nothing to do; Codex has two hooks to add, and a deploy grant needs limits that fit your program. More is refused around personal folders, keys and the scripts an agent runs, and less gets in the way of everyday work. From 1.3.11? Read [From 1.3.11 to 1.3.12](docs/upgrading.md#from-1311-to-1312): there is nothing to approve again; a script that only checks the Solana wallet is there before an RPC call is silent again, directory Grep works in auto mode, `git stash` and `pkill -f` of a dev server stop asking where nothing is at stake, Claude is told more often why a command failed in the sandbox, and npm installs work behind a proxy. From 1.3.10? Read [From 1.3.10 to 1.3.11](docs/upgrading.md#from-1310-to-1311): there is nothing to approve again; a new or changed script that sends a key file is refused (shell scripts from Medium), a session in a linked worktree keeps the project's tier and Solana rules, a download handed to a virtual machine's shell is judged like `curl … | sh`, a swap grant covers only swaps that spend SOL, and npm installs work on npm 12. From 1.3.9? Read [From 1.3.9 to 1.3.10](docs/upgrading.md#from-139-to-1310): there is nothing to approve again; `cargo install --path` and `avm install` of a commit ask, a request to a cloud metadata endpoint asks, edits of an existing keypair file are denied, new or changed scripts get the verdict of their code given inline, and more endpoints count as mainnet. From 1.3.8? Read [From 1.3.8 to 1.3.9](docs/upgrading.md#from-138-to-139): Codex users approve the changed hooks again with `/hooks`, and Grok Build can run the plugin as an experiment. From 1.3.7? Read [From 1.3.7 to 1.3.8](docs/upgrading.md#from-137-to-138): SafeAI reads no solana-ai-kit file, so a kit project keeps its tier and its Solana rules through `tier:` and `solana: on` in its `.safe-ai-skill/policy.yaml`, which the kit release that pins 1.3.8 writes. From 1.3.6? Read [From 1.3.6 to 1.3.7](docs/upgrading.md#from-136-to-137): tier Off turns the hooks off except for SafeAI guarding its own files, mainnet SOL transfers are refused from Relaxed, project `.env` reads from Medium, and commands that act on the machine are refused. From 1.3.5? Read [From 1.3.5 to 1.3.6](docs/upgrading.md#from-135-to-136): the plugin turns on Claude Code's sandbox at every tier but Off, and the Solana rules are off unless a Solana project or setting turns them on. From 1.3.4? Read [From 1.3.4 to 1.3.5](docs/upgrading.md#from-134-to-135): far fewer prompts at the default tier, CI runs that work without extra setup, and wrapped commands judged as the plain ones. From 1.3.3? [From 1.3.3 to 1.3.4](docs/upgrading.md#from-133-to-134): a shell running what a command substitution prints asks (deny at High), more of the ways a shell is handed its script are read, and rustup's installer one-liner runs. From 1.3.2? [From 1.3.2 to 1.3.3](docs/upgrading.md#from-132-to-133): the Solana dev loop asks less on test clusters, transaction signatures are no longer treated as keys, and shell code a command hands a shell is judged like the code typed directly. From 1.3.1? [From 1.3.1 to 1.3.2](docs/upgrading.md#from-131-to-132): the secrets gate now sees reads and uploads wrapped in a dynamic shell script, and deeply nested commands past the parser's depth limit ask (deny at High). From 1.3.0? [From 1.3.0 to 1.3.1](docs/upgrading.md#from-130-to-131): `add` holds in more cases and its usage errors exit 3, `allow` refuses the `authority` and `destructive` scopes, and more MCP wallet calls ask.

1.3.0 is the first release since 1.0.0; 1.0.1, 1.1.0 and 1.2.0 never shipped on their own. Migrations run at your first 1.3.0 session. What you will notice:

- Profiles became tiers (`strict`/`autopilot` become `relaxed`, `paranoid` becomes `high`); a 1.0 `off` is not migrated.
- Relaxations need a code only you see. Unexpired 1.0 grants become pending requests, and the 1.0 spend ledger counts as spent for that UTC day.
- Skill-pack drift is a BLOCK from Medium until you run `verify approve`; below it, a changed pack is re-pinned. `gate-bash` runs for every Bash call and fails closed, so a crash blocks Bash. The agent can no longer read Claude Code transcripts (its auto-memory, its saved tool output and, at Off and Relaxed, the project's own transcripts stay readable).
- Project `.env` reads follow the tier. `.env.production` is denied from Relaxed. `tier --env-read deny` restores deny-everywhere.
- New denies at every tier: `echo $SECRET`, writes to shell rc files, `~/.gitconfig` and your own cargo config. `git clean`, `reset --hard` and `checkout .` ask, and are denied from Medium.
- An undeclared `npx` or similar one-shot package asks at Medium (denied at High). Testnet is treated like devnet. In [headless and CI runs](docs/tiers.md#headless) an `ask` becomes a `deny`, but for routine work at Off and Relaxed.

The full checklist, the 1.1.0 and 1.2.0 notes and the `@stbr` migration are in [docs/upgrading.md](docs/upgrading.md).

## Documentation

| Page | Contents |
|---|---|
| [docs/safe-ai-skill-features.md](docs/safe-ai-skill-features.md) | Every feature, with a link to the source it describes |
| [docs/tiers.md](docs/tiers.md) | Tier behaviour per gate, each guard in detail, settings manager, headless |
| [docs/cli.md](docs/cli.md) | Every command and flag, the hook table, environment variables |
| [docs/upgrading.md](docs/upgrading.md) | Upgrade notes and the `@stbr` migration |
| [docs/testing.md](docs/testing.md) | For testers: installing, what to test, where to report, turning it off |
| [docs/adapters.md](docs/adapters.md) | Codex, opencode and Grok Build adapters |
| [docs/scanner-coverage.md](docs/scanner-coverage.md) | What the pack scanner detects and its limits |
| [SECURITY.md](SECURITY.md) | Threat model, known limits, recommended setup, reporting |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [docs/RELEASING.md](docs/RELEASING.md) | Release process |
| [crates/engine/ARCHITECTURE.md](crates/engine/ARCHITECTURE.md) | Engine internals |

## License

[MIT](LICENSE)
