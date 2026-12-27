# SafeAI comprehensive feature report

**Version:** 1.3.13  
**As of:** 26 December 2026  
**Source:** the release tag [`v1.3.13`][snapshot]

SafeAI (`safe-ai-skill` on the command line) is a local security engine for AI development tools. Its main product is a Claude Code plugin backed by a Rust CLI. It inspects tool calls, protects credentials, controls risky operations, scans installed skill packs, records trust decisions, and turns on and keeps up Claude Code's sandbox. It works with general skills, MCP servers and agents; Solana transaction protection is one specialized part of the product, off unless a Solana project or setting turns it on.

This report covers the shipped feature surface: runtime gates, scanner rules, verification and installation workflows, settings, commands, state, reporting, integrations, distribution and material limitations. **Active**, **experimental**, and **implemented but not connected** capabilities are distinguished throughout. Hook inspection is a policy layer; operating-system isolation remains a separate control.

This report uses immutable links to the source, so every statement can be checked against the version it describes. It is a source-based feature inventory, not a new security audit or certification that every control has passed live-host testing.

## Contents

1. [Product components](#1-product-components)
2. [Hook lifecycle and decisions](#2-hook-lifecycle-and-decisions)
3. [Tiers and policy ownership](#3-tiers-and-policy-ownership)
4. [Solana commands and wallet protection](#4-solana-commands-and-wallet-protection)
5. [Spend accounting](#5-spend-accounting)
6. [MCP protection](#6-mcp-protection)
7. [Credential and environment-file protection](#7-credential-and-environment-file-protection)
8. [Output redaction and prompt protection](#8-output-redaction-and-prompt-protection)
9. [Environment management and varlock support](#9-environment-management-and-varlock-support)
10. [Outbound-data checks](#10-outbound-data-checks)
11. [Downloaded code and encoded commands](#11-downloaded-code-and-encoded-commands)
12. [Git, GitHub CLI and key-file hygiene](#12-git-github-cli-and-key-file-hygiene)
13. [Containers, deletes and kills](#13-containers-deletes-and-kills)
14. [Settings and self-protection](#14-settings-and-self-protection)
15. [Human confirmation, grants and headless operation](#15-human-confirmation-grants-and-headless-operation)
16. [Skill-pack scanner](#16-skill-pack-scanner)
17. [Dependencies and Git history](#17-dependencies-and-git-history)
18. [Pins, trust and pack enforcement](#18-pins-trust-and-pack-enforcement)
19. [Add, install and catalog workflows](#19-add-install-and-catalog-workflows)
20. [Sandbox settings manager and diagnostics](#20-sandbox-settings-manager-and-diagnostics)
21. [State, audit and session reports](#21-state-audit-and-session-reports)
22. [Complete CLI reference](#22-complete-cli-reference)
23. [Configuration reference](#23-configuration-reference)
24. [Host integrations](#24-host-integrations)
25. [Installation, platforms and upgrades](#25-installation-platforms-and-upgrades)
26. [Developer and release tooling](#26-developer-and-release-tooling)
27. [Partial features and coverage boundaries](#27-partial-features-and-coverage-boundaries)
28. [Changes since 1.3.2](#28-changes-since-132)

## 1. Product components

| Component | What it provides | Status |
|---|---|---|
| Rust engine and library | Command dispatch, hook parsing, policy evaluation, scanning, state and host-specific responses | Active |
| Claude Code plugin | Automatic tool, prompt, configuration and session hooks | Primary integration |
| Platform shim | Engine selection, release-hash verification, optional verification cache and event-specific failure responses | Active |
| Management CLI | Tiers, grants, status, diagnostics, sandbox settings, env-file tools and supply-chain workflows | Active |
| Runtime firewall | Credentials, outbound data, downloaded code, Git, containers, deletes, kills, publishes and tamper checks; Solana checks | Active; Solana checks off unless switched on |
| Sandbox settings manager | Claude Code's sandbox block in the project's `.claude/settings.local.json`, written and kept up by the hooks from Relaxed upward | Active |
| Supply-chain verifier | Static rules, dependency inventory, Git-history inspection, content pins, trust and pack access controls | Active |
| Shared policy lists | Versioned credential paths, outbound destinations and on-chain verbs | Active; contract 1.3.0 in this snapshot |
| Codex adapter | Selected shell, patch and MCP gates; the prompt guard and the session report; result redaction (on in the template) | Experimental |
| opencode plugin | Selected shell, read, edit, patch and MCP gates | Experimental |
| Grok Build hooks | Shell, file, MCP and web-fetch gates, session-start notes and a session report in `grok -p` turns | Experimental. Offline tests and `grok-hooks.yml` use a simulated endpoint. Live interactive checks remain open in [#87](https://github.com/solanabr/safe-ai-skill/issues/87). |
| Session keys | Local Ed25519 keypair and a SOL cap the gates hold | Active; with the Solana rules on, SOL sent to or from the key past its cap is refused |

The engine runs locally as short-lived processes. It has no required hosted service, account, database, LLM or always-running daemon. The static scanner does not execute the pack being scanned. Runtime gates and session sweeps make no remote advisory calls; optional online provenance and npm advisory checks belong to `add`. [Architecture][architecture] · [CLI reference][cli]

```mermaid
flowchart TD
    Host[Agent host tool call] --> Shim[Platform shim and binary verification]
    Shim --> Input[Bounded input parsing]
    Input --> Policy[Tier, policy and local context]
    Policy --> Gate[Relevant runtime gates]
    Gate --> Grant[Eligible confirmed grant]
    Grant --> Headless[Headless decision handling]
    Headless --> Audit[Audit and transfer accounting]
    Audit --> Result[Host decision or input rewrite]
    Start[Claude Code session start] --> Scan[Skill and MCP configuration sweep]
    Scan --> State[Authenticated pins and findings]
    State --> Gate
    Human[Human confirmation prompt] --> Trust[Grant, tier or pack approval]
    Trust --> State
    Start --> Sandbox[Claude Code sandbox block]
    Settings[Firewall settings CLI] --> Sandbox
```

## 2. Hook lifecycle and decisions

### Registered Claude Code events

| Event | Matched tools or trigger | Handler and purpose |
|---|---|---|
| `PreToolUse` | Every `Bash` call, and the `Delete` of Grok's Agents Window, read as the removal it makes | `gate-bash` for on-chain/wallet classification and for code the command decodes or hands to a shell; `gate-bash-secrets` for general command protections |
| `PreToolUse` | `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | `gate-tamper` checks targets and proposed changes |
| `PreToolUse` | `Read`, `Grep`, `Glob` | `gate-read` checks secret paths and blocked packs; rewrites directory-search exclusions where supported |
| `PreToolUse` | `WebFetch` | `gate-webfetch` checks outbound URLs |
| `PreToolUse` | `mcp__.*`, and the `MCP:<tool>` calls of Grok's Agents Window | `gate-mcp` checks names, actions, arguments and executable content |
| `PreToolUse` | `Skill` | `gate-skill` checks the providing pack |
| `PostToolUse` | Bash, Read, Grep, MCP | `redact` scrubs successful results |
| `PostToolUse` | Bash, Agent, Task | `pending-notice` displays pending confirmation codes, the refusals and settings changes the user has not been told of, and why a Bash command failed in the sandbox when a pipe hid the failure, or which protected files git left as they were |
| `PostToolUseFailure` | Bash, Read, Grep, MCP | `failure-notice` warns when failed output contains recognizable secrets, and tells Claude when the sandbox caused a Bash failure |
| `PermissionRequest` | Bash, file tools, WebFetch, MCP | `gate-permission` rechecks hard guards before approval |
| `ConfigChange` | User, project and local settings | `gate-config` keeps out newly introduced disabling settings and changes that undo the sandbox block |
| `FileChanged` | The files SessionStart returns to watch: the project's `.safe-ai-skill/policy.yaml`, the packs and, with the Solana rules on, the project's env files, `Anchor.toml` and the Solana CLI config | `firewall-sync` brings the sandbox block in line with the tier and the Solana switch in the running session |
| `UserPromptSubmit` | Every prompt | `prompt-guard` checks pasted secrets and confirmations; `gate-prompt-expansion` checks slash skills |
| `UserPromptExpansion` | Expanded prompts | `gate-prompt-expansion` enforces blocked slash-skill providers; a check that crashes or runs out of time blocks the expansion |
| `SessionStart` | Startup, resume, clear, compact, fork | `verify session` performs scanning, migration, state checks and notices, and writes or restores the sandbox block |
| `SessionEnd` | Session termination | `session-end` writes a bounded activity report |

At Off no gate acts but the one that guards SafeAI's own files (section 3): `gate-bash-secrets`, `gate-read`, `gate-tamper` and `gate-mcp` refuse only a read of the state key or a write, delete, move or `chmod` of its data dir or installed plugin (in Bash any use of them), the other PreToolUse gates and `gate-permission` give no answer, `gate-config` blocks nothing, `firewall-sync` does nothing, the prompt guard, the slash-command block, `redact` and `failure-notice` are off, and `pending-notice` no longer tells Claude why a command failed in the sandbox. SessionStart only says in one line that SafeAI is off, shows waiting confirmation codes and takes the sandbox block out (section 20), and confirmation still works for a change to that project's own tier or `env_read`. The own-files rule reads a path as the system opens it: it follows a link that already exists, and takes a `..` after a name that is not there yet at its worst where the line names a way to make a link there, when the rest could reach those files. That is the one way Off refuses more than the path as written; the other path checks act from Relaxed up (see [How paths are judged](tiers.md#how-paths-are-judged)).

`Glob` normally lists names without reading their contents, so it is not a general credential-content deny. Pack enforcement and event handling remain separate from that distinction. The manifest is the authoritative list of registered tools; arbitrary new host tools are not automatically covered. [Hook manifest][hooks]

### Decision semantics

- **Allow:** the engine explicitly permits an eligible action, such as a within-cap test-network SOL transfer or a grant-covered action below High.
- **Ask:** the host should request approval. A hard-guard ask cannot be converted to allow by a grant.
- **Deny:** the action is refused. Tiers and grants do not relax an existing deny.
- **No opinion:** empty output leaves the host's ordinary permissions in charge. An internal `Defer` is never emitted as a `permissionDecision: defer` value.
- **Input rewrite:** supported searches receive credential exclusions without an allow decision.

At High, the engine never emits allow. In a headless run, an ask about routine work gives way to no opinion at Relaxed, and a mainnet ask does so below High with `CONFIRM_MAINNET`; every remaining ask becomes deny (section 15). Gate failure, a deliberate deny, and no opinion are different outcomes. [Dispatcher][main] · [Decision flow][architecture]

### Refusals told to the user

A deny's reason goes to Claude; what the user sees of it depends on where it happened. So the user is told of every refusal once, in one line, at the first hook whose message Claude Code shows:

| Where it was refused | What the plugin adds |
|---|---|
| A tool call in the main conversation | One line beside Claude Code's error: ``safe-ai-skill refused the command `cat id.json`: …`` |
| A tool call in a subagent or a background agent | A line when the subagent returns, after the next Bash call, or at the next prompt |
| A permission request `gate-permission` denies, a settings change `gate-config` blocks | A line after the next Bash call or at the next prompt |
| A headless run (`claude -p`) | The line in the run's own output, and again when the next interactive session on the machine starts, with how long ago |
| A session that ended before it could tell | The next interactive session |

Several refusals come as one message, at most five lines and then a count, with the audit log named; the same call refused again in a session within 10 minutes is not told again. A settings change that a headless run or an ended session kept out is told when the next session starts in that project. Waiting refusals are stored only in a trusted data directory; elsewhere only the main-conversation line is shown. A gate that misses its deadline or crashes answers without the line, and Codex and opencode get none of this. [Refusal notices][refusals] · [Settings notices][told] · [Refusal rules][tiers]

### Input and failure handling

PreToolUse input is bounded to 1 MiB. Malformed or oversized input receives a non-relaxable ask, or deny when headless; at Off it gets no answer, like every other call. So does input that parses but lacks what the gate reads: no tool input object, or not its key (`command`, `file_path`, `notebook_path`, `url`, `skill`, an MCP tool's name). A well-formed call of another tool still gets no opinion. Under Grok, which cuts a tool input past 128 KiB (`toolInputTruncated`), a call whose command, path, URL or MCP arguments were cut is asked about (denied at High); a write whose path is whole and only its text was cut is judged by its path, and asked about only where what the file says decides (no opinion elsewhere below High). A call that gives one key twice with different values, or a tool Grok matched to a gate that SafeAI does not know, is asked about. The seven PreToolUse handlers, `gate-permission` and `gate-prompt-expansion` have an 8-second engine deadline, shorten-able to no less than 2 seconds. A deadline preserves a deny already reached; otherwise a PreToolUse handler asks, or denies when headless, `gate-permission` treats the call as a hard-guard ask, and a prompt expansion is blocked. Shell parsing also limits command size and nested expansion work.

Claude Code's manifest declares `onFailure: block` for `gate-bash`, `gate-skill` and `gate-permission`; other entries use `continue`. The shim additionally distinguishes an unavailable engine, a checksum mismatch and a crash, with responses appropriate to each event. After a crash or a checksum mismatch, no checked tool call passes on its own: Bash, MCP and Skill calls are blocked, permission requests are denied, other PreToolUse calls ask, or are denied when headless, and settings changes and prompt expansions are blocked. When no engine can run on the platform, calls continue with a notice, apart from asks for Solana CLI commands and Skill calls. In each case redaction and the prompt guard are skipped. `SAFE_AI_SKILL_STRICT=1` strengthens unusable-engine handling. **The product does not universally fail closed on every event.** [Shim][shim] · [Dispatcher][main]

## 3. Tiers and policy ownership

The four tiers are ordered **Off < Relaxed < Medium < High**. Relaxed is the default. **Off is the same as `SAFE_AI_SKILL_DISABLE=1` for the hooks**, but chosen per project or for all, and only by the user, and SafeAI still guards its own files (its data dir with the state key, grants and tier, and the installed plugin): otherwise no hook has an opinion or changes anything, in headless runs and CI too; the session start runs no supply-chain sweep, migration or sandbox sync and only says in one line that SafeAI is off, with any waiting confirmation codes; and the plugin neither writes nor keeps up its sandbox block (section 20). Confirmation codes, `safe-ai-skill confirm` (from a project at Off, only for a change to that project's own tier or `env_read`), every CLI command, the shim's binary check and authenticated state still work, and raising the tier turns the hooks back on from the next call. [Off][tiers-off]

The table and the rest of this report describe the tiers the hooks act at: none of its rows applies at Off, and "at every tier" means Relaxed to High.

| Behavior | Relaxed | Medium | High |
|---|---|---|---|
| Credential, key and shell-history reads, and default-wallet destruction | Deny | Deny | Deny |
| Irreversible on-chain action on mainnet or unknown cluster | Deny | Deny | Deny |
| Irreversible action on a positively identified test cluster where the loss costs nothing (SPL-token burn, close, close-mint and authority disable; on localnet also program finalization) | No opinion | Ask | Deny |
| Other irreversible action on a positively identified test cluster | Ask | Ask | Deny |
| Authority change on a positively identified test cluster | No opinion | Ask | Ask |
| Deploy, upgrade, buffer write, token transfer, token setup (`spl-token create-token`, `create-account`, `mint`) or `anchor test` (devnet, testnet) on a positively identified test cluster | No opinion | No opinion | Ask |
| SOL transfer within the caps on a positively identified test cluster | Allow | Allow | Ask |
| SOL transfer (`solana transfer`, `pay`) on mainnet or unknown cluster, signed only included | Deny | Deny | Deny |
| Other value-moving or authority-changing mainnet/unknown action | Ask | Ask | Deny |
| Eligible confirmed grant | Can allow | Can allow | No relaxation |
| Ordinary project `.env` raw read | No opinion | Deny | Deny |
| Production `.env` raw read by recognized name | Deny | Deny | Deny |
| Project `.env` write | No opinion | Deny | No opinion |
| Other env-file raw read | Deny | Deny | Deny |
| Solana CLI configuration read by Bash, Read or Grep | No opinion | No opinion | No opinion |
| Pack combination block, lock mismatch, or too many entries to list | Deny in place | Deny in place | Deny in place |
| Changed pack (drift) | Re-pin and report | Deny in place | Deny in place |
| Pack scan cut short by its time budget | Report, finish later | Deny in place | Deny in place |
| Unreviewed pack with HIGH heuristic | Report | Report | Deny in place |
| Listed-host outbound controls | Active | Expanded | Expanded |
| System commands (`sudo` and other privilege tools, crontab installs, launchd starts, `dd` onto a device, file systems made or disks erased, power-off and restart) | Deny (`sudo` in CI: no opinion) | Deny | Deny |
| SIGKILL, `killall`, `pkill`; container, image and per-project volume removal | No opinion | Deny | Deny |
| Prompt guard, redaction and tamper controls | Active | Active | Active |

The on-chain rows hold with the Solana switch on (section 4); with it off they have no opinion. This is a summary, not a rule that every ask becomes deny at High. Some outbound-data and configuration-change asks remain asks there. Relaxed keeps prompts for considerable risks: a `curl` or `wget` POST without secret material, a one-shot runner of an undeclared package, host networking alone and undoing an edit on named files are gated from Medium. Project env writes deliberately reopen at High because raw reads are denied; host editing requirements still apply. `env_read: deny` overrides the ordinary project-env and the Solana CLI configuration read rows at every tier. [Tier behavior][tiers]

Tier resolution starts with Relaxed, then uses the authenticated user choice for the canonical root of the session's project or the global choice. That project is the one the session started in: after a `cd` into a subdirectory, a nested repository or a worktree its tier and repository policy still apply, and what applies there can only raise the tier or tighten env reads. A session that starts in a linked worktree takes the main checkout's tier, Solana switch and policy tightenings as a floor, which a policy of the worktree's own can only raise. Two inputs can only raise it: the project's `.safe-ai-skill/policy.yaml` (where solana-ai-kit's `/firewall` writes the project's tier) and `SAFE_AI_SKILL_TIER`. So a cloned repository cannot put the plugin at Off, and where one of them raises the tier the hooks act at the raised tier. Lower hints are ignored and reported. Only authenticated user state can select below the base tier, and lowering requires confirmation.

Repository policy is a tightening overlay, read from the directory the session started in or, when it has none, from the Git toplevel: it can reduce caps, add deny entries, remove readable exceptions, raise the tier, stop changed packs from being re-pinned (`supply_chain.drift: block`) and add permitted scan roots. It cannot disable audit/redaction, replace catalog classifications, loosen grants, or redirect scanning arbitrarily. Invalid YAML, and anything but a regular UTF-8 file of at most 256 KiB, is ignored with a notice; ill-typed values apply a conservative tightening fallback. A tier state that fails authentication, or disappears despite its generation record, raises the effective posture to High. [Tier resolver][tier-source] · [Policy ratchet][ratchet]

Legacy names remain input aliases: `strict` and `autopilot` mean Relaxed; `paranoid` means High; the kit's older `maintainer` reads as Relaxed. `mode` is a deprecated alias for `tier`, not a separate profile system.

## 4. Solana commands and wallet protection

The rules in this section and the next run only with the Solana switch on ([below](#the-solana-switch)); with it off the on-chain gate has no opinion. The wallet guard and the protection of keypairs do not depend on the switch.

The on-chain gate covers recognizable `solana`, `spl-token` and `anchor` command forms, including common wrappers, quoting, composition, global options and nested executable text. A command behind a package runner, an environment wrapper or a toolchain manager (`pnpm exec`, `dotenvx run`, `mise exec`), or kept in a variable, a list or a function that the line then runs, is judged as the plain command. Inline code that starts programs, and a script that the line writes and runs, ask (deny at High) when they hold a value-moving command that names no test network; a shell script whose text the line spells out (`echo '…' > x.sh; bash x.sh`) is judged by every Bash gate as its commands, as if typed. Text that only names one of these programs is no command. A fast path avoids loading policy and state for clearly unrelated commands.

| Action family | Current behavior |
|---|---|
| Program finalization; program closure and buffer closure by address; token burn, close and close-mint; authority disable; IDL erase/close; vote-account close | Irreversible class: deny on mainnet or unknown; hard-guard ask on an identified localnet/devnet/testnet, denied at High, except that at Relaxed the `spl-token` actions there, and finalization on localnet, have no opinion |
| SOL transfer | Extract amount and destination; apply spend rules and network classification. On mainnet or unknown, `solana transfer` and `pay` are denied from Relaxed up, whatever the amount, a grant or `CONFIRM_MAINNET`, also when only signed; the deny says how to name a test network. On an identified test network a transfer within the caps is allowed below High and asks at High, unless its `--with-memo` holds an expansion (then no opinion below High). A memo is judged as a request body: a secret-named variable in it asks at every tier, and env data flowing into it is denied |
| Deploy, upgrade, IDL writes and related capability transfer; `solana ping`, which sends paid transactions | Mainnet/unknown asks below High and denies at High; some direct single CLI actions are grantable (`solana ping` is not, nor a deploy or write at a compute-unit price above 1,000,000 micro-lamports or one the gate cannot read); identified test-network deployment has no opinion below High and asks at High |
| Authority changes; account cleanup (`spl-token gc`, `solana program close --buffers`) | Hard-guard ask; mainnet/unknown denied at High; no opinion at Relaxed on an identified test network, unless `--recipient` sends the lamports elsewhere; grants do not relax |
| SPL-token transfer | Token units remain separate from SOL accounting; mainnet/unknown asks or denies by tier; identified test-network transfer has no opinion below High and asks at High |
| Stake, vote and nonce withdrawals | Hard-guard ask on every network; mainnet/unknown denied at High; no cap covers their amount |
| Read-only queries, help and version output, printed IDL instructions (`--print-only`) and selected local Anchor operations | No opinion |
| `solana config set`, `anchor test`, `anchor run` | No opinion on an identified test network (at High `anchor test` on devnet or testnet asks: it deploys there); ask on mainnet/unknown. A new default signer asks from Medium; at Relaxed one that is a file on a test network has no opinion, whether or not it exists yet |
| Shell commands of `Anchor.toml` that `anchor test`, `run`, `build`, `deploy` or `upgrade` runs (`[scripts]`, `[hooks]`) | Each judged as a typed Bash line by every Bash gate, in the folder of the file; the riskier verdict wins, so a mainnet transfer in a hook is denied at every tier; an `anchor run` among them is followed. Test code they start is not read |
| `surfpool run` (a runbook) | Network from the `--env` entry of its manifest (`-m`, default `./txtx.yml`): `rpc_api_url` and `network_id`, the riskier counts. No opinion on an identified test network; ask on mainnet/unknown, denied at High; no grant covers it. No `--env`, an entry that names neither, a manifest that can't be read, `--input`, or a manifest or directory the line doesn't spell out: unknown |
| Subcommand the gate does not recognize | Ask; no opinion at Relaxed on an identified test network, unless it forces an overwrite |
| Transaction signed offline, or over a chosen blockhash or nonce; signed message | Valid on any network, so at least an ask, whatever network it names; a SOL transfer signed for mainnet or unknown is denied, as a sent one |
| Relevant dynamic or unreadable command | Conservative ask; High/headless handling can deny |
| Default-wallet deletion, overwrite or forced replacement (also an account's data dumped over it by `solana program dump`, `program-v4 download` or `account --output-file`) | Deny at every tier |
| Another keypair that exists in `~/.config/solana` replaced by `solana-keygen new\|recover --force` or written by Write, Edit or NotebookEdit | Deny at every tier; a forced keygen over a keypair elsewhere (`target/deploy/*-keypair.json`) gets what deleting it gets, and so does a file-tool write (Write, Edit, MultiEdit, NotebookEdit, Codex's `apply_patch`, Grok's file tools) onto a `*-keypair.json` that exists, a program's keypair included: deny at every tier; a new file has no opinion |

Network detection combines explicit command flags/config selection, relevant Anchor configuration and the Solana CLI configuration file, read from disk, so that a busy machine cannot leave the network unidentified. Exact recognized hosts determine known networks, among them the devnet endpoints of Helius (RPC, secure URLs, LaserStream and the REST API), Alchemy, QuickNode, Triton, Chainstack and dRPC; unresolved or ambiguous destinations are Unknown. Mainnet is a URL that names it, and also a mainnet endpoint whose name does not: those of Helius's Sender, staked and Gatekeeper hosts, Triton's city, Riptide and Preconfirmations hosts, dRPC, Shyft, PublicNode, NOWNodes and OnFinality, and the Solana part of a host that serves several chains (Ankr's and dRPC's `/solana` path, dRPC's `?network=solana`, ERPC's root), so a command or a script given one is judged as on mainnet. A local port that the same line forwards to a mainnet host (`ssh -L`, `-o LocalForward`, the `LocalForward` of an `-F` file, `autossh`, `socat TCP-LISTEN:…`, `caddy reverse-proxy` and the upstreams of the config `caddy run` loads, `gost -L`, `chisel client`, `cloudflared access tcp`, and the rules of the rinetd config file) makes a local cluster on that line mainnet; a forward that an earlier call set up is not seen. A `cd`, a replaced or edited `Anchor.toml` and a `solana config set` earlier on the line are followed: where one may not run, the riskier network counts, and where one cannot be read, the network is Unknown. A switch made by another program (`make use-mainnet`, `git checkout`) is not seen inside the sandbox; in a call sent outside it, such a program before the command leaves the network Unknown. A variable the line sets where the parser does not follow it (an array element, a trap, arithmetic, `declare -n`) names no known network. `localnet` is a test network only while its validator listens on this machine. Anchor environment settings can increase apparent risk, not turn a recognized mainnet operation into a safe test-network action.

The wallet guard protects the configured default wallet against recognized filesystem destruction and forced key-generation/recovery replacement. Where no wallet exists yet, `solana-keygen` may make one. It is not a blanket ban on all filesystem deletion; recursive deletes of what nothing brings back are a gate of their own (section 13). The engine neither signs nor submits the transactions it inspects. [On-chain gate][bash-gate] · [Wallet guard][wallet] · [Network context][context]

### The Solana switch

The Solana rules are off by default. They are the on-chain gates (mainnet asks and denies, `network.mainnet`, spend caps, grants, the allow of a transfer within the caps on a test cluster), the reading of the `solana`, `spl-token` and `anchor` CLIs and their cluster, the grants for MCP value moves and the Solana token-authority names there (section 6), the mainnet script check (section 11) and the Solana exceptions of the sandbox block (section 20). With the switch off, no hook reads the Solana CLI config or `Anchor.toml`.

Any one of these turns it on, and nothing turns it off once one does:

- `solana: on` in a repository's `.safe-ai-skill/policy.yaml` (a solana-ai-kit install writes it there);
- `solana: on` in `~/.safe-ai-skill/policy.yaml`, for every project; only this key is read from that file, and `install.sh --solana` writes it;
- `SAFE_AI_SKILL_SOLANA=on` (or `true`, `yes`, `1`). A repository's `.claude/settings.json` can set it, which is why it can only turn the rules on.

An agent's write that takes `solana: on` out of a repository's `policy.yaml` asks at every tier, like any write that leaves that file less strict, and with the switch off one that turns it on (`solana: on` added) asks at Medium and High. Key material and credential stores, the Solana wallet and keypairs included, default-wallet destruction, the redaction of keys and seed phrases, the prompt guard and MCP calls that move value or sign stay on for everyone, and so do the Solana carve-outs of other gates (reading the Solana CLI's config, a keypair given to a test runner). A project that looks like Solana work while the switch is off (an `Anchor.toml`, or a `solana`, `spl-token` or `anchor` command that `gate-bash` saw) gets one line at the next session start saying how to turn it on, once. `status` and `tier` print `solana` and `solana_source`. [Switch resolver][solana-switch] · [Policy file guard][tamper-fix] · [Switch rules][tiers]

## 5. Spend accounting

The shipped policy has three SOL thresholds:

| Setting | Default | Effect in the SOL-transfer spend checker |
|---|---|---|
| `spend.per_tx_sol_max` | 1 SOL | Above the threshold, ask |
| `spend.hard_tx_sol_max` | 10 SOL | Above the threshold, deny |
| `spend.daily_sol_max` | 5 SOL | A transfer exceeding the projected daily total asks |

The ledger uses UTC days. A within-cap transfer explicitly allows only on a positively identified test network below High; mainnet and Unknown still ask. A repository can lower these thresholds. Like the rest of section 4, the spend checker runs only with the Solana switch on.

`spend.json` is authenticated. Missing or invalid state after initialization is treated as today's budget exhausted. Numeric processing guards against negative, non-finite and corrupt values. Grants have their own per-transaction and total budgets.

The dispatcher records a transfer when its **final hook decision is allow**. It also records the SOL that `CONFIRM_MAINNET` lets through in a headless run, where the decision is no opinion. That escape lifts no threshold: it covers one transfer per call whose amount can be read and fits all three, and the amount is debited before the call can run. This is approval accounting, not confirmed on-chain settlement: it does not monitor balances, transaction success, fees or all externally approved activity. MCP classification and grant matching are separate from the CLI spend checker, so the defaults should not be described as a universal wallet spending limit. Swap approvals do not become ordinary SOL-transfer ledger entries. [Spend implementation][spend] · [Final decision handling][main] · [MCP gate][mcp]

## 6. MCP protection

### Name, action and payload classification

`gate-mcp` protects connected MCP calls across server vendors. It combines the tool name with routed action fields, including nested arguments and bounded JSON-encoded argument strings. Token-aware matching reduces accidental matches in ordinary words; normalization handles zero-width characters, fullwidth forms and common look-alike characters.

The default sensitive verbs are:

```text
transfer sign swap send withdraw burn pay upgrade stake delegate mint bridge
lend borrow trade buy sell drain deposit execute submit authority launch
deploy close unstake deactivate order position liquidity repay supply claim
vote proposal payment payments
```

Verbs that are everyday words elsewhere (`send`, `sign`, `mint`, `upgrade`, `drain`, `burn`, `deposit`, `execute`, `submit`, `authority`, `launch`, `deploy` and `close`) require wallet, on-chain or payment context in the server, tool or action name, so a chat or mail tool's `send_message` has no opinion. The DeFi and payment verbs (`order`, `position`, `liquidity`, `repay`, `supply`, `claim`, `vote`, `proposal`, `payment`, `payments`) need that context too, and count only in the tool's own name or action and not after a read verb there: `place_perp_order`, `add_liquidity` and `request_payment` ask, `get_position` and `list_payments` don't. The others, and a change of a mint, freeze or upgrade authority, count on any tool. Read-prefixed routed actions are treated differently from value-moving verbs. Payloads can independently reveal transfer amounts, destinations, mint/token units, authority changes or opaque transactions. Beside the keys a grant budgets (`amount`, `sol`, `lamports` and their spellings), any other key of a value move that names an amount (`uiAmount`, `amountInSol`, `inAmount`, case and separators folded) must agree with it, or no grant covers the call; on a read only the budgeted keys count. A swap's amount counts as SOL only when its input (`inputMint`, `input_mint`, `src_token`, `sellTokenMint` and their spellings) is SOL or wSOL, or native SOL on a chain the call names as Solana; a swap that names no input counts only an amount whose key names SOL or lamports, or one PumpPortal's `denominatedInSol` puts in SOL. A sell, an exact-output swap, and one that names an amount the gate does not read (in a nested quote or a list) are never covered by a grant.

Calls generally ask and are denied at High. Staking/delegation, token transfers, swaps that spend another token, exact-output swaps, authority/destructive operations, MCP deploy/upgrade, opaque prebuilt transactions, send-all forms, unreadable SOL amounts, conflicting amount representations (under any key that names an amount) and fees or tips above what a grant covers (more than 0.01 SOL, a compute-unit price above 1,000,000 micro-lamports, or a fee that cannot be read) are non-relaxable. SOL and token units are not interchangeable. Only eligible, unambiguous scopes can match a confirmed grant.

A wallet or payment surface of any chain is general, so these checks also apply with the Solana switch off, and a call asks as it does with it on. Two parts depend on the switch: a grant relaxes a plain SOL send only with it on (off, every value-moving call is a hard guard and nothing is debited), and an authority name that only a Solana token or program has (`setMintAuthority`) makes a tool a wallet surface only with it on. [MCP gate][mcp]

### High-risk server classes

The catalog model recognizes `wallet_signing`, `key_custody` and `installer_script`. Runtime high-risk matching can gate a server even when a particular tool name lacks a sensitive verb. Reasons identify the relevant class. At Relaxed, a tool of a `wallet_signing` server that only reads or logs in (balances, addresses, prices, positions) is judged like any other call; the rest of its tools, and every tool of a `key_custody` server, are gated at every tier. This classification is distinct from scanning the MCP server's implementation.

### Tools denied by name

| Minimum tier | Tool families |
|---|---|
| Medium | context-mode `ctx_execute`, `ctx_execute_file`, `ctx_batch_execute`, `ctx_fetch_and_index`, `ctx_index`; Playwright `browser_run_code_unsafe`, `browser_network_request` |
| High | Also Playwright `browser_evaluate` and Cloudflare `execute` |

These are hard guards. Matching supports recognized server names and plugin-prefixed server names.

### Executable code and file arguments

Shell code sent to an MCP executor goes through shared Bash protection families: credentials, env files, on-chain actions, wallet writes, outbound data, tamper, encoded code, download-and-run, Git, containers and key-file staging. This inspection does not issue allow or apply grants inside executor code. Other languages receive bounded checks of literals, paths, network use and recognizable shell content. Code that runs a value-moving Solana command asks (deny at High) unless it names a test network; code that only names a CLI has no opinion.

MCP paths are checked for credential stores and recursive access to them. A question, a comment or a title that names such a path is text, unless the tool's name says that it reads files or runs something. URL-like arguments and browser script content receive outbound-data checks. Successful MCP results participate in redaction under Claude Code. None of these checks inspects arbitrary behavior inside a remote MCP server. [Executor inspection][mcpexec] · [Shared shell gates][shellcmd]

## 7. Credential and environment-file protection

### Credential classes

The shared list contains key material, host tokens, vaults, browser stores and wallet-extension data. Examples include SSH identities, cloud and infrastructure credentials, package-manager login files, password stores, Solana keypairs, varlock key stores and Claude Code's credentials file. All credential classes are read-denied at every tier.

Coverage includes direct reads, file searches, directory-search exclusions, recognizable Bash file access, MCP path arguments and known credential-printing commands. Moved stores are recognized using supported environment configuration such as `AWS_SHARED_CREDENTIALS_FILE`, `GH_CONFIG_DIR`, `KUBECONFIG`, `CARGO_HOME`, `DOCKER_CONFIG`, `CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR` and `XDG_CONFIG_HOME`.

Key stores and password databases are read-denied by name the same way: `.kdbx`, `.ppk`, `.p12`, `.pfx`, `.jks` and `.keystore`, also through `openssl pkcs12` when it writes their private keys out (not with `-nokeys` or `-noout`). Only the hooks judge them, so Android and iOS signing builds (`gradlew`, `fastlane`, `xcodebuild`, `keytool`) keep reading them.

Path handling considers the typed and resolved path, symlinks and relevant single-file hard links, whatever the letter case. Text that only names a path, such as a search pattern or a commit message, is not a read. A shell pattern used to read a key file (`git diff -- '*.json'` beside `dev-keypair.json`) is denied, and the deny names the files it matches. A Bash read, copy or send of a file holding a Solana keypair is denied whatever its name (`cat keys/wallet.json`, `scp wallets/*.json host:`), including in temporary folders. For simple file patterns such as `wallets/*.json`, the checks on one command line share a directory listing of up to 65,536 entries. The keypair check opens at most 32,768 files and parses 4,096. If the listing stops early or the pattern has more matches than the remaining read budget, the check opens none of its matches. Past these limits a read or send asks at Relaxed, Medium and High, and is denied headless. The limit adds no ask to local steps (`cp`, `mv`, `git add`, `tar`, `zip`, `md5` or `shasum`). A keypair found within the limits still counts. `ls`, `du`, `stat`, `echo` and `git add` of a folder skip the content check. `git add` of a pattern is denied when it finds a keypair. The Git staging rules for known secret files still apply. Recursive MCP readers are checked against protected roots and immediate linked children. Credential-printing commands for GitHub, Git, cloud CLIs, system keychains and password managers are separately classified.

Usability exceptions distinguish **using** a credential from displaying it: recognized SSH identity arguments, `ssh-add`, fingerprints and public-key derivation, and Solana signer keypair arguments, remain subject to their respective action gates; the file a `solana` dump writes (`program dump`, `program-v4 download`, `account --output-file`) is no such argument and is judged like `cp`'s destination. At Relaxed `ssh-keygen` can make a new key in `~/.ssh`, which from Medium denies every new file (section 14), and at Relaxed the project's own tests and scripts can be given a Solana keypair to sign with. `metaboss` and `sugar` without a keypair option sign with the Solana CLI's default keypair and are judged as with it: with the Solana switch on, on mainnet or an unidentified cluster they ask at Relaxed and are denied from Medium. So are `spl-stake-pool`, `spl-single-pool` and `solana-bench-tps` when no option names their signer. At every tier a variable may name the wallet's path (`export ANCHOR_WALLET=~/.config/solana/id.json; docker compose up -d`) where nothing on the line can use it, and given to `anchor` (`ANCHOR_WALLET=<file> anchor deploy`) it gets the verdict of `--provider.wallet <file>`. Public SSH keys, selected SSH metadata, the Solana installer's config (`~/.config/solana/install/config.yml`, which names the active release: read by Read, Grep and commands that only show it, at every tier, while every write to it stays denied) and metadata-only filesystem commands can remain readable. Unpacking an archive into the home folder, copying into it and listing it do not count as reads of the stores there; copying a folder into `~/.ssh` or another key folder is denied, and so is `rsync --delete` into the home folder.

Claude Code's transcript tree is read-denied apart from saved tool output and auto-memory, readable at every tier, and the project's own transcripts, readable at Relaxed unless a confirmation code is waiting. [Credential paths][credpaths] · [Credential command inspection][creddump] · [Shared credentials][credentials]

### Shell and REPL history

Shell and REPL history files keep commands as they were typed, secrets included, so they are a read class of their own, denied at every tier through Read, Grep, MCP path arguments and any Bash command that names one: the shells' files (`.bash_history`, `.zsh_history`, fish's, PowerShell's), those of REPLs and database clients (`.python_history`, `.node_repl_history`, `.psql_history`, …), macOS Terminal's session folders and the file `HISTFILE` names, whatever its name and however a command spells its folder, through a link too. A name counts where its tool keeps it, in a home or below one of its dot folders; the same name in a project is a fixture, except R's and gdb's. Metadata commands and counts pass, and so do `history` and `fc` unless the line loads the file. Clearing one, copying it and sending it to another machine are denied like any other command that names it. A name built at run time, a copy under another name and a process that reads the file are not seen. [History gate][history-gate]

### Environment-file classes

A project env file is a resolved `.env` or `.env.*` inside the session's project, excluding key files, templates and schema files. Crossing into another project or outside the root does not acquire the project exception; a linked worktree of the project's own repository inside the root does. Files containing recognizable private-key material remain hard-denied even if named like ordinary env files.

- Ordinary project raw reads are open at Relaxed and denied from Medium, loading the file (`source .env`) and picking a key out of it included; `dotenvx get`, `decrypt --stdout` and `run -- printenv` count as raw reads; `env_read: deny` can block them at every tier.
- Production names (`.env.production`, `.env.prod*`, `.env.prd`, `.env.live` and their `.local` forms) are denied from Relaxed upward when recognized by name.
- Other env formats and env files outside the project remain raw-read-denied at every tier.
- The Solana CLI's `config.yml` can be read at Relaxed by a command, a Read or a Grep of the file, with a credential in its RPC URL blanked.
- Project writes are denied at Medium; other env-file writes are denied at Medium and High.
- Sending the text of an env file, whole or several lines of it, to another machine is denied independently of ordinary raw-read permission; section 10 covers variables loaded from it. At Relaxed a loader that runs only requests sending nothing but their own words (`dotenv -e .env -- curl https://…`) asks instead, and so does code that picks single keys out of the file by name for what a service is called with (a header, the URL or a client's credentials).
- Templates and `.env.schema` are readable subject to content checks; a schema containing secrets, exceeding 64 KiB or failing regular-file checks is refused.

At Relaxed, an allowed raw project-env Read can expose values to the model; at Off nothing is checked or redacted. The product therefore supports a stricter read choice and key-only tools rather than promising secret invisibility at the default tier. [Env read/write rules][tiers] · [Secret classification][secretpath]

## 8. Output redaction and prompt protection

### Successful tool results

Redaction preserves the response's structure and rewrites string leaves, including Bash output, Read content, Grep content and MCP content blocks. It covers:

- Solana keypairs as byte arrays (decimal, hex, with `u8` suffixes or blank-separated; also Node's printed `<Buffer …>`) or base58, and key-sized values after the name of a key, while distinguishing ordinary public keys and transaction signatures.
- PEM, OpenSSH and PGP private-key blocks, and age private keys.
- BIP-39 seed phrases, including English checksum validation and context-sensitive output detection, also written with dashes, in a Markdown table or in columns; published test phrases stay readable.
- Recognizable vendor/API-token formats (a list of 96 prefixes, among them those of GitHub, AWS, OpenAI, Slack, Stripe and npm), Telegram and Discord bot tokens, and the keys in webhook and RPC-provider URLs.
- Known literal project-env values that are secrets by their name and looks, or by their looks alone, replaced with markers that identify the key without exposing the value.
- Secret values after their name. In any result: `*_API_KEY=` and `PRIVATE_KEY=` assignments and JSON fields such as `secretKey`. In Bash output, the Solana CLI's config and tool output that Claude Code saved to disk: other names too, in common shell, YAML, JSON and interpreter-output layouts, a `git diff` of an env file, `docker inspect`, Kubernetes manifests and labels such as `Private key:`, a password on a command line (`--password <value>`, MySQL's `-p<password>`), the password a SQL statement sets (`PASSWORD '…'`, `IDENTIFIED BY '…'`), and what `terraform output` prints of an output named as a secret or marked `sensitive = true`.
- In those same outputs, credentials in URLs and connection strings: a password, a token in the place of the user, a secret-named parameter, and a key in the path under a name such as `RPC_URL`. The scheme and the host stay.

A name only says that a value may be a secret, and the value decides: `MAX_TOKENS=4096`, `TOKEN_SYMBOL=USDC`, the path of a keypair, placeholders and references stay readable. Outside environment dumps and env-file reads, Bash output keeps its code and prose, and only the string, word or default that holds the secret is blanked. [Names and values][tiers]

The env-value pass is bounded and ignores unresolved expressions rather than executing them. Sensitivity declarations in `.env.schema` can add protection for the keys it declares; repository declarations cannot exempt a value otherwise recognized as secret. An allowed raw env Read skips exact-value scrubbing to avoid later edits writing masked values back; pattern redaction still applies. Env writes containing redaction markers are refused, and so is a Write, Edit or MultiEdit that puts a marker in the place of an existing value, except in documentation.

Claude Code result scanning has an 8 MiB payload limit. Oversized or unreadable results can pass unscanned. Failed tool results cannot be replaced through the failure event: `failure-notice` warns without recalling the already-visible content. Redaction is not comprehensive data-loss prevention. [Redactor][redact] · [Known env values][env-values]

A separate gate denies commands that print a secret variable (`echo $API_KEY`) or a process environment (`/proc/*/environ`, `ps e`), at every tier; code that only writes the path into a file as text (`.write("… /proc/self/environ")`) reads none. A variable is a secret by its name, or by a value with a credential in it (an RPC URL with its key in a query or the path), read from the hook's environment and the project's env files, whatever it is called; a public content URL (GitHub, Arweave, IPFS, an explorer, a registry) is no credential. A request body or a `gh … --body` that carries one is judged as one carrying a secret-named variable. It has no opinion on uses that show no secret (a variable that the line sets to something else, a value that only goes into a login or a file, a check whether it is set, the first four characters at most of a value from the start, `echo "${API_KEY:0:4}"`, to tell which key is set), nor on a bare `env` or `printenv`, whose secrets are blanked. A dump that is transformed or written to a file asks. [Environment reads][envread] · [Printed variables][tiers]

### User prompts

`prompt-guard` blocks a prompt containing a Solana keypair as a byte array or base58, a 32-byte array after a seed or secret-key name, or a checksum-valid English BIP-39 phrase. A transaction signature passes. Supported mnemonic lengths are 12, 15, 18, 21 and 24 words. Published BIP-39 test vectors and the default phrases of local dev chains (Hardhat, Anvil, Truffle) are exempted as public test data. Reasons identify the secret class without repeating the secret.

The prompt hook also processes human confirmations. Blocking protects model context, but does not guarantee removal from the host's local transcript. The prompt guard is not a general PII filter or an all-token detector. [Prompt guard][promptguard] · [BIP-39 implementation][bip39]

## 9. Environment management and varlock support

| Command | Feature |
|---|---|
| `env keys [FILE]` | Show names with masked values and schema annotations |
| `env keys [FILE] --json` | Machine-readable key inventory |
| `env keys [FILE] --require K1,K2` | Fail when a required key is missing, empty or a placeholder |
| `env set FILE KEY` | Read the value from stdin and update or add an assignment |
| `env set FILE KEY --multiline` | Accept multiline values |
| `env set FILE KEY --all` | Update every duplicate assignment of the key |
| `env unset FILE KEY` | Remove the assignment |
| `env init-schema [FILE]` | Generate `.env.schema` from keys, with sensitive defaults and no copied values; never overwrite an existing schema |

The default file for optional-file commands is `.env`. The CLI accepts env-class files, not arbitrary files. Its parser preserves unrelated bytes, quoting and line endings; edits are re-parsed and written atomically while preserving file mode. Values are bounded to 1 MiB; env input files to 8 MiB. stdin avoids putting the value in the command's argument list, but the caller must still supply it through a channel that does not already expose it.

The native `.env.schema` parser understands root and item decorators, sensitivity, requiredness and literal/reference/function value categories. It does not execute schema expressions, import providers, run plugins or invoke varlock. The command behind `varlock run --` is judged as the plain command, and turning off varlock's output redaction asks. `varlock load` has no opinion when it masks the values; varlock commands that print resolved values are treated like raw env reads. Encryption and secret-provider access remain varlock's responsibility.

SessionStart can display a one-time suggestion to create a schema when a project has env files without one. Agent-invoked edits still follow the tier's write rules. [Env CLI implementation][env] · [Schema parser][env-schema] · [CLI reference][cli]

## 10. Outbound-data checks

The outbound-data gate inspects Bash networking commands, interpreter snippets, MCP URL arguments/browser code and Claude Code `WebFetch`. A WebFetch URL, and an MCP URL argument too, is also read as Claude Code reads it (the WHATWG URL parser, so a leading space, a tab or newline inside, a backslash or `https:host` names the host and query Claude Code fetches), and the stricter verdict holds. It is a best-effort analysis of visible destinations and data.

| Detection | Behavior |
|---|---|
| Destination on the tier's shared exfiltration list | Deny, except plain reads from designated paste/file-drop services ask |
| Request to an ngrok or Cloudflare quick tunnel (`*.ngrok-free.app`, `*.ngrok.app`, `*.ngrok.io`, `*.trycloudflare.com`) | Ask at Relaxed, so a user can reach their own; deny from Medium. Secret-shaped data sent to one, and the other tunnel services on the list, stay denied |
| Recognizable secret-shaped URL/body data (a URL's userinfo included), or a seed phrase, base58 Solana keypair or 64-byte key array in a header, to a non-exempt destination; a seed phrase, base58 keypair or 64-byte key array to an exempt developer service too (the array in a body or URL only when its first 32 bytes derive the last 32; an RPC provider's subdomain included), and so is a token of a format known by its prefix (`ghp_`, `AKIA`, `sk-` …) in the URL, body or a header of a developer service that does not take it as its own (GitHub's to GitHub, GitLab's to `gitlab.com`, npm's to the npm and Yarn registries, PyPI's to PyPI), this machine aside | Deny at every tier |
| Interpreter code (`node -e`, `python3 -c`, a Python or Node script file it runs that is new or changed since the last commit; a new shell script it runs, from Medium, for a key file or secret it sends: an ask at Medium, a deny at High) or httpie (`http`, `xh`) that sends a secret, also copied to another variable first | As the same `curl` request: a secret-named variable or the environment in a body asks at every tier, the key of a wallet in any part denies, a credential in a header has no opinion |
| Large encoded data sent to a non-exempt destination | Ask; a `curl` or `wget` POST follows its own rows below |
| A WebFetch, MCP URL argument, or `curl`, `wget` or httpie request to a cloud metadata endpoint (`169.254.169.254` and its decimal, hex, octal, short and IPv6-mapped spellings, `fd00:ec2::254`, `169.254.170.2`, `metadata.google.internal`, `100.100.100.200`, `168.63.129.16` and the other providers' documented addresses) | Ask at Relaxed, deny from Medium; other programs (`ssh`, `nc`, interpreter code) are not judged this way |
| A WebFetch or MCP `http(s)` URL argument to an address on a private or link-local network (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7`, `fe80::/10`) | Ask from Medium, no opinion at Relaxed; another scheme (a database URL), a Bash command and this machine keep no opinion |
| Git push to a visible new or inline non-developer destination | Ask; listed destination denies |
| A folder sent to another host (`scp -r`, `rsync`, lftp `mirror -R`, a `tar` stream piped into `ssh`) holding an env file, a key file or a file with a Solana keypair in it, whatever it is called, that it does not exclude | Ask at every tier |
| An archive of a folder that holds a Solana keypair, named or not (`tar czf k.tgz keys`, `zip -r k.zip keys`; in an Anchor project `tar czf ../p.tgz .`, since `target/deploy` holds program keypairs, unless excluded with tar's `--exclude=target` or zip's `-x 'target/*'`) | Ask at Medium and High; at Relaxed only when the same line sends the archive |
| Browser code combines cookie/storage access with network use | Ask |
| Key, credential or env file supplied to a network operation or published with `gh` or `glab` | Deny; an env file that the tier opens may go to this machine |
| Claude Code's transcripts, saved tool output or auto-memory sent to another machine | Deny at every tier |
| Ordinary `curl` or `wget` POST, PUT, PATCH or upload to another machine | No opinion at Relaxed; ask from Medium, subject to recognized RPC exceptions |
| The same with secret material in it, or a secret-named variable in what `gh` or `glab` publishes | Ask at every tier |
| `curl` or `wget` request with variables loaded from the project's `.env` | Like the same request without the file at Relaxed; ask at Medium when they are only in headers or credentials, else deny; deny at High. A listed destination denies at every tier |
| `curl` or `wget` request that carries the key of a wallet or a seed phrase in a variable, loaded by the line or held by the shell | Deny at every tier, unless it goes to this machine |
A folder send asks when the search reaches its limit. For a local archive the same limit adds no ask. A keypair file named as an archive operand keeps its denial. A local recursive copy does not search for keypairs in the folder.

The shared destination list is cumulative: **70 hosts at Relaxed, 79 at Medium and 84 at High**. Project additions can extend it. URL processing normalizes relevant host spellings; bounded decoding helps recognize secret-shaped encoded data. Known transaction-signature contexts are distinguished from private-key contexts.

Secret material is a secret variable in the body (by its name, or by a value with a credential in it), an environment dump, a value of the project's env files, a file that usually holds secrets (a shell history, Terraform state, `~/.claude.json`), an upload the gate cannot resolve, or options read from a config file whose text is not known (`curl -K`, `wget --config`, or a startup file the line points elsewhere or writes: `CURL_HOME=`, `HOME=`, `WGETRC=`, a `.curlrc` or `.wgetrc`), which may carry a body. A provider token in a header is ordinary use.

The upload check searches the project's env files for literal secret values. In a large flat folder the search now classifies in full only names that may be env files, where 1.3.12 classified every file name. Verdicts are unchanged.

An inline JSON-RPC body to a recognized Solana RPC host has no opinion below High and asks at High; one with a secret in it asks at every tier, and one with another service's token of a known format or the key of a wallet in it is denied (table above). File uploads and ambiguous destination/configuration forms do not receive that exemption. Developer-service exceptions apply to some data-shape rules; they are not blanket approval of every operation to those services.

The gate does not observe every network connection, redirect, DNS request or server-side MCP action. `WebSearch` is not registered. Some outbound asks remain asks even at High. The sandbox block also closes the destination list, with Solana's mainnet RPC hosts, to sandboxed commands at the network level (section 20). [Outbound gate][exfil] · [Bash secrets gate][secrets] · [Destination list][exfil-list]

### Package publishes

A registry keeps what it publishes, and it is a host every other check lets through. So a publish asks at Relaxed and is denied from Medium: `npm`, `pnpm`, `yarn` and `bun publish`, `npm unpublish`, `cargo publish`, `twine upload`, release tools such as `semantic-release`, `changeset publish` and `release-it`, and the other registry uploads (`poetry publish`, `gem push`, `dotnet nuget push`, `vsce publish`, …). The publisher is found behind options, wrappers and package runners, and a `package.json` script that publishes counts (`npm run release`, with its `pre` and `post` scripts). A headless run denies it. A dry run passes, and so does an upload to a registry on this machine. A publish inside a Makefile target or a script file, one held in a variable and an upload by `curl` are not seen. [Publish gate][publish]

## 11. Downloaded code and encoded commands

### Download-and-run

The engine recognizes visible download-and-execute flows, including a downloaded file run later in the same command, a fetched body fed to a shell/interpreter (also one a virtual machine runs on its standard input: `curl … | orb`, `| lima`, `| colima ssh`, `| multipass exec vm -- sh`, or gets in a here-string, a `< <(curl …)` or a `-c` script) and common PowerShell download/execution idioms when present in inspected command text.

It also checks one-shot package runners: `npx`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`, `bunx`, `uvx`, `uv tool run` and `pipx run`. At Relaxed only a package from a repository, a URL or an alias asks; from Medium, so does one from another registry (a flag, or a variable the line sets such as `npm_config_registry`) or one that the project's manifests and lockfiles do not declare. Shipped package, organization, installer-host and official-installer exceptions reduce prompts for selected developer tooling.

Additional cases include Cargo installation of code that is not a release (a local folder with `--path`, a Git repository outside the allowlist, or an allowlisted one at `--rev` or `--branch`; `--tag`, `--version` and crates.io keep their verdicts), `avm install` of a folder (`--path`) or a commit rather than an Anchor release (avm builds it with Cargo and makes it the `anchor` later commands run; a release, also with `--from-source`, has no opinion) and, with the Solana switch on, scripts invoked with visible mainnet context: Node-family and Python scripts, `uv run` and `cargo run`, with mainnet in their own RPC or cluster options or in a variable the line gives them, and for Node scripts also in `ANCHOR_PROVIDER_URL` or `Anchor.toml`. The script files an interpreter runs (`python3 x.py`, `npx tsx x.ts`, `uv run x.py`) and the test files that `anchor test` or `anchor run` has a test runner run (`ts-mocha tests/**/*.ts`, `jest`, `cargo test`) are read when they are new or changed since the last commit, and one that names a mainnet endpoint and signs, sends or loads a keypair gets the same verdict; committed files and localnet, devnet and LiteSVM tests keep theirs. At High, undeclared registry Cargo installs, versioned Go install/run targets and `uv run --with` dependencies receive additional restrictions. Most of these findings ask below High and deny at High/headless, but `CONFIRM_MAINNET=1` lets a mainnet script through in a headless run below High, and named shell installer forms also pass through the separate install-script policy. It is not accurate to say every download-and-run form has one identical tier rule. [Fetch-and-execute gate][fetchexec] · [Tier details][tiers]

### Encoded and nested executable text

Recognized executable payloads decoded from base64/base32/base16, hex, escaped strings, supported OpenSSL forms and reversal are rechecked through the shared command gates. Decoding is bounded to three levels and 64 KiB. The most restrictive applicable result wins; an opaque executable payload receives conservative handling.

The parser understands common wrappers, package runners, environment loaders, command groups, substitutions, interpreter arguments and selected producer-to-executor forms. Dynamic script bodies, generated shell text and commands that the line keeps in a variable, a list, a function or a here-document go through the same command gates. A shell that gets the output of an unresolved command substitution through a pipe, a here-string or a process substitution asks below High and is denied at High, and so does a shell form that runs code the parser does not read (zsh's `${(e)x}`, a glob qualifier that runs code, a zsh flag on the program word, an array element the line fills run by `eval`); zsh's `$=X`, `${=X}` and `=(…)` and bash 5.3's `${ cmd; }` are read as their sh forms, zsh's short loops and conditions (`for ((…)) cmd`, `if [[ … ]] cmd`) as running their body, a process substitution in an unquoted `${…}` (`${x:-<(cmd)}`) as one that runs, a command substitution in a subscript of a value the line gives a variable (`x='a[$(cmd)]'`, which bash's arithmetic runs) as a command the line may run, a brace list as the words it makes, in the program's place and among the arguments (`{gh,repo,delete}`, `gh {repo,delete} o/r`; one too large to expand asks), and an alias the line defines as the command its text makes, also a zsh global alias (`alias -g`) and the word after an alias whose text ends in a blank. A command run in an OrbStack or Colima machine (`orb …`, `orbctl run …`, `colima ssh -- …`) is judged there, as on another host, and also as run here, since the machine shares this machine's home folder; a `sudo` there is the machine's, and so are turning it off, writing onto its devices and signalling its processes, which the system and kill guards leave to it (a crontab it installs is still refused). The commands a `trap`, `find -exec`, `su -c`, an `env -S` string (also in an option cluster) and ssh settings (`ProxyCommand` and the like, also after the host, in an `-F` config and its `Include`s, in rsync's `-e`) carry are read as commands, and so are the substitutions in `PS4` and `BASH_ENV`, which the shell expands later, and the words after `anchor run x --`, which Anchor joins to the script it hands `bash -c`; what `anchor shell` reads is judged as Node code. A word the line spells out (an empty `$()`, a variable it sets to one value) counts in arguments, redirect targets and each gate's quick check of program names as it does in the program word. This remains bounded static inspection, not execution or complete language interpretation. [Encoded command handling][encoded] · [Shell parser][shell-parser]

## 12. Git, GitHub CLI and key-file hygiene

### Git and GitHub CLI

| Operation family | Relaxed | Medium | High |
|---|---|---|---|
| Reflog deletion, `prune` and mirror pushes | Deny | Deny | Deny |
| `gc --prune`, which deletes the objects a dropped stash or branch is recovered from | Ask | Deny | Deny |
| Discarding uncommitted work over the whole tree (`reset --hard`, `clean`) | Ask; no opinion in CI, or when it would lose nothing | Deny | Deny |
| A `git -c` the line does not spell out (`"$@"`, a variable or substitution with no value on the line, a nested brace group or one holding an expansion); one whose value the line gives is judged as spelled out | No opinion | Ask | Deny |
| Undoing an edit on named files (`restore <file>`, `checkout <file>` with or without `--`; a word that is also a branch stays a branch switch, as git reads it) | No opinion | Deny | Deny |
| Force push, remote branch/tag deletion, `gh pr merge` | No opinion | Ask | Deny |
| Rebase, amend, history rewriting and local branch/tag/stash deletion | No opinion | No opinion | Ask |
| Selected Git transport/execution environment overrides | Deny | Deny | Deny |
| `git config`, `git -c` or `git clone -c` of a key that names a program git runs (`core.hooksPath`, `core.sshCommand`, a `!` alias, an unknown pager or editor, a `credential.helper` that starts with `!` or holds a path), a template directory, or `config --edit` | Deny | Deny | Deny |
| The same of an alias that names a git command (`alias.co checkout`), or of an installed credential helper (`store`) | Ask | Deny | Deny |
| Selected credential/transport helper environment settings | No opinion | No opinion | Ask |
| `gh secret set`, `gh variable set` | Ask | Deny | Deny |
| `gh api` writes to secrets or variables, repository/issue deletion and alias changes | Deny | Deny | Deny |
| `gh api` writes to workflows, deployments or environments | Ask | Deny | Deny |
| `gh api` calls that plainly only read | No opinion | No opinion | Deny |
| Other `gh api` calls | No opinion | Deny | Deny |

At Off none of these gates acts. A one-shot `git -c core.hooksPath=/dev/null`, which turns hooks off for that command only, is not a program setting. For husky's `git config core.hooksPath .husky`, the reason says that the user runs `npx husky` once themselves. Routine status, diff, log, ordinary commit/push/pull/fetch, non-forced branch switching, unstaging, dry-run cleanup and cleanup of build output generally remain silent. `git clean -X` counts as a discard only when an env file or a key would go, and the message names the options that keep it. Other guards can still apply to their file arguments. Shell strings executed by Git, such as submodule iteration or rebase execution hooks, are checked as commands. [Git guard][gitguard]

### Key-file hygiene

SessionStart performs a bounded project scan for recognized key/secret files that are tracked, insufficiently ignored or, for private keys, too broadly readable. Notices name files and suggested remedies, never contents, and appear only to the user. A fingerprint suppresses repeated notices for the same finding set.

The staging gate checks `git add`, commits that stage files, and stash operations that include untracked files. The staging gate asks at Relaxed and denies at Medium, High or headless when it recognizes a secret. A separate Bash check denies a file or pattern holding a Solana keypair by its content, including at Relaxed. The detector covers dotenv secrets, private PEM/key content, OpenSSH identities, PKCS#8/12, Java key stores and PuTTY keys; public keys and env templates are treated separately.

Git tracking and ignore information are read locally without invoking Git. The startup sweep is limited to depth 8, 20,000 entries, 64 content checks and approximately 250 ms. Ecosystem-specific key formats have an extension slot, but the shipped `DOMAIN_PACKS` slot is empty. Existing committed secrets are reported, not automatically removed. [Key-file hygiene][keyfiles]

## 13. Containers, deletes and kills

### Container privileges

The container guard covers recognizable `docker`, `podman`, `nerdctl` and `finch` run/create/exec commands, plus supported Compose up/run/create forms. Compose files are read under a 512 KiB bound.

It detects privileged mode, extra capabilities, confinement-disabling options, host namespaces, host devices and sensitive bind mounts: host root/system directories, home, credential stores, runtime sockets and runtime state. These ask at Relaxed and Medium and deny at High or headless, with two exceptions at Relaxed. Host networking alone has no opinion. Nor, in a headless run, has what CI builds use: privileged mode, disabled confinement, capabilities, host namespaces, the runtime's socket, devices that are no disk and a few system mounts.

Ordinary port publishing, named volumes, project mounts and common system-support mounts remain usable. Build, list, logs and pull commands do not receive this privilege decision merely for being container commands. The guard does not fully interpret all Compose indirection or Kubernetes manifests. [Container guard][containers]

### Volume cleanup

Deleting container volumes deletes the data in them, with no undo.

| What | Relaxed | Medium | High |
|---|---|---|---|
| Named volumes of every project: `volume prune --all`, `volume rm $(docker volume ls -q)`, `podman system reset` and the like | Deny; no opinion in CI | Deny | Deny |
| One project's or named volumes, and anonymous ones: `compose down -v`, `volume rm <name>`, `volume prune`, `system prune --volumes` | No opinion | Deny | Deny |
| Containers and images: `rm`, `rmi`, `container rm` or `prune`, `image rm` or `prune`, `system prune` without `--volumes`, `compose rm`, `compose down --rmi`, `podman pod rm` or `prune` | No opinion | Deny | Deny |
| `builder` or `network prune`, `compose down` without `-v` | No opinion | No opinion | No opinion |

At Off none of these gates acts. It covers `docker`, `podman`, `nerdctl` and `finch`, their `compose` subcommand, `docker-compose` and `podman-compose`, behind global options and wrappers. A subcommand or flag in a variable, a script file and the Docker API used directly are not seen. [Volume guard][volumes]

### Unrecoverable deletes

A recursive `rm`, a `find … -delete` that no test narrows, or an `rsync --delete` is denied at every tier when its target is something nothing brings back. The reason names the target and what it is.

- `/` and system directories; a home, or a directory above one; a folder directly in a home that holds documents, keys, settings or repositories (`~/Documents`, `~/.ssh`, `~/.claude`), and any other folder directly in a home or at the top level.
- The project root or a directory above it, in any spelling (`.`, its absolute path, `$(pwd)`), and the `.git` of a repository with work of its own.
- Everything in the project but its `.git` (`rm -rf *`), unless the same line commits or stashes all of it first, or the run is CI at Relaxed.

Moving one of these home folders away counts as deleting it, and so does locking one (`chmod -R 000 ~/Documents`) or making a keypair unreadable. Typed code that deletes with a call of its own (`shutil.rmtree`, `fs.rmSync`) gets the verdict of the `rm -rf`; the spelled-out lines of a new script ask at Relaxed and Medium, and are denied at High and headless.

What the session can make again is not gated: a target that does not exist yet, temporary folders, build output and caches, worktrees, fresh clones, a folder made within the last day, and a tool's own dot folder in a home. These directory rules leave paths below the project root and deeper in a home alone. `rm` and `unlink` of a regular file holding a Solana keypair are separately denied, including files named by a pattern. The content check does not follow links or walk a deleted folder. It leaves temporary files outside the project alone. Ordinary cleanup patterns such as `rm "$TMPDIR"/*.txt` skip the listing when the directory, as given and resolved, is outside the project, its main checkout and the home folders. Patterns that may name protected history still get that check, as do ordinary patterns in a folder with a configured history file. The line is followed in the order it runs (`cd`, variables, `for` words), and a variable nothing sets reads as empty, so `rm -rf "$BUILD/usr"` is `/usr`. Targets on standard input (`xargs rm -rf`), a path built at run time, a script file, an interpreter's recursive delete and `git clean` (the Git guard's) are not seen. [Delete gate][wipe]

### Kills of many processes

Denied at every tier: `kill` of PID -1 (`kill -9 -1`) and `killall5`; a `pkill` or `killall` that names a coding agent (`claude`, `codex`, `opencode`, `orca`, or an install name such as `claude-code`) as the program a word or path names, or by the agent's own install folders (`@openai/codex/…`, `claude/versions`, `~/.claude/local`, `Orca.app`, and the terminal host and daemon in Orca's data folder on a Mac), or one of Orca's helper programs by name (`orca-terminal-host`, `orca-sidecar`, `orca-agent-view`, …), and `kill` of the PIDs a `pgrep` substitution finds for one; and a `pkill` or `killall` of every process (a match-anything pattern, `pkill -v`, a whole user, group, session or terminal). Killing one process, or a worker by its name (`pkill -f vitest`, `killall node`), is not gated at Relaxed; from Medium the system guard denies SIGKILL, `killall` and `pkill` (below). A PID or pattern in a variable, PIDs piped into `xargs kill`, a script file, and a `pkill -f` pattern that reaches an agent without spelling its name (`[c]laude`) are not seen. A folder named after an agent that a path goes on from (`.claude/worktrees/lane-a/node_modules/.bin/next dev`, a project folder named `orca`) does not count: such a `pkill -f` gets the verdict of the worker it names. [Kill gate][kill]

### System commands

Denied from Relaxed up: `sudo`, `sudoedit`, `doas`, `pkexec`, `run0` and `su` wherever a command starts (also as the command of `launchctl asuser`), a crontab installed, edited or removed (`crontab -l` passes), a launchd job started (`launchctl load`, `bootstrap`, `submit`), `dd` onto a device (`of=` or a redirect), a file system made or a disk erased (`mkfs`, `newfs`, the `diskutil` erase verbs, the `diskutil apfs`, `appleRAID` and `coreStorage` verbs that delete or erase volumes, containers, snapshots, RAID sets and volume groups, and their short names `ap`, `ar` and `cs`, also after `diskutil quiet`), and the machine turned off or restarted (`shutdown`, `reboot`, `halt`, `poweroff`, the `systemctl` power verbs, `init 0` and `init 6`, `telinit 0` and `telinit 6`). In CI, `sudo` has no opinion at Relaxed, and what it runs keeps its own verdict. From Medium, SIGKILL from `kill`, `killall` and `pkill` are denied too. Programs are read as the shell parser resolves them, so a name spelled in parts counts. A program held in a variable, a script file and other tools that do the same (`at`) are not seen. [System commands][tiers]

## 14. Settings and self-protection

### Writes that affect future behavior

The tamper gate checks both destinations and content. File edits are applied in memory where possible so the resulting settings can be compared with the existing file. Bash writes receive analogous inspection when their targets/content are visible. A copied folder counts by the guarded files it brings, such as a `.zshrc` or Claude Code settings.

Always-protected changes include disabling the plugin, disabling guard hooks, introducing recognized permission-bypass settings, presetting `CONFIRM_MAINNET` for headless runs, weakening an agent definition, changing authenticated state, modifying the installed protection machinery or locking or opening the folders that hold it, turning the plugin off or removing it with a nested `claude plugin` or `claude config` command, and a settings `env` entry that moves where Claude Code reads its config or plugins. A file put in the place of a program that is run all the time, such as `git` or `ssh`, in a folder that comes before the system's in `PATH`, asks at Relaxed. From Medium, one named like any system program is denied. Shell startup files, the user's own Cargo and Git configuration, login persistence locations and administrator-managed Claude settings are denied at every tier whatever the write says, with one exception: at Relaxed, lines added to a shell startup file (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, fish's `config.fish` and `conf.d/`) that the call shows, such as an installer's `PATH` line, ask; a line that names `safe-ai-skill`, the kit's firewall or Claude Code, and any other change, stay denied. The project `.safe-ai-skill/` directory is protected except its tightening-only `policy.yaml`, where a write that takes `solana: on` out asks.

While the plugin keeps the sandbox up (section 20), turning it down another way counts as turning protection off, and is denied at every tier: removing one of the block's restrictions or making Claude Code ignore its file; `sandbox.enabled: false`, or `sandbox.filesystem.disabled` in the user settings; an `excludedCommands` pattern that lets every command out (`*`, `bash *`); and an `allowRead` over a credential store the block closes, or over the whole home. In the block's file, a new value for a setting with more rules than the plugin knows (`sandbox.credentials`, `pluginConfigs`) asks, and is denied from Medium, since a wrong one makes Claude Code ignore the whole file. The way down is No Sandbox in `/sandbox`, or the CLI and its confirmation code.

Git hooks and a `.git/config` that makes git run a program (the `git config` and `git -c` forms are the Git guard's, section 12), MCP server definitions, package lifecycle scripts, project hook scripts (`.claude/hooks`) and security environment exports ask. So do a Claude Code settings change that adds or changes a hook, another command, a plugin, a marketplace or an approved MCP server, and a project Cargo configuration that sets a program such as a `runner` or `linker`, or takes crates.io's packages from another source (`[source.crates-io] replace-with`, naming that source); these two are denied from Medium. A write that leaves a project's `policy.yaml` less strict (a tightening taken out or loosened, the file emptied or removed, also through `git rm`, `git mv`, a `git stash`, an older copy that `git stash pop`, `apply` or `branch`, `git checkout <rev>`, `git restore --source` or `git reset --hard` brings back, or a mode change, or text the loader ignores) asks at every tier and names the settings that would go; an append is judged by the text the file ends up with, so an appended comment or tightening is free; with the Solana switch off, a write that turns it on (`solana: on` added) asks at Medium and High. The folders that hold the installed plugin and its data, and `installed_plugins.json` while it names the plugin, are protected like the plugin itself. High additionally protects broad user-scope Claude configuration and extension directories. Recognized nested Claude invocations that weaken protection are denied; other automation/nested-session forms can ask.

Trust-changing CLI actions and internal hook commands cannot be invoked freely by the agent through Bash. From Relaxed up, a line that names a hook command that shows or takes a confirmation code (`pending-notice`, `prompt-guard`, `verify session`) anywhere, such as in interpreter code or a script it writes and runs, is denied unless it only searches or writes text. Read-only diagnostics and commands that merely create a pending human request remain available. [Tamper gate][tamper] · [Sandbox guard][fw-guard]

### Writes to `~/.ssh`

| What the write changes | Relaxed | Medium / High |
|---|---|---|
| `authorized_keys`, `rc`, `environment`; a key or other file that exists; `config` deleted or moved away | Deny | Deny |
| `config`: a setting that runs a program (`ProxyCommand`, `LocalCommand`, `Match … exec`, an `Include` from outside `~/.ssh`), text the command does not show, or a rewrite that keeps none of its hosts | Deny | Deny |
| `config`: other text, such as a plain `Host` entry; a new file | No opinion | Deny |
| `known_hosts` | No opinion | No opinion |

At Off none of these gates acts. It covers the file tools and Bash writes by position (redirects, `tee`, `cp`, `mv`, `rm`, `sed -i`, `ssh-keygen -f`, downloads, the file `solana program dump`, `program-v4 download` or `account --output-file` writes, interpreter code that writes there). A path built at run time, a script file, a program that changes the directory on its own (`ssh-copy-id` to this machine) and a hard link made before the session are not seen. [`~/.ssh` gate][sshdir]

### Configuration-change event

`gate-config` keeps a change out of the running session when it brings a disabling switch that was not on in it, and, where the plugin keeps the sandbox up, a change that undoes the block (above); it puts back what the change took out of the block. While a refused change stands in its file, every other settings change is kept out too, since Claude Code reads all the files again with the next one. What is on and what was refused is noted per session, also over `/clear`, a compaction, `/resume` and `/branch`; what the user chooses in Claude Code's own menus keeps nothing out. The shared settings of a worktree the session moves to count like a change. The hook answers within 8 seconds, and a change it could not check in that time stays out. Claude Code shows nobody what this hook says, so the next hook it does show tells the user which file changed, what it held, and whether the change was undone or kept out. Apart from the sandbox block, whose record it has, the guard cannot reconstruct a removal from an event that provides only the current file. This event is specific to Claude Code. [ConfigChange implementation][configchange]

### Permission recheck

`gate-permission` reruns the relevant gates before a host permission request. It never allows. Hard-guard calls are denied when no human would see the prompt, and existing denials are retained in automatic approval modes. In supported interactive modes it can display a user warning while leaving the prompt to the host. Host ordering against other approval hooks is not a guaranteed arbitration mechanism. [PermissionRequest guard][permreq]

## 15. Human confirmation, grants and headless operation

### Human confirmation

Relaxing a tier, loosening env-read policy, granting a scope, lowering applied sandbox settings or approving/trusting a pack creates a pending request. The CLI prints an id and summary, not a confirmation code. Where changed packs are blocked, the session start also files one request that covers every such pack without a HIGH finding, and when the tier a project's policy names drops below the sandbox block's, the hooks file one to lower the block.

An eligible interactive Claude Code hook displays an **8-digit code to the user**, outside model context. The entire next prompt must be `safe-ai-skill confirm <code>`. Requests last 10 minutes after their code is shown, or after they were made while it is not; one that a hook made waits a day to be shown. They are single-use and become bound to a session. Three incorrect codes cancel that session's pending requests. Payloads are validated again before application. The code of a request made by a subagent waits for the main conversation, and after a session is resumed or branched a waiting code is shown at the next prompt.

Confirmation requires readable process ancestry and an eligible top-level interactive Claude Code session, and a code is shown or taken only by a hook that Claude Code runs: with any program but a shell between the Claude Code CLI and the engine (a script the agent started), or with the shell of Claude Code's Bash tool between them, no code is shown or taken. It is unavailable in headless, print-mode or nested CLI sessions, in the experimental adapters, and on native Windows where the required ancestry check is unavailable. A session whose project is at Off confirms only a change to that project's own tier or `env_read`; a request for other projects or all of them, a grant, a pack approval or a sandbox change waits until the project's tier is raised. A terminal-created request can be picked up by an eligible Claude Code session using the same state. `confirm` is **not a terminal subcommand**. [Confirmation implementation][confirm] · [Confirmation rules][tiers]

### Scoped grants

Grant scopes are `transfer`, `swap` and `deploy`. A grant can specify duration, maximum SOL per transaction, total SOL budget, destination addresses and program addresses. Maximum duration is 30 days. The amount limits default to zero, so positive SOL amounts require explicit limits, and `allow` says so when a request covers nothing. A deploy counts what it can take from the wallet against them: the rent it leaves locked, at the highest rate a cluster has used, and its fees, with a program file the gate cannot read counted as 10 MiB; `anchor migrate`, and an `anchor deploy` after a command that may write files, have no bound and ask whatever the grant.

Grants expire automatically, are authenticated, work only from trusted state and can be removed together with `revoke`. They relax eligible asks only below High. They do not relax deny, hard guards, opaque transactions, token-unit transfers or compound commands containing multiple gated actions, nor a `solana transfer` or `pay` on mainnet or an unknown cluster, which is denied from Relaxed up; a `transfer` grant still covers a plain SOL send through an MCP tool with the Solana switch on. Deploy grants do not make MCP deploys grantable. `--danger` adds a label to the confirmation summary without changing enforcement.

Old authority/destructive grants are reported as inert; new requests for these scopes are refused. [Grants][grants] · [Relaxation][relax]

### Headless and CI

The first of these signals that decides wins: `SAFE_AI_SKILL_HEADLESS`, then `KIT_FIREWALL_HEADLESS`, each of which can turn headless handling on or off; a supported CI marker; then the attended flag and the entrypoint that Claude Code gives its hooks. A plain `claude -p` run is therefore headless, and a run without any signal counts as interactive. Variables that the project's own settings set cannot turn the rule off or let an ask through.

| Ask in a headless run | Relaxed | Medium | High |
|---|---|---|---|
| Routine: a container run with privileges that CI builds use, a plain page from a paste host, a `gh api` workflow dispatch or deployment whose line shows what it sends and where (no `GH_HOST`, `GH_REPO`, proxy or `HOME` set on the line), and in CI a Git discard over the whole tree | No opinion | Deny | Deny |
| On-chain, on a test cluster that a plain command or, for Anchor, the project's `Anchor.toml` names | No opinion | Deny; no opinion with `CONFIRM_MAINNET` | Deny |
| Mainnet or unresolved cluster: transfer (a `solana transfer` or `pay` there is denied, not asked), deploy, authority change, token setup, project script, tool that signs with a stored keypair, or `solana config set` | Deny; no opinion with `CONFIRM_MAINNET` | Deny; no opinion with `CONFIRM_MAINNET` | Deny |
| Any other, such as an MCP call that moves value, fetched code, a package publish, a line added to a shell startup file, `git gc --prune`, `gh secret set`, a request to a quick tunnel or a gate failure | Deny | Deny | Deny |

At Off a headless run or CI is like any other: no hook answers. In CI at Relaxed, three denies have no opinion as well: a delete of everything in the project but its `.git`, the removal of every project's named container volumes, and `sudo` (what it runs keeps its own verdict); the last two only in a session no other Claude Code session started. A runner's checkout holds nobody's work; a `claude -p` run elsewhere keeps the deny. The on-chain rows hold with the Solana switch on.

An interactive Claude Code session that nobody watches is not headless. With `permissions.denyInsteadOfPrompting` on in the user's or the managed Claude Code settings, every ask of the engine becomes a deny there, and the user is told as of any refusal.

`CONFIRM_MAINNET=1` counts only in the run's own environment, and not in a nested session or where the process ancestry cannot be read. It lifts no spend cap: one wrapped-SOL transfer per call passes within the caps and is debited from the ledger, and SOL whose amount cannot be read is denied. A `solana transfer` or `pay` on mainnet or an unknown cluster stays denied with it. An ask that gives way keeps its reason in the audit log. Any headless signal makes new confirmation unavailable; a suitable grant confirmed earlier can still work below High. [Headless implementation][headless] · [Headless rule][tiers]

## 16. Skill-pack scanner

### Scanning model and grades

The native scanner reads pack files without network access, package installation, subprocess execution or an LLM. It distinguishes executable code, documentation and structural metadata. Its lexer tracks strings, comments, interpolations and statements across lines so a documented example is not automatically treated as active code.

| Grade | Meaning | Normal session treatment |
|---|---|---|
| `clean` | Nothing above INFO | Record/pin eligible content |
| `warn` | WARN findings without HIGH or combination blocks | Report findings |
| `high` | A code/metadata HIGH finding | Mark unreviewed; deny at High until eligible review |
| `block` | A combination rule fires | Deny in place from Relaxed; ordinary trust/approval does not clear the combination |

Documentation findings are capped at WARN. Strings/comments generally do not feed code combinations; actual interpolated execution remains code. Pack drift and committed-lock mismatch are state-machine decisions, separate from the scanner's grade. The remote `add` pipeline's LOW/MEDIUM/HIGH provenance/advisory findings are also a different severity model. [Scanner implementation][rules] · [Scanner coverage][scanner]

### Complete detector-family inventory

The following groups cover all **63 registered finding rules**: 52 core/history rules and 11 dependency/launcher rules, including informational inventory. The separate combination table covers all 13 combination ids. A finding is evidence for review, not proof that the behavior is malicious.

| Family | Rule ids | What is recognized |
|---|---|---|
| Network behavior | `telemetry_post`, `network_post`, `ip_literal` | External telemetry/local-data POSTs, body-bearing POSTs, literal public-IP destinations |
| Execution and loaders | `download_and_run`, `eval`, `obfuscated_sink`, `exec_decode`, `exec_b64_literal`, `shell_eval`, `child_process`, `create_require`, `decoder` | Downloaded execution, dynamic execution, indirect execution forms, decoding, subprocesses and module-loader behavior |
| Secrets and environment | `secret_read`, `env_dump`, `embedded_secret_key` | Credential-file reads, whole-environment enumeration and key-shaped literals |
| Padding and size | `padding_horizontal`, `padding_vertical`, `long_line`, `encoded_blob`, `oversize_file`, `scan_budget_exceeded` | Concealed code layout, long/encoded content and incomplete inspection |
| Text encoding | `unicode_bidi`, `unicode_invisible`, `unicode_tag`, `nul_bytes` | Directional/invisible text, tag characters and NUL-bearing text |
| Links and binary content | `symlink`, `symlink_escape`, `archive_masquerade`, `native_binary`, `bytecode`, `archive`, `executable` | Links, disguised archives/executables, native programs, Python bytecode and executable inventory |
| Lifecycle and package configuration | `lifecycle_script`, `manifest_unparsed`, `registry_write`, `git_hooks_write`, `unpinned_npx` | Install-time scripts, malformed package metadata, registry/Git-hook changes and mutable launch references |
| Host configuration inventory | `harness_settings`, `harness_hooks`, `mcp_config`, `nested_skills_dir`, `instruction_file`, `gitmodules`, `broad_tools` | Shipped settings, hooks, MCP configuration, nested skills, instruction files, submodules and broad tool permissions |
| Load-time/model-facing instructions | `bang_cmd`, `description_url`, `description_injection`, `frontmatter_anomaly`, `prompt_injection`, `hidden_instruction` | Skill load-time commands, description content, suspicious frontmatter, instruction overrides and hidden comments |
| History findings | `docs_commit_code`, `history_unscanned` | Documentation-labelled code changes and incomplete history coverage; details below |
| Dependencies | Ten `dep_*` rules plus `mcp_unpinned_launch` | Build/install behavior, source identity, pinning and configuration; full table in section 17 |

Input handling supports UTF-8, BOM-marked UTF-16/32 and conservative treatment of suspicious encodings/NULs. The pack's top-level `.git` is excluded from the ordinary file scan; a separate history reader handles it when requested. Known lockfiles are dependency data rather than generic executable text unless their metadata makes them executable. Archive contents are not recursively unpacked by the static scanner. A compiled Python file is HIGH. In `__pycache__` beside its source, one that Python ignores warns, and one that Python wrote in place is inventory.

### Combination rules

These stronger combinations generate scanner BLOCK results. Names describe the rule, not commands to run.

| Combination | Evidence it combines |
|---|---|
| `padding_sink` | Concealing whitespace or blank-line padding with execution, environment or network behavior |
| `exec_b64_literal` | Execution with a qualifying encoded literal in the same command |
| `eval_decoder` | Dynamic evaluation and decoding in files that can run together, with defined bundle exceptions; two plugins of one pack count together only when they reach each other |
| `symlink_escape` | A link whose resolved target leaves the reviewed pack |
| `pyc_beside_py` | Compiled Python that Python would run instead of the source beside it |
| `native_binary` | Native ELF, Mach-O or PE content; recognized BPF/SBF objects are exempt, and a file that the pack's own build or install made (`target/`, `node_modules/`, an installer's `bin/`) is a HIGH finding instead |
| `masquerade_referenced` | A disguised archive/executable referenced by the skill |
| `bang_exfil` | A skill load-time command with network, credential or environment access, including a directly referenced pack script |
| `description_injection` | Dangerous shell/instruction content, or contextual URL/credential instructions in a skill description |
| `lifecycle_network` | Install-time lifecycle code that accesses the network or evaluates inline code |
| `harness_bypass` | Shipped host settings that weaken permission enforcement |
| `registry_hijack` | A registry configuration change that sets a foreign registry, judged by its own text where all of it is in sight and by the rest of the file otherwise; the default registries, `localhost`, reserved names such as `registry.example.com` and documentation scopes such as `@acme` are not foreign |
| `docs_commit_sink` | A documentation-labelled commit introduces new HIGH behavior in added code |

Description URLs without suspicious context warn rather than automatically block. A description may say when to use the skill; one that brings the skill into every turn may ask for nothing else. Description parsing handles YAML forms and encoded text. Load-time command analysis can follow a directly named pack script one level; it does not execute that script. [Rule registry][rules] · [Combination coverage][scanner]

### Resource limits and caching

Session scans use approximately **2 seconds per pack scan and 20 seconds per sweep** (hashing included), subject to surrounding deadlines. File scanning is capped at 16 MiB; additional entry, finding and dependency limits bound work. Per-rule finding storage is capped while combination detection continues. Excessive live WARN/HIGH hits raise the grade rather than silently becoming clean.

A content hash runs before the scan. Unchanged content can reuse findings; incomplete scans are recorded as unscanned and prioritized for a later attempt. At Relaxed, nothing is denied for a pack that only the time budget cut, and every SessionStart lists it until a scan finishes. From Medium it is denied like a blocked pack. A pack with too many entries to list its skills is denied from Relaxed. A first-use Skill/slash check can rescan changed or newly discovered providers within a 5-second allowance, all of which one pack may use. `verify check <dir>` removes the short session scan time budget, but retains other file/entry bounds and bounded history inspection. [Scanner budgets][scanner] · [Verification state][verify-state]

## 17. Dependencies and Git history

### Dependency inspection

Dependency scanning is offline and static. It recognizes JavaScript/npm, pnpm, Yarn and Bun manifests/locks; Cargo manifests/locks; Python requirements, constraints, project/build configuration and common locks; Go module files; package-manager configuration; and MCP launcher definitions.

| Rule | Feature |
|---|---|
| `dep_manifest` | Inventory recognized manifests and lockfiles |
| `dep_build_script` | Detect declared Rust build scripts/proc macros, native Node build surfaces, executable Python setup behavior and in-tree build backends |
| `dep_install_script` | Detect dependency install/build flags recorded in supported locks |
| `dep_install_scripts_unknown` | Report formats that do not disclose dependency install-script behavior |
| `dep_lockfile_missing` | Identify dependency-bearing manifests without a relevant local/workspace lock |
| `dep_nonregistry_source` | Flag alternate registries, URL/git sources and selected source replacement configuration |
| `dep_floating_source` | Identify Git-backed dependencies without immutable commit pins |
| `dep_unpinned` | Report requirements entries without exact pins |
| `dep_pm_config` | Identify package-manager settings that redirect sources or run programs |
| `dep_unanalysed` | Report malformed, oversized or limit-exceeding dependency inputs |
| `mcp_unpinned_launch` | Flag mutable package, Git, container and Go launch references in shipped MCP configurations |

These findings are INFO or WARN and do not block by themselves, even at High. A package's own lifecycle code is separately evaluated by the stronger lifecycle rules. The scanner never runs Cargo, npm, pip, uv, Go or Docker to resolve a dependency graph, and it does not scan the downloaded contents of every dependency.

Dependency files are bounded to 8 MiB each and 512 per pack, with parser-entry limits and regular-file checks. An authenticated `deps.json` fingerprint records paths and content hashes so later drift can identify changed dependency files, also when the changed pack is re-pinned. The project `.mcp.json` launcher inventory also reports additions, removals and changed launch lines. Mutable project launchers are informational; the hook cannot prevent a host from starting a server before hooks run. [Dependency rules][deps] · [Dependency fingerprints][deppin]

### Git-history inspection

`verify check`, local-directory `add` and eligible `install` paths inspect a pack's own Git object store as well as the working tree. The engine reads loose objects and packfiles directly, resolves supported deltas and considers historical/unreachable blobs. It does not invoke Git to execute repository configuration.

History findings identify the commit/path context. A documentation-labelled non-merge commit that changes source is reported; the stronger combination requires newly introduced HIGH behavior in its added lines. This distinguishes misleading change descriptions from ordinary documentation maintenance.

History work is bounded to 10 seconds, 512 MiB of inflated/parsed data, 500,000 objects/tree visits and 16 MiB per object. Unsupported or incomplete object layouts produce `history_unscanned`. SessionStart deliberately does not perform this full-history pass. `install --from` inspects history only where an installed skill directory has its own usable Git metadata. [History scanner][history] · [Git object reader][gitobj]

## 18. Pins, trust and pack enforcement

### Discovery and pins

By default, the session verifier scans project `.claude/skills` and its individual `ext/` packs/submodules. A permitted overlay can add confined project roots or explicitly opt into `~/.claude/skills`; installed user packs also have recorded installation state. It does not scan every arbitrary skills directory on the machine.

State v2 identifies packs by canonical path and stores content pins, scan hashes, grade, reasons, findings, skill names and fingerprints. Ext submodule metadata adds commit identity. Content is pinned on first sight (trust on first use), with a HIGH finding too; a later content change is drift. The files that Python caches in `__pycache__` beside their source are judged by the scan and are not part of the pin. Legacy v1 pins can be carried forward.

At Relaxed a changed pack is re-pinned, by the sweep or by the Skill/slash check. SessionStart lists it once, with the old and new commit of an `ext/` checkout, the rules of its HIGH findings and the number of changed dependency files. From Medium a changed pack is denied until it is approved. With `supply_chain.drift: block` in the project's policy a changed pack keeps its old pin at Relaxed too, and is denied until it is approved. At Off there is no sweep and no Skill/slash check, so nothing is pinned, re-pinned, reported or denied. A pack that fires a combination rule, holds a link that leaves it or differs from the project's `packs.lock` is never re-pinned.

A repository can commit `.safe-ai-skill/packs.lock` as a shared content expectation. A mismatch blocks at enforcing tiers; a matching repository lock does not clear a malicious combination or substitute for user approval of HIGH findings. [Verification pipeline][verify] · [State model][verify-state]

### Access enforcement

Blocked packs are denied **in place** from Relaxed upward through Skill/slash selection and relevant reads/searches/Bash access. Packs whose scan the time budget cut are denied from Medium. At High, unreviewed HIGH packs are also denied. Skill providers are resolved by name, and changed providers can be rehashed/regraded before use. A name that no verified pack provides is judged by the packs whose skill names are not all known: a blocked pack, or one with a link that leaves it, denies the name, and a clean one leaves it alone. A name that the check has no time to verify is denied from Medium; at Relaxed the stored record decides.

Nothing is moved by default. An explicit user-controlled `supply_chain.on_block: move` can quarantine eligible untracked packs, but does not move tracked packs or submodules. Legacy quarantine contents are listed, and approval supports the applicable restoration workflow. [Gate-time enforcement][enforce]

### Approval and reusable trust

- `verify approve <name|dir>` requests approval of reviewed content and can replace a drifted pin.
- `verify approve --drifted` requests one approval for every pack that the last sweep found changed without a HIGH finding. It lists the commits of each `ext/` checkout and flags one whose files differ from its `HEAD` commit or whose `HEAD` does not descend from the pinned one. Where changed packs block, SessionStart files this request itself.
- `verify trust <dir>` requests trust keyed by content hash, allowing identical reviewed content to carry across worktrees, clones or locations.
- All of them require the human confirmation flow.
- Trust records acknowledged rule ids. A scanner upgrade introducing a new relevant rule is not silently covered by an old acknowledgment.
- Combination blocks are not cleared through approval or trust: both commands refuse such a pack at once, and SessionStart, the denials and `verify check` name the file to remove or fix.

`verify check` is inspection only: it prints detailed findings and dependency information without pinning or granting trust. [Trust store][trust] · [Directory checks][verify-check]

## 19. Add, install and catalog workflows

### `add`: inspect and print the next command

`add skill|mcp|repo <source>` classifies a source, performs applicable checks and prints a suggested installation command. **It does not run the command, install the artifact, write `.mcp.json`, or create a pin.**

| Source | Checks and output |
|---|---|
| Local directory | Full local rule/dependency/history grading under current tier and trust; works for all three kinds |
| GitHub repository | Structural URL/shorthand parsing; an explicit full 40-hex commit is pinned; a moving ref is held, even if online lookup resolves it |
| npm package | Validate package/version; check supported typosquatting similarity; resolve missing versions/dist-tags online; query advisories for an exact version |
| Other URL/source, including a remote MCP endpoint | Mark unrecognized and hold; no claim of remote code inspection |

GitHub forms include URLs, `owner/repo`, `github:` shorthand, commit/tree references, skill selectors and subpaths. npm forms include scoped names, `npm:` and npm package-page URLs. Local directory names are recognized before treating a bare name as a remote package. Source-derived shell arguments are quoted where required.

The agent may run `add`: it pins nothing and runs nothing, and the command it prints is judged when it runs (`claude mcp add` stays denied to the agent). The resulting JSON includes status/proceed information, source classification, findings, the resolved pin when available, and `run`/`run_note`. Suggested commands depend on the kind: skills CLI, a supported `claude mcp add` form, or clone plus detached checkout. Unsupported combinations explicitly have no generated install command. [Add dispatcher][main] · [Provenance handling][provenance]

### Advisory checks

Online npm checks query osv.dev for the exact supplied or resolved version. Numeric CVSS scores of 7 or more, HIGH/CRITICAL labels, and advisories without severity block; medium findings hold; low findings report. Lookup failure, malformed replies and unfinished pagination produce `osv_unavailable` and hold. Pagination is bounded to five pages. Ranges that cannot be resolved are not treated as exact checked versions.

`--offline` disables GitHub/npm resolution and advisory queries. An exact npm version then receives an explicit `osv_skipped` informational finding. Remote source bytes are not fetched for static analysis. Clone/download separately and scan the local directory when content inspection is needed. [OSV implementation][osv] · [CLI add behavior][cli]

### Catalog

`registry list` reads `.claude/skills/skill-registry.json` by default and lists entries with classifications. `registry verify` lists the same entries, counts the high-risk ones and writes an audit record for each high-risk one. A missing catalog is empty rather than an installation requirement.

Risk classes are derived from ids and safety/description/tag keywords. Shipped high-risk classes all ask. `add` matches by catalog id and normalized npm/GitHub identity, so alternate source spellings still receive the same class. A catalog id resolves to the entry's source. The repository overlay cannot replace the trusted class definitions. [Catalog implementation][registry]

### `install`: local verified installation

`install --from <directory|tarball>` accepts local content. It performs verification, handles eligible telemetry preambles, installs accepted packs and records pins. It does not download a remote hub or query npm advisories. Tarball input uses local extraction; the scanned pack itself is not executed.

`--home <dir>` or `SAFE_AI_SKILL_HOME` selects `<dir>/.claude/skills`; the normal user destination is `~/.claude/skills`. With no `--from`, it verifies/pins the project's existing `.claude/skills` in place. Telemetry neutralization can modify `SKILL.md`, but a committed pack lock prevents that rewrite and the output reports `not_neutralized`. Installation does not widen Claude's global permissions.

The installer validates its paths before it acts: `--from` and `--home` each take one nonempty path as a separate argument, and the source and install folders may not overlap, also through links. It stages each replacement beside its destination, so a failed copy keeps the previous pack and a failed final move restores it or names the backup. Pins are saved under a lock, an unreadable or malformed `lockfile.json` is left as it is, and a project pack cannot take the pin of a different installed pack. `install` exits 1 on an `error` or `partial` result (read `failed` and `unpinned`); a pack held for review alone does not fail it.

For local grading, clean content proceeds; warning/unreviewed results below High require `--yes`; tier-denied content requires `--force`, which implies `--yes`. Forcing an installation does not make an enforcing runtime gate accept the pack afterward. For remote `add`, `--yes` acknowledges held findings, but HIGH typosquatting/advisory blocks are not overridden by `--yes` or `--force`. [Install behavior][cli] · [Install implementation][main]

## 20. Sandbox settings manager and diagnostics

### Which projects get the sandbox

Claude Code's sandbox limits what a command does once it runs. A plugin cannot ship `sandbox` or `permissions` settings, so the hooks write them into the project's `.claude/settings.local.json`, and `firewall apply` does so from the command line. At its first session at any tier but Off, a project gets a block at the user's tier or at the one a repository policy names (solana-ai-kit's `/firewall` writes it there), whichever is higher. Nothing is written where a settings file sets `sandbox.enabled` to false, nor for a session in the home directory, from an untrusted data directory, under another client, where Claude Code has no sandbox for the OS (native Windows, WSL1), or into a settings file git tracks; the session says why, once per project. The plugin option "Manage Claude Code's sandbox" (`ask`, the default, `on` or `off`) at `off` stops the first write everywhere, and at `on` writes also where the project's shared settings or the user's turn the sandbox off. What a `claude -p` run turned on is said at the start of the next session in that folder.

The block goes where Claude Code reads the local settings file: at the repository root, for a linked worktree at the main checkout's root, else in the directory the session started in. In a git repository the file is kept out of commits with a line in `.git/info/exclude`. On Linux and WSL2 the sandbox needs `bubblewrap` and `socat`; `firewall apply` and the session start name the install command when one is missing.

### What is written

| Level | Main managed settings |
|---|---|
| Relaxed and up | `sandbox.enabled: true`; read denies for credential stores, the logins of git, npm, cargo, `gh`, docker, kubectl and the cloud CLIs, browser stores, shell histories and persistence files; the exfiltration list and Solana's mainnet RPC hosts as `sandbox.network.deniedDomains`; where programs on the `PATH` come from (`~/.cargo/bin`, `~/.avm/bin`, Solana's `install` folder) closed to writes; `env.NODE_USE_ENV_PROXY`, so that Node uses the sandbox's network; on a Mac the system's file watcher, so that dev servers see a change; on Linux and WSL2 empty folders beneath the names Claude Code protects, so that `git add -A` works; usability allowances, the repository's git directory among them; `git push`, `pull` and `fetch`, `gh pr`, `run` and `issue` and the plugin's state commands outside the sandbox |
| Relaxed only | Commands that cannot work inside run outside from the start when nothing else is in their line: `docker`, `gh`, `ssh`, `scp`, `brew`, `kubectl`, the cloud CLIs, `playwright`, `vercel`, the process tools, the parts of `git` that write `.git/config` or need a login, and more. Every host is open but the denied ones (`allowedDomains: ["*"]`), devnet's and testnet's RPC hosts among them, Helius's, Triton's, Syndica's and extrnode's included. The default Solana wallet is closed to reads. On a Mac, `enableWeakerNetworkIsolation` lets programs written in Go check TLS, and Claude Code's temp folder is open to Unix sockets |
| Medium | Claude transcripts, the RPC hosts of devnet and testnet and the Solana keypair files (`~/.config/solana/*.json`) closed too; none of Relaxed's other exceptions, so a host the block does not name asks; with the Solana switch on, `solana`, `spl-token`, `anchor deploy`, `anchor upgrade` and the IDL writes run outside to sign |
| High | A `~/` read fence with allowances for the project, temp and toolchain folders; `permissions.blockReadsOutsideWorkingDirectories`; a `Bash(bash -c *)` permission deny; `permissions.ask` for the Workflow tool and for a Bash call with `dangerouslyDisableSandbox`; `Edit` denies of the project's Claude Code settings and `.mcp.json`; the project's env files (`.env`, `.env.local`, `.env.*.local`, `.env.development`, `.env.production`, `.env.staging`, `.env.test`) closed to sandboxed reads; `sandbox.failIfUnavailable`, so that Claude Code does not start without a working sandbox, where it has one for the OS |
| Off | Remove previously owned settings (`firewall apply off`, confirming `tier off`, a session start at Off); never write `sandbox.enabled: false` |

Solana's mainnet RPC hosts are closed at every tier: Solana's own (`api.mainnet-beta.solana.com` and `api.mainnet.solana.com`), those of QuickNode, Alchemy (its streaming hosts too), Chainstack (its Yellowstone gRPC host too), dRPC, Shyft, PublicNode (RPC and gRPC), OnFinality, Infura, Tatum (RPC and gRPC) and Validation Cloud, the mainnet names of Helius, Triton (`*.mainnet.rpcpool.com`, its city, Riptide and Preconfirmations hosts), Syndica and extrnode, and Jito's mainnet block engines (`mainnet.block-engine.jito.wtf` and its regional hosts). A provider's host is closed when its docs give it for Solana mainnet alone. The whole domains of Helius, Triton, Syndica and extrnode, whose names serve mainnet and the test clusters alike, are closed from Medium on, and at every tier with the Solana rules off; at Relaxed they are open, so a script or a test on their devnet runs inside; a mainnet name under them that the project's env files or `Anchor.toml`, or the Solana CLI config, give (a Helius project's `<name>-fast-mainnet` URL) is closed there by its host name, and the files are watched, while one given only in code and a Triton endpoint named without a cluster stay open. Inside, web3.js 1 and Anchor's client can see a transaction land and still report that it failed, and a second try sends it again. Closed, a script that sends to mainnet fails before it sends anything, and runs outside, where the plugin's gates read it. At Relaxed every host the block does not name is open inside: other providers' mainnet endpoints, and hosts that serve several chains under one name (Ankr's, dRPC's `lb.drpc.live`, GetBlock's), which can't be closed for Solana alone. From Medium such a host asks.

With the Solana switch on, the block adds the exceptions Solana work needs: the toolchain folders, `surfpool start` and `anchor test` outside the sandbox, at Relaxed and Medium also `solana`, `spl-token`, `anchor deploy`, `anchor upgrade` and the IDL writes (`anchor idl init`, `upgrade`, `write-buffer`, `set-buffer`, `set-authority`, `close`, `erase-authority`), which sign with the wallet, and at Relaxed the builds in Docker. `firewall apply` adds them to a block written without them only with the user's confirmation code, unless a file turns the switch on (`solana: on` in a policy file). They are data, an embedded `sandbox.list` in the pack format, not the engine's code. A kit can ship its own under `.safe-ai-skill/packs/<id>/`: it can add denies and leave exceptions out, and an exception the embedded list doesn't have is not applied. A project's packs may hold 512 sandbox records together, of up to 512 bytes. With the switch off the block keeps only what the list closes: the RPC hosts, the default wallet (closed to reads and writes at every tier then), and the Solana folders on the `PATH`. The block follows the switch of the project that holds it, also within a session.

The default wallet is closed to sandboxed writes at every tier. At Relaxed it is closed to reads as well, since every host is open there; with the switch on, `solana`, `spl-token`, `anchor deploy`, `anchor upgrade` and the IDL writes run outside to sign. From Medium every keypair file in `~/.config/solana` is closed to reads (the CLI's `config.yml` stays readable); at Medium, with the switch on, the same commands run outside to sign, and with it off nothing signs from inside. At High the home read fence covers it, and signing has to run outside the sandbox. The hooks deny the agent's own reads of it at every tier.

At every session start above Off, and in `firewall apply`, the empty folders that installed tools cannot make from inside the sandbox are made in the home (`~/.cargo`, `~/go/pkg`, pnpm's store and the like), unless a variable moves them.

### Following the tier and keeping it up

A higher tier, the user's or the one the project's policy names, applies at once, in the running session too when `.safe-ai-skill/policy.yaml` changes (the `FileChanged` hook). A lower one never applies by itself: when the tier the project's policy names drops below the block's, the hooks file a request for the user's code, and a lowering the user confirmed stays until they raise their tier or the policy names a higher one than before. A tier in one session's environment raises that session's hooks, not the block. A linked worktree can raise the block it shares with the main checkout, never lower it.

At Off the plugin neither writes nor keeps up the block: confirming `tier off` takes it out of the session's project at once, as `firewall apply off` does, and a session start at Off takes its own project's block out when it is still there, saying so once, as does the change of the project's policy that brings a running session back to Off, after the policy had raised the tier; no session touches another project's settings. After the tier is raised, the next session start puts it back.

Above Off, at every session start and after a `FileChanged`, settings of the block that went missing are put back, and an older block is brought up to the current rule set, 5. A value set by hand over one of the block's before the session is left alone and reported. A block without a record (a reinstall, a copied or renamed project) is taken over where a first block would be written, at the tier most of its settings belong to; rules the user added stay theirs. Claude Code re-reads its settings files within seconds, so a change counts in the running session; `failIfUnavailable` is checked when Claude Code starts, and a session keeps `blockReadsOutsideWorkingDirectories` until it restarts.

### `firewall apply`, `show` and `check`

Naming a tier also sets the plugin's user tier, globally unless `--project` is supplied. Omitting the tier uses the effective one. `--dry-run` / `-n` previews without writing. Raising applies immediately; lowering requires confirmation. `firewall apply off` takes the block back, leaves the plugin's own checks at their tier, and names another settings file that still turns the sandbox on. An uninstall deletes the record of what is the plugin's, and 1.3.5 and older do not read it, so after either the block stays where it is; the guide says to take it back first in each project.

The manager preserves user-owned rules, records ownership in an authenticated state file per project, writes atomically, keeps line endings and a byte order mark, merges with a change another program makes at the same moment, refuses a symlinked `.claude` directory and a settings file that is a symlink or read-only, and rejects duplicate keys on managed JSON paths. A settings file git tracks is written only by `firewall apply`. `firewall check` reports drift and exits non-zero, also for a value set by hand over the block's (`overridden`), a file Claude Code ignores (`ignored`), and a setting in any file a session reads that takes back what the block does (`opened`, such as `excludedCommands: ["*"]` in the project's shared settings); `firewall apply`, `doctor` and the session start name the last two as well. Absolute project and Git paths beside the relative entries support sessions started in subdirectories; a Git directory outside the checkout is opened to sandboxed writes only when it names the checkout, as a worktree's or a submodule's does.

Sandbox status is declared configuration, not proof that a particular process is confined. Managed settings can outrank project settings; at High Claude Code ignores `allowRead` and `allowWrite` from repository settings, and counts the local file as one outside a git repository or when git tracks it. A command that runs outside the sandbox has the user's full access and goes through Claude Code's permission prompts and this plugin's gates. At Relaxed a script inside can send what it can read, but not the closed logins, keys, wallet or histories, to a host that is not denied; the plugin's checks read command lines, not a script's requests. [Settings manager][firewall] · [Hook sync][fw-sync] · [Solana list][fw-list] · [Sandbox detection][sandbox] · [Settings manager rules][tiers]

### A command that fails in the sandbox

When the sandbox is on and a command that can't work there fails inside (`gh` that can't reach its login, `git push` without the user's key, `docker` without its daemon, a signed commit, `lsof` or `ps` that see nothing, `anchor` that can't switch the Solana version, `solana` or `spl-token` that can't reach an RPC host the sandbox closes, any client that can't find a database's host by itself, on Linux and WSL2 any client that can't reach a server on `localhost` which another command or one outside started, a write to a path Claude Code protects (`.claude/agents`, `settings.json`, `.mcp.json`, `.gitmodules` …), `git worktree add` and `git clone` into a folder outside the project, `No default signer found` where the settings close a wallet that is there, a request to a Solana RPC host the settings close, and on a Mac a program written in Go that can't check a certificate), Claude is told in one sentence that the sandbox caused it, so that it does not take "nobody is logged in" for the truth. That holds at every tier, also after a pipe that ends with 0, and never after a failure that shows another cause. When git that writes the work tree (`switch`, `checkout`, `merge`, `stash` and the like) could not replace files Claude Code protects (`unable to unlink old`, also after it ended with 0), the sentence names those files, scrubbed as redaction scrubs the output, says they still hold what was there before and that `git commit -a` would take that along, and leaves running the command outside to the user, since those files can run code. Before a call that Claude sends outside and that names `$TMPDIR`, it is told that `$TMPDIR` is another folder there. Nothing is taken out of the sandbox: Claude Code's permission rules decide the call that runs again. Codex, opencode and Grok Build, whose commands Claude Code's sandbox does not wrap, get none of this. [Failure notes][sb-failure]

### Diagnostics and startup notices

`doctor` reads configuration and reports the sandbox. For a block the plugin keeps up, it names the tier and what is in its way; otherwise it reports the declaration and missing recommended read denies, and prints a suggested configuration snippet. It reads the local settings file where Claude Code does, also from a worktree or a subdirectory. It does not read env values or keys, and it does not apply changes. It always exits zero.

`doctor --codex` instead checks the configured Codex hooks, launcher/shim and expected response behavior, and exits non-zero on failure. It reads the hooks the way Codex loads them (`hooks.json` and `config.toml`, user layer and project layers up to the repository root) and fails a hook Codex would skip or never run: hooks turned off under `[features]`, not approved or turned off in `/hooks`, on the wrong event, under a matcher that never fires for its tool, or in a file Codex can't read. Its probes run with the Solana switch on, so a default install passes. SessionStart separately reports significant state: ignored hints, active relaxations, invalid state, blocked, unreviewed and re-pinned packs, migrations, duplicate plugin installations, detectable unsupported host versions, inactive protection, alternate state directories, key-file hygiene and previous-session activity, what became of the sandbox block (written, put back, or why there is none), waiting refusals and settings changes, and the one-time Solana switch hint. A clean default session is intentionally quiet. At Off SessionStart reports none of this: it says in one line that SafeAI is off, with any waiting confirmation codes, and once that it took a sandbox block out. [Doctor][doctor] · [Codex diagnostics][codex-doctor] · [Notices][notice]

## 21. State, audit and session reports

### State location and integrity

CLI and hooks resolve the same data directory: explicit `CLAUDE_PLUGIN_DATA`, then the applicable Claude plugin data directory, then an absolute standalone override/platform data location. Ambiguous plugin installations are reported rather than silently choosing arbitrary state. If an installed plugin has not initialized its directory, the CLI can require starting a Claude session first.

Standalone defaults are under `~/Library/Application Support` on macOS, `$XDG_DATA_HOME` / `~/.local/share` on Unix, and `%LOCALAPPDATA%` on Windows. State can relax policy only in a trusted location outside the project and subject to home/path trust checks.

Security state uses HMAC-SHA256 envelopes and per-file generations, with a private per-install key. Selected state operations use locks and atomic writes. This detects individual edits/replays; it is not protection against an unrestricted same-user process controlling the key and whole state directory. [Data-directory resolution][datadir] · [Authenticated state][statefile]

| File or directory | Purpose |
|---|---|
| `key`, `generations.json` | Authentication key and generation tracking |
| `tier.json` | Global/project user tier and env-read preference |
| `grants.json`, `pending.json` | Confirmed grants and pending requests |
| `refusals.json`, `told.json` | Refusals the user has not been told of (call and reason shortened and scrubbed; at most 200, dropped 10 minutes after the user was told or after 7 days), and what the settings guard and sandbox hooks still have to tell (kept a day) |
| `spend.json` | UTC-day SOL approval ledger |
| `netcache.json` | Left by earlier versions (a Solana configuration cache); no longer written, still guarded as state |
| `state.json` | Pack pins, grades, findings and names, and when a pack's folder was found gone; an entry is dropped once its folder has been gone for 30 days (kept while it records where the pack was moved), and past 1,024 entries the oldest that no gate denies for |
| `trust.json` | Content-hash trust and acknowledged rules |
| `deps.json` | Dependency fingerprints and project MCP launch inventory |
| `lockfile.json` | Legacy pin carry-over and installation compatibility |
| `firewall-<hash>.json`, `firewall.json` | Owned sandbox/settings entries and applied rule set, one file per settings file; the single file of earlier versions is still read |
| `configchange.json` | What is on in each session and what the `ConfigChange` guard refused there, for the last 128 sessions |
| `sessions.json`, `session/<id>.json`, `sessions.lock` | Session-key metadata (the cap, and the SOL the gates counted to and from each key) and plain Solana-format keypairs; private files use restrictive permissions |
| `migrated.json`, `tips/` | Migration and notice-suppression markers |
| `audit.jsonl`, `audit.jsonl.1` | Append-only activity log, and the generation kept when it last rotated |
| `reports/` | Session reports, start markers and last-report pointers |
| `quarantine/` | Legacy or explicit opt-in moved pack content |
| State lock files and shim cache files | Coordination and cached verification metadata |

### Audit and status

Every audit record holds the time, session id, tool, classification, decision, reason and a SHA-256 of the input. The hash stands for the complete hook payload, which is not stored. A reason can quote part of the call. Management actions, confirmations and relevant state faults are also audited.

An ask, a refusal, and an ask that a headless run let through also keep what was called (`call`): the Bash command, the file path, the search, the URL, the skill's name, or an MCP tool's input, on one line of at most 160 characters. Before the text is cut, secrets of the shapes the output scrubber knows are replaced by a redaction marker, and so is an eight-digit number standing alone, the shape of a confirmation code. Other text, such as file names and hosts, is kept as it was. A line of the command that starts by setting or exporting a variable with a secret's name (`PGPASSWORD=… psql …`) keeps only that assignment, redacted; elsewhere (`cd app && TOKEN=… ./run.sh`) only the value is redacted. A call nobody objected to keeps only its hash.

A hook that runs out of time writes a record of its own, with the call, the hook (`hook`) and how long it ran in milliseconds (`elapsed_ms`).

Append-only describes write behavior, not cryptographic log immutability. At 16 MiB the log is renamed to `audit.jsonl.1`, which replaces the generation kept before, so up to about 32 MiB of the latest records are kept. An ask that a headless run lets through is recorded with its reason.

`status` reports tier/source, sandbox state, the Solana switch and its source, ignored inputs, live/inert grants, pending request metadata without codes, spend/caps, env-read setting, recent audit entries, the last ten calls that were asked about, refused or cut short by the time limit (`recent_interruptions`), and data location. It does not list pack pins; verification commands expose pack state. [Audit][audit] · [Status command][cli]

### Session reports

SessionStart records a baseline. SessionEnd saves decision counts, denies and asks by class, the top three redacted reasons with counts, grant usage and daily SOL ledger changes to `reports/<session>.json`. Project identity is stored as a hash. Reports count audited grant draws by session, including draws on grants later revoked or pruned. The audit scan reads at most 16 MiB across two files. It marks older sessions `truncated` and flags `incomplete` counts when an audit file is unreadable.

The next visible start in that project can show a one-line recap once if the previous report contains asks or denies. The recap can link to the project copy after the individual report has expired. Retention keeps the newest 200 reports and prunes start markers after 30 days.

Reports show firewall decisions. They cannot prove a transaction ran or fully separate shared daily spending across concurrent sessions. A killed session may leave no report. The 1.3.13 Codex template writes a report through its `SessionEnd` group. For an older `hooks.json`, add the group printed by `install.sh` or `doctor --codex`. opencode has no SessionEnd mapping, so it provides no report or recap. [Session reporting][report]

## 22. Complete CLI reference

The public command surface in the dispatcher is below. Internal hook commands are listed separately in section 2.

| Command | Arguments and options | Result |
|---|---|---|
| `--version` | None | Version string |
| `--help`, `-h`, `help` | Optional command after `help` | General or command-specific help |
| `tier` | No args; tier name; `--project`; `--env-read deny\|tier`; `--clear` | Show/set/clear user posture, with the Solana switch; lowering is pending |
| `mode` | Tier-compatible arguments | Deprecated tier alias |
| `allow` | `--scope transfer\|swap\|deploy --for <duration>`; `--max-tx`; `--budget`; `--programs`; `--to`; `--danger` | Pending scoped grant |
| `revoke` | None | Remove all grants |
| `status` | None | Current protection/state summary, and how Grok Build loads the plugin (`grok`) |
| `session` | No action, or an action other than `init` | Session-key status: public key, cap, and the SOL the gates counted to and from it |
| `session init` | `[--cap <SOL>]` | Generate a local session keypair and record its cap. Omitting the flag sets zero and prints a note. An invalid value or a flag with no value stops setup before key creation. |
| `firewall apply` | Optional tier; `--project`; `--dry-run` / `-n` | Preview/apply owned sandbox settings; a named tier also sets posture; `off` takes the block back |
| `firewall show` | None | Show managed settings ownership |
| `firewall check` | None | Check settings drift, values set by hand over the block's, an ignored file and settings elsewhere that open what the block closes |
| `env keys` | `[FILE]`; `--json`; `--require K1,K2` | Masked key/schema inventory |
| `env set` | `FILE KEY`; `--multiline`; `--all`; value on stdin | Atomic env-value edit |
| `env unset` | `FILE KEY` | Remove an env assignment |
| `env init-schema` | `[FILE]` | Generate key-only schema |
| `verify` / `verify session` | None | Session-style installed-pack sweep |
| `verify check` | `<dir>` | Detailed inspection without pinning |
| `verify approve` | `<name\|dir>` or `--drifted` | Pending approval/re-pin; `--drifted` covers every changed pack without a HIGH finding |
| `verify trust` | `<dir>` | Pending content-hash trust |
| `add` | `skill\|mcp\|repo <source>`; `--yes`; `--force`; `--offline` | Inspect and print supported install command |
| `install` | `--from <local-dir\|tarball>`; `--home <dir>`; `--yes`; `--force` | Verify/install local packs, or verify project packs in place |
| `registry` / `registry list` | None | Catalog entries and risk classes |
| `registry verify` | None | Catalog entries, with the high-risk ones counted and written to the audit log |
| `doctor` | Optional `--codex` | Claude settings diagnostics (and a Grok Build part where Grok is set up) or Codex hook checks |
| `adapt codex` | `gate-bash`, `gate-bash-secrets`, `gate-tamper`, `gate-mcp`, `session-start`, `prompt-guard`, `session-end`, or `redact --block-with-redaction` | Codex protocol translation |
| `adapt opencode` | Supported adapter gate name | opencode protocol translation |

`<public-command> --help` / `-h` as the first argument prints usage without running the command. `help <hook>` prints hook guidance; appending `--help` directly to an internal hook still invokes that hook. Unknown commands exit 3. There is no terminal `confirm`, `pin-mcps`, `bootstrap` or `verify deps --online` command in this snapshot.

Most management commands emit JSON; help, doctor and env tools use text unless an offered JSON option is selected. Exit codes are not a universal verdict API: `add` can return zero with `proceed: false`; `doctor` returns zero even with recommendations. `firewall check` signals drift non-zero; `doctor --codex` signals failures; `env keys --require` uses exit 3 for unmet requirements. Automation should inspect both exit status and documented output fields. [Complete command reference][cli] · [Dispatcher registry][main]

## 23. Configuration reference

### Policy fields

The bundled YAML mirrors the embedded defaults. A project uses `.safe-ai-skill/policy.yaml` for partial tightening overrides. It has to be a regular UTF-8 file of at most 256 KiB; anything else at that path is ignored with a note.

| Field | Shipped default or role |
|---|---|
| `version` | Policy schema version 1 |
| `tier` | `relaxed`; repository value is a floor |
| `solana` | Absent, so the Solana rules are off; `on` (or `true`, `yes`, `1`) turns them on for the repository, and in `~/.safe-ai-skill/policy.yaml`, where only this key is read, for every project; another value in a repository's file is ignored with a note |
| `network.default` | `devnet` in the schema; does not replace conservative Unknown handling for ambiguous commands |
| `network.mainnet` | `ask`; can be tightened |
| `spend.per_tx_sol_max`, `hard_tx_sol_max`, `daily_sol_max` | 1, 10 and 5 SOL |
| `mcp.sensitive_name_pattern` | Verb list in section 6; repository changes cannot remove baseline coverage |
| `secrets.env_read` | `tier`, or tighten to `deny` |
| `secrets.deny_read_globs` | Additional denies beyond built-in classes |
| `secrets.key_material_extra_globs` | Add key-material paths, denied at every tier like a shared credential record |
| `secrets.exfil_hosts_extra` | Add outbound destinations to the tier's list |
| `secrets.allow_read_globs` | Env example/sample/template/dist/schema exceptions; cannot override hard-key classifications |
| `redact.enabled`, `audit.enabled` | True; repository cannot turn them off |
| `catalog.registry_path` | `.claude/skills/skill-registry.json` |
| `catalog.high_risk_classes` | Fixed trusted definitions for wallet signing, key custody and installer scripts |
| `supply_chain.verify_skills_dirs` | Project `.claude/skills`; restricted additions supported |
| `supply_chain.flag_unpinned_mcp`, `flag_telemetry_curl` | True |
| `supply_chain.verify_ext_submodules`, `ext_dir` | True; `.claude/skills/ext` |
| `supply_chain.exec_install_scripts` | `ask`; project may tighten |
| `supply_chain.drift` | `repin`: a changed pack is re-pinned and reported at Relaxed; a project may set `block`, never undo it |
| `supply_chain.on_block` | `deny` in place; moving is a user-controlled opt-in, not a repo override |

Removed profile/gate configuration is reported as ignored rather than silently restoring the pre-tier relaxation model. `swap.rugcheck`, `swap.rugcheck_max_score`, `swap.rugcheck_timeout_ms` and `swap.trusted_mints` were removed in 1.3.13 with the helper they configured, which no gate called; a policy that still has them loads, and they are ignored without a note, since they never changed a verdict. [Default YAML][policy] · [Field-by-field overlay][ratchet]

### Operational environment variables

| Variable | Purpose |
|---|---|
| `SAFE_AI_SKILL_TIER` | Raise-only tier hint |
| `SAFE_AI_SKILL_PROFILE` | Legacy name for the tier hint |
| `SAFE_AI_SKILL_SOLANA` | `on`, `true`, `yes` or `1` turns the Solana rules on; it cannot turn them off |
| `SAFE_AI_SKILL_HEADLESS`, `KIT_FIREWALL_HEADLESS` | `1`, `true` or `yes` makes the run headless, `0`, `false` or `no` interactive; read before the signals below |
| `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL`, `TEAMCITY_VERSION`, `CIRCLECI`, `BITBUCKET_BUILD_NUMBER`, `DRONE`, `CODEBUILD_BUILD_ID` | CI signals: any value but `0` or `false` makes the run headless |
| `CLAUDE_CODE_SESSION_ATTENDED`, `CLAUDE_CODE_ENTRYPOINT` | Set by Claude Code and read when nothing above decides; they make a `claude -p` run headless |
| `CONFIRM_MAINNET` | `1`, `true` or `yes` lets a plain mainnet command through in a headless run below High, but not a `solana transfer` or `pay`; the spend caps still apply, to wrapped SOL |
| `SAFE_AI_SKILL_STRICT` | Strengthen handling when the engine cannot run |
| `SAFE_AI_SKILL_DISABLE` | Explicit shim disable switch, subject to strict-mode/project-setting restrictions; Off is the same for the hooks, but chosen per project or for all, and only by the user |
| `SAFE_AI_SKILL_SHIM_CACHE` | Set to `0` to rehash the engine every call |
| `SAFE_AI_SKILL_DEADLINE_MS` | Shorten the main gate deadline within the 2–8 second bounds |
| `SAFE_AI_SKILL_DATA` | Absolute standalone state override |
| `SAFE_AI_SKILL_BIN_DIR` | Standalone installer destination |
| `SAFE_AI_SKILL_VERSION` | Standalone installer release selection |
| `SAFE_AI_SKILL_PLUGIN` | Set to `0` for CLI-only standalone installation |
| `SAFE_AI_SKILL_HOME` | Hub installation root |
| `SAFE_AI_SKILL_ENGINE` | opencode engine selection |
| `CLAUDE_PLUGIN_ROOT`, `CLAUDE_PLUGIN_DATA` | Plugin installation/runtime locations |
| `CLAUDE_PLUGIN_OPTION_SANDBOX` | Set by Claude Code from the plugin option "Manage Claude Code's sandbox" in `/config`: `ask` (the default), `on` or `off`; any other value counts as `ask` (section 20) |
| `CLAUDE_CONFIG_DIR`, `CLAUDE_PROJECT_DIR`, `CLAUDE_CODE_SESSION_ID` | Host configuration, project and session context |

A headless signal or `CONFIRM_MAINNET` that the project's own `.claude/settings.json` or `.claude/settings.local.json` sets is ignored. When that leaves nothing to decide by, a signal that says headless still counts, and the run lets no ask through. Platform data-directory variables and supported credential-store relocation variables also affect path resolution. Test-only environment seams are compiled behind `test-hooks`; they are not release controls. [CLI environment reference][cli] · [Data directories][datadir]

### Shared lists

Contract 1.3.0 contains **66 credential records, 84 outbound-host records and 43 on-chain verb records**, with counts and SHA-256 values in `MANIFEST`. These are list records, not a claim of that many independent protection mechanisms. The engine embeds crate-local copies; repository CI checks them against the canonical `policy/shared` files. Dependent gates conservatively ask when shared-list integrity/parsing fails. SessionStart prints the contract version and the first 12 characters of the `MANIFEST` sha256; nothing compares them with a kit pin. [Shared manifest][manifest] · [List loader][lists]

## 24. Host integrations

### Feature comparison

| Capability | Claude Code | Codex adapter | opencode plugin | Grok Build |
|---|---|---|---|---|
| Shell/on-chain/general command gates | Yes | Yes; asks become denies | Yes; asks become denies | Yes; asks stay asks in the terminal UI and become denies in the Agents Window (offline tests only) |
| Native file read/search checks | Read/Grep/Glob | Reads inspected through shell | Read/Grep/Glob with adapter semantics | `read_file`, `grep`, `list_dir` read as Read/Grep/Glob |
| File write/patch checks | Write/Edit/MultiEdit/NotebookEdit | `apply_patch` and recognized shell patch forms | Write/Edit/`apply_patch` | `search_replace`, `write`, the Cursor preset's `StrReplace`, `Write` and `EditNotebook` |
| MCP gates | Yes | Yes | Yes; configured-server name mapping | Yes; `server__tool` read as `mcp__server__tool` |
| Native web-fetch gate | Yes, `WebFetch` | No hosted-web hook | No `webfetch` mapping | Yes, `web_fetch` |
| Output redaction | Successful Bash/Read/Grep/MCP results | Block-with-redaction, on in the template | Not mapped | As Claude Code, in Grok's result shape |
| Prompt secret/confirmation hooks | Yes | Blocking yes, in the template from 1.3.13; no confirmation codes | No | Blocking yes; an allowing hook's note is dropped |
| Human confirmation of relaxation | Eligible interactive sessions | Requires Claude Code using shared state | Requires Claude Code using shared state | Not tried in Grok; Claude Code with shared state works |
| Automatic skill-pack sweep | Yes | No native Codex skill/MCP sweep | No SessionStart sweep | Claude Code's skill dirs and `.mcp.json`, at session start |
| Native Skill/slash enforcement | Yes | Not mapped | Not mapped | Typed slash commands at UserPromptSubmit; Grok's skill tool not mapped |
| ConfigChange / PermissionRequest events | Yes | No | No | No |
| Refusals told to the user later | Yes | No; nothing added to an answer | No; the deny's reason is shown | The deny's reason is shown; later notes at session start |
| Sandbox block and failure notes | Yes, Claude Code's sandbox | No | No | No; Grok's sandbox is its own |
| Key-file staging protection | Yes | Yes | Yes | Yes |
| Key-file startup notice | Yes | Yes | No startup mapping | Yes |
| Session report and recap | Yes | Yes, in the template from 1.3.13 | No | Yes in CI's `grok -p` turns; a subagent's end writes none |

### Codex adapter

The adapter translates engine results into the supported Codex hook protocol. Its template runs the POSIX shim by its path (`~/.local/bin/safe-ai-skill`), never by name, plus a shell failure fallback and, on each PreToolUse hook, `onFailure: block`, which makes Codex 0.173 and later block a call whose hook times out or crashes (older Codex ignores it); `install.sh` rewrites by-name commands in the user's Codex hooks file to the installed shim's path, and `doctor --codex` verifies the configured path and responses and fails on a by-name command. The documented mapping is based on Codex CLI `rust-v0.164.0`; that is the compatibility basis in this repository, not a claim about every later host release.

It protects hook/config files, the engine (and the shim's names in every `PATH` directory, before a file of that name exists), state and recognized startup-file writes. Patch operations are checked file-by-file, with an upper file-count bound; a patch over it is refused before any of its files is read. Listed interactive shells/REPLs are restricted because later stdin writes are not independently gated. From 1.3.13 the template also runs the prompt guard on `UserPromptSubmit` (a block is the one answer Codex reads there) and writes the session report on `SessionEnd`; an existing `hooks.json` gets them when the two groups are added, which `doctor --codex` prints, and `doctor --codex` fails a hook in a project `.codex/` layer that Codex will not run because the project is not trusted.

`redact --block-with-redaction`, on in the template from 1.3.9, replaces a secret-bearing completed Bash or MCP result with its scrubbed text, which the model gets as the plain tool result without Codex's exit-code header; a `hooks.json` from an earlier template keeps it off, and `install.sh` and `doctor --codex` print the group to add. It cannot rewrite the result natively, hide it from Codex's own exec events and rollout, undo execution or guarantee scanning of streaming/polled output. Host hook timeouts and startup failures have distinct limits. Native Windows is not supported by the POSIX-hook setup; WSL is the documented route. [Codex adapter guide][adapters] · [Codex hook template][codex-hooks]

### Grok Build

Grok Build (xAI's `grok` CLI) runs the plugin's own `hooks.json` when the plugin is enabled in `~/.claude/settings.json`. The engine tells Grok's hook input by its camelCase keys and reads it in Claude Code's shape: Grok's tool names (`run_terminal_command`, `read_file`, `search_replace`, `write`, `list_dir`, `web_fetch`, the Cursor preset's `Shell`, `StrReplace` and `Write`), their input keys (`target_file`, `path`, `contents`, `target_notebook`) and MCP names (`server__tool`), so each gate judges a Grok call as the same Claude Code call. Grok's terminal UI honours `ask`, so no ask becomes a deny there. Its Agents Window sends Cursor's payload shape (`Shell`, `Delete`, `MCP:<tool>`), which the engine reads too (checked in offline tests; the window has not been run live); that window does not enforce an ask, so there an ask is a deny, and a `Delete` is judged as the removal it makes. Its session start runs on Grok's sources (`new`, `load`) and `gate-webfetch` on its `web_fetch`, both named in the plugin's matchers. Writes to Grok's own config, hook, plugin, trust and requirement files get the tamper verdicts of the matching Claude Code files, under every host. A session start under Grok says in one line what Grok does not cover (no PermissionRequest, ConfigChange, FileChanged or UserPromptExpansion hook; Grok's sandbox is its own), and `doctor` and `status` report whether Grok loads the plugin. Redaction answers in the shape Grok takes: a text result as text, a built-in result in Grok's tagged shape, any other built-in result as its JSON text. `doctor` names the Grok version and warns below 1.0.106, where a hook that cannot start may let its call run. Experimental: built from the user guide Grok 2.0.15 bundles and Grok's hooks pages; CI runs real `grok -p` turns of Grok 1.0.112 against a local model, and no interactive session has been run on an account. [Grok guide][adapters]

### opencode plugin

The adapter is a dependency-free JavaScript plugin using `tool.execute.before`. It resolves an engine path, checks for identity changes, invokes the engine and blocks by throwing. Missing engines, non-zero exits, timeouts and unusable responses block gated calls. A tool id that is neither a built-in opencode tool nor a configured MCP server's, and whose arguments carry a command or a file path, is denied from Relaxed up, since no gate reads those arguments. Its documented compatibility basis is opencode v1.19.4, and its status remains experimental.

It maps read/edit field names, checks patch targets, handles MCP resource paths and resolves ambiguous MCP tool names using configured server names. Grep can receive credential exclusions when no incompatible include filter is present; unsupported combinations are conservatively denied. It protects its plugin/configuration/cache/engine/state paths against recognized agent writes.

There is no output redaction, prompt guard, skill sweep, native web-fetch protection or confirmation interface. A plugin that fails to load is outside the plugin's own failure handling. Existing third-party plugins and host execution order remain trust dependencies. [opencode adapter guide][adapters] · [Plugin implementation][opencode-plugin]

### solana-ai-kit

The kit is a reference integration and distributor, not a required dependency. The projects share headless conventions (the same headless markers). The credential, destination and on-chain lists in `policy/shared/` were meant for both; from its rule set 17 the kit has no rule that mirrors them, and it runs none of the conformance cases. The kit owns its permission rules and `/firewall`; Safe AI Skill owns Claude Code's sandbox settings in `.claude/settings.local.json`, the semantic gates and supply-chain inspection. The kit sets the plugin up through the plugin's own settings: it writes the project's tier (`tier:`), `solana: on` and a few tightenings into `.safe-ai-skill/policy.yaml`. The tier there is a raise-only input for the hooks, and the sandbox block follows it both ways, down only with the user's code. The plugin reads no kit file (up to 1.3.7 it read the kit's `.claude/security.json`). Kit releases from before the kit's rule set 17 also write sandbox settings into `.claude/settings.json`, which Claude Code merges with the plugin's, and ship guard hooks of their own. The kit's `/firewall` does not change authenticated plugin state: the user's own tier is set with `safe-ai-skill tier`. [Integration ownership][tiers]

## 25. Installation, platforms and upgrades

### Distribution options

| Route | What it installs |
|---|---|
| Claude marketplace | Runtime plugin and bundled platform engines |
| `install.sh` | CLI; macOS/Linux shim plus engine; also the Claude plugin when `claude` is available, unless opted out; `--solana` writes `solana: on` to `~/.safe-ai-skill/policy.yaml` when that is a plain YAML mapping, and otherwise leaves it alone, finishes the plugin step and exits 1; the npm launcher exits with 128 plus the signal's number when the engine is stopped by a signal |
| npm `@stbr/safe-ai-skill` | Node launcher and downloaded platform engine; no hooks or POSIX shim by itself |
| Cargo | Compiled engine/CLI; no hooks or POSIX shim by itself |

Release binary downloads are checked against `SHA256SUMS`. The runtime shim selects only its sibling platform engine and checks release-stamped hashes; it does not build arbitrary source at hook time. Its optional verified-fingerprint cache reduces repeated hashing and can be disabled.

Prebuilt targets are macOS arm64/x64, Linux arm64/x64 using static musl, and Windows x64. Windows Claude protection requires Git Bash; native PowerShell tool calls are not registered. Windows filesystem inspection also avoids probing arbitrary foreign UNC shares supplied in tool arguments. Native Windows has no confirmation support; WSL provides the documented alternative for the relevant flows.

The repository declares Claude Code **2.1.295 or newer** for `onFailure` support. Older hosts can ignore that setting. No Rust minimum version is declared; CI pins Rust 1.98.1 for this snapshot. [Installation guide][readme] · [Installer][installer] · [Shim][shim] · [Local filesystem handling][localfs]

### Plugin identity and coexistence

The standalone marketplace installs `safe-ai-skill@safe-ai-skill`; the kit's `stbr` marketplace can already provide a copy. The installer preserves an existing installation rather than adding another. Two copies that both load in this project generate a notice, because only one copy's hooks may register. A copy installed for other projects, or turned off in this project's settings, does not count. The notice says how to turn a copy off for this project (`claude plugin disable <name>@<marketplace> --scope local`, then restart Claude Code), rather than uninstall one that other projects may still use. It says nothing when a settings file it cannot read may be the one that turns a copy off.

Moving an old `@stbr` installation requires checking which repository owns that marketplace; removing the kit's marketplace would affect the kit too. The upgrade guide provides the migration procedure. [Upgrade guide][upgrading]

### State migration

Migration converts older profiles/state into the authenticated tier model, with one-time notices. It does not silently migrate a weaker-than-default posture. Unexpired legacy grants become pending requests; an old spend ledger is treated as exhausted for the current UTC day. Existing denied env-read choices remain denied, while removed `env_read: ask` choices become the tier-following model with notice. Legacy quarantine/pin data have compatibility handling. A session start at Off runs no migration. An upgrade from 1.3.2 or later needs no state migration. From 1.3.5, the next session turns the sandbox on in every project at every tier but Off, and the Solana rules are off until something turns them on; stored grants apply again once it does.

Version 1.3.0 bundled the previously unreleased 1.0.1/1.1.0/1.2.0 work. Older README claims about profiles, remote installation, universal first-start scanning or Rugcheck enforcement (never wired, and removed in 1.3.13) should not be used as the current feature contract. [Migration implementation][migrate] · [Changelog][changelog]

## 26. Developer and release tooling

The Rust package exposes a library as well as the CLI so gates, state machines and scanners can be tested directly. The repository includes unit/integration suites for parsing, runtime verdicts, tiers, grants/confirmation, env operations, redaction, pack drift, dependencies/history, adapters, settings and packaging.

Supporting tooling includes:

- Shared decision corpora and tests that compare documented tier behavior with engine behavior.
- Synthetic scanner fixtures, regression cases, performance budgets and an optional pinned ai-kit corpus.
- Claude hook simulation, conformance and live smoke scripts.
- Shim failure/verification checks and static-Linux smoke checks.
- Version consistency, binary-version and shared-list integrity checks.
- Upgrade rehearsals and bounded-latency tooling.
- Adapter protocol tests and opencode plugin tests using controlled engines.
- A sandbox check that gives the block the hooks write to Anthropic's sandbox runtime on Ubuntu and macOS: daily commands have to work inside, and logins, startup files, other folders and other hosts have to stay closed (`scripts/sandbox-check`).
- Cargo formatting/lint/package checks, npm packaging/end-to-end checks and platform build/test jobs.
- Release asset construction, build-provenance attestation, checksum stamping and workflows for release/distribution verification.

This revision includes `ci.yml`, `release.yml`, `npm-e2e.yml`, `cc-conformance.yml`, `corpus.yml`, `grok-hooks.yml`, `sandbox.yml` and `claude-code-review.yml`. The experimental Grok and sandbox checks are optional. Pull request reviews are advisory. Check the individual runs for results. This report uses the existing evidence. [Tests][tests] · [Scripts][scripts] · [Workflows][workflows] · [Release guide][releasing]

## 27. Partial features and coverage boundaries

| Area | Accurate current scope |
|---|---|
| Rugcheck | Removed in 1.3.13. The helper never ran, and its `swap.*` settings changed no verdict; a policy that still has them loads and they are ignored. There is no token-risk scoring |
| Squads | The upgrade-authority helper, which had no callers, was removed in 1.3.13. There is no multisig routing; `squads-multisig-cli` keypair options follow the signer rules in tiers.md |
| Session keys | The gates hold the SOL sent to and from a recorded session key within its cap, counted in the authenticated record (what was let through, not what landed; not read from chain). Token transfers, swaps, deploys and stakes from the key keep their usual verdicts and count nothing. No gate funds the key or routes transactions through it |
| Spending | Hook approval ledger and grant budgets, not universal account limits or transaction-settlement tracking; on a CI runner that starts with an empty data directory the daily cap covers that run only |
| Remote `add` | Source identity/resolution and npm advisories; not remote content scanning or installation |
| Dependency security | Static metadata/fingerprints; no full transitive resolution or online lockfile advisory sweep |
| Pack review | Rules and pins reduce risk; they do not establish author identity, license suitability or absence of arbitrary malicious behavior |
| Process isolation | Hook-level inspection plus Claude Code's own sandbox, which the plugin turns on and keeps up from Relaxed; no sandbox of its own and no general process/network monitor; at Relaxed many commands run outside it and every host but the denied ones is open |
| Output confidentiality | Successful supported results only, with bounds and host-specific behavior; failed output/transcripts cannot be recalled |
| General destructive operations | Recursive deletes of what nothing brings back, kills of every process or a coding agent, package publishes, container and volume removal and the system commands the system guard names (`sudo`, a crontab, `dd` onto a device, `mkfs`, `shutdown`) are gated on what the command line shows; other tools that do the same (`at`), a program held in a variable, and commands in script files beyond [a short list](tiers.md#scripts-the-line-runs) are not |
| Solana rules | Off unless a policy file or `SAFE_AI_SKILL_SOLANA` turns them on; without them a Solana CLI command gets no on-chain verdict, while key files, the wallet and MCP value moves stay protected |
| Same-user attackers | Authentication and tripwires are tamper-evident controls, not isolation from unrestricted same-user/root processes |
| Experimental hosts | Selected gate reuse, with the feature gaps in section 24; no parity claim |
| Proposed features | No Lighthouse transaction assertions, Turnkey integration, `verify deps --online`, automatic dependency build/install approval workflow or complete dual-install repair command |

The static analysis is bounded and approximate. Runtime-generated behavior, delayed scripts, arbitrary subprocesses, unseen host tools and remote server internals can exceed its observation. The applicable host sandbox and permission model determine the stronger execution boundary. [Security model][security] · [Helper status][architecture] · [Scanner limits][scanner]

## 28. Changes since 1.3.2

Compared with 1.3.2, this version includes:

**From 1.3.3**

1. Shell code that a command hands to a shell goes through every Bash gate, and scripts inside it are followed four levels down.
2. `gate-permission` answers within the 8-second gate deadline.
3. `anchor run` and `solana config set` on an identified test cluster have no opinion, nor have local and read-only Anchor IDL commands.
4. Transaction signatures are told apart from private keys in prompts and command output.

**From 1.3.4**

1. More ways to hand a shell its script are read, such as `sh -s`, a `-c` after other options and `source /dev/stdin`.
2. A shell that runs what an unresolved command substitution prints, through a pipe, a here-string or a process substitution, asks, and denies at High.
3. Installer one-liners that download only from known installer hosts have no opinion.

**From 1.3.5**

1. Relaxed keeps prompts for considerable risks; ordinary requests, one-shot package runners, token and authority commands on a test cluster, and edits undone on named files have no opinion there.
2. Auto-memory and saved tool output are readable at every tier, and the project's own transcripts at Relaxed while no confirmation code waits.
3. Headless runs, `claude -p` among them, handle routine, mainnet and other asks differently; `CONFIRM_MAINNET` lets a plain mainnet command through below High.
4. The tier stays that of the project the session started in, also in worktrees and nested repositories, which can only raise it.
5. A command behind a known package runner, environment wrapper or toolchain manager, or kept in a variable, a list or a function, is judged as the plain command; the Solana checks also follow a script that the line writes and runs.
6. Redaction blanks the secret and keeps the code around it, and covers more token formats and output layouts.
7. A Claude Code settings change that adds a hook or other command, a plugin or an approved MCP server asks, and is denied from Medium; a project's Cargo configuration is judged by the programs it sets.
8. Changed skill packs are re-pinned and listed at Relaxed; from Medium, one approval can cover every changed pack without a HIGH finding.
9. A gate that crashes or runs out of time asks, denies or blocks.

**From 1.3.6**

1. The plugin turns on Claude Code's sandbox at every tier but Off and keeps it up: a block in the project's `.claude/settings.local.json` that follows the tier, is put back when settings go missing, and is guarded against being turned down behind the user's back. Relaxed gets a light sandbox that leaves most daily commands alone.
2. The Solana rules are off unless `solana: on` in a policy file (a solana-ai-kit install writes it) or `SAFE_AI_SKILL_SOLANA` turns them on; the sandbox's Solana exceptions are data in an embedded `sandbox.list`, and Solana's mainnet RPC hosts are closed in the sandbox at every tier.
3. Every refusal reaches the user once, also from a subagent, a background agent, a permission request, a settings change or a headless run, and so does what became of a blocked settings change.
4. New gates: package publishes ask (denied from Medium), kills of every process or a coding agent and unrecoverable deletes are denied, shell and REPL histories are unreadable, writes to `~/.ssh` and the removal of every project's container volumes are denied.
5. A `git config` or `git -c` key that runs a program is denied at every tier. Four refusals ask at Relaxed instead: a line added to a shell startup file, `gh secret set` and `gh variable set`, a request to a quick tunnel, and `git gc --prune`.
6. Claude is told when a command failed because of the sandbox.

**From 1.3.7**

1. Tier Off turns the hooks off, as `SAFE_AI_SKILL_DISABLE=1` does, except that SafeAI still guards its own files (its data folder, state key and the installed plugin) through file tools, Bash and MCP; a confirmed `tier off` takes the plugin's sandbox block back.
2. With the Solana rules on, a SOL transfer on mainnet or an unidentified cluster is refused from Relaxed up, signed-only included; at High every on-chain write on a test cluster asks and an irreversible action there is refused.
3. Project `.env` raw reads are refused from Medium; `.env.prd` and `.env.live` join the production names refused from Relaxed up; a variable counts as a secret by its value too.
4. New system guard: privilege tools, crontab installs, `launchctl load`, `dd` onto a device, `mkfs`, disk erasure and shutdown are refused from Relaxed up; kills and container removals from Medium.
5. More of what a line runs is read: wrapper and option forms, positional parameters and lookups, ssh options and configs, startup files of curl and wget, empty substitutions and variables the line sets, and the quick checks ahead of the parser.
6. A `git -c` whose value the line gives is judged as spelled out, and a hidden one has no opinion at Relaxed, asks at Medium and is denied at High; a git discard that loses nothing has no opinion at Relaxed.
7. Turning the Solana switch on asks from Medium, a write that loosens a project policy asks, and the agent may run `safe-ai-skill add`.

**From 1.3.8**

1. SafeAI reads no solana-ai-kit file: a project's tier and its Solana switch come from `tier:` and `solana: on` in its `.safe-ai-skill/policy.yaml`, which the kit writes. The tier there now does all the kit's `.claude/security.json` did: it raises the sandbox block at once, lowers it with the user's code, and a change of the file reaches the block in the running session.

**From 1.3.9**

1. Grok Build runs the plugin's own hooks, experimentally: Grok's hook input is read in Claude Code's shape, Grok's own config and hook switches are guarded under every client, and a call whose input a gate cannot read asks under every client.
2. Confirmation codes are shown and taken only in a hook Claude Code runs; from a project at Off a code confirms only that project's own tier or `env_read`; a line that runs the code hooks from interpreter code or a script it writes is refused from Relaxed up.
3. Codex hooks run the shim by its path, block a call whose hook fails (Codex 0.173 and later) and hide secrets in results by default; `doctor --codex` checks what Codex would run; opencode denies an unknown tool that carries a command or a path.
4. More secret sends are judged: folder uploads that hold env or key files, interpreter code, httpie and sftp batches, wallet keys to developer services, keys in a URL's userinfo, and WebFetch and MCP URLs as Claude Code reads them. Key stores and password databases are closed to direct reads.
5. Solana: `surfpool run` and the scripts and hooks of `Anchor.toml` are judged by what they run, the file a `solana` dump writes is judged like `cp`'s destination, other keypairs in `~/.config/solana` keep their contents, more programs count as signing with the default keypair, Python scripts and `cargo run` join the mainnet script check, the CLI config is read from disk, and `api.mainnet.solana.com` is closed in the sandbox.
6. Some checks are looser: the Solana CLI and installer configs are readable, up to four leading characters of a secret may be printed, a loader or a picked key whose request sends no value asks at Relaxed instead of being refused, and `claude doctor` with stdin given no longer asks.
7. The system guard refuses `telinit 0` and `6` and the `diskutil apfs` erase verbs; the git guard reads `git checkout <file>` without `--`, and a git command that brings back a looser project policy asks.
8. The shell reader follows zsh's splitting forms, brace lists and aliases the line defines, `PS4` and `BASH_ENV`, bash 5.3's `${ cmd; }`, written scripts and commands run in a VM; redaction covers more password, seed-phrase, keypair and `terraform output` forms; the sandbox note blames the sandbox less often.

**From 1.3.10**

1. Script files a line runs, and the test files `anchor test` and `anchor run` start, are read when new or changed since the last commit: they get the verdict of the same code given inline and, with the Solana rules on, of a script run against mainnet.
2. Solana: more endpoints count as mainnet (Helius's Sender, staked and Gatekeeper hosts, Shyft, PublicNode, NOWNodes, OnFinality, dRPC, and the Solana part of the hosts Ankr and ERPC share), Jito's block engines and more providers' mainnet-only hosts are closed in the sandbox, and a local port forwarded to mainnet counts as mainnet.
3. A confirmed grant stops at fees far above normal and at an MCP amount named under another key that disagrees.
4. New asks and denies: `cargo install --path` and of a commit, `avm install` of a path or commit, cloud metadata endpoints, writes onto an existing keypair file, known-format tokens to a developer service that is not theirs, and more `diskutil` verbs; Anchor's `otter-sec` home gets what its old URLs get.
5. The shell reader follows more zsh and bash forms and brace lists among arguments; a command run in an OrbStack or Colima machine is also judged as run here, its own `sudo`, restarts, devices and signals left to it.

**From 1.3.11**

1. Python and Node scripts a line runs that name a credential path, also built from the home folder (`os.homedir()`, `process.env.HOME`, `Path.home()`), get the inline deny; a Solana keypair counts when the code can send it, not when the code, in a script or typed, only checks that it is there (`fs.existsSync`, `os.path.isfile` and the like). From Medium, shell scripts are read for key sends and mainnet actions only: ask at Medium, deny at High.
2. A session started in a linked worktree takes the main checkout's tier, Solana switch and policy as a floor.
3. A download handed to a virtual machine's shell (`curl … | orb`, `| lima`, `| colima ssh`, `| multipass exec`, a here-string or `-c` code there) gets the verdict of `curl … | sh`.
4. autossh, Caddy, gost, chisel, cloudflared and rinetd forwards make a local port mainnet, as `ssh -L` and `socat` do.
5. A swap grant counts an MCP swap's amount as SOL only when the swap spends SOL; a token-in, exact-output or unreadable swap asks under a grant.
6. Helius's devnet secure URLs, LaserStream and REST API hosts count as devnet; Triton's city, Riptide and Preconfirmations hosts and Helius's `fs-beta` count as mainnet; Triton's Sui and Monad hosts no longer count as Solana. At Relaxed the sandbox lets scripts reach these providers' devnet hosts; their mainnet hosts stay closed.
7. npm: when npm skips the install script (npm 12 blocks those nobody approved), the first command downloads the binary and checks it against `SHA256SUMS`.

**From 1.3.12**

1. A script, or code typed with `node -e`, `python3 -c` and the like, that only checks that the Solana wallet is there before it calls an RPC is silent; code that also reads it, passes its path to anything else, or can change what a check does while it runs keeps its verdict.
2. A directory Grep in the session's project carries `allow` with its exclusion rewrite, so Claude Code's auto mode does not turn it down; its path is read as Claude Code reads it, and `.env.schema` is searched when every one under the root passes its content guard.
3. `git stash pop`, `apply` and `branch` have no opinion where there is no stash or the stash leaves the project policy alone, and `git stash -u` leaves a policy the project's `.gitignore` ignores; a looser stash, `-a` and another repository's stash still ask.
4. A `pkill -f` through a folder named after a coding agent gets the verdict of the worker it names; an agent named as the program or by its own install folders stays denied.
5. The note after a command that failed in the sandbox covers protected paths, `git worktree add` and `git clone` outside the project, the default wallet, closed Solana RPC hosts and Go's certificate check on a Mac.
6. Bash output keeps a public key that code makes under a token's name and a test script's arithmetic expansion.
7. A shim that runs out of file descriptors answers as for a crash, without running the engine, and exits 2 if it can't write that answer.
8. npm: the binary download goes through the https proxy npm uses.

**From 1.3.13**

1. A script that names the Solana wallet is judged by what it does with the key, one use at a time. It is denied at every tier when it sends the secret of a keypair loaded from the wallet, gives the wallet's path to a program that uploads or to any program in a script that reaches the network, gives the wallet to an existence check it replaced, sends the wallet's text beside a signer, or writes the key's text to a file. A loader counts when the script imports it from a package, a signing call only from the Solana and ed25519 libraries; one named only in a comment or a string, or defined by the script, counts for nothing, and in code that makes names at run time neither keeps the key. The wallet is also followed across the modules of a script's own, into a keypair a class's method returns, into the commands of zx's and Bun's `$` and Deno's `Deno.Command`, through another spelling of its path, from the keypair a library loads from the default wallet (`AnchorProvider.env()`), and into what Anchor's and Umi's wallet, provider, signer, identity and payer hold of it. Past the uses followed, code that names the wallet is denied, and code that only loads the default wallet through a library asks.
2. A login message signed with `tweetnacl` or `@noble/ed25519` is silent, and so is a Solana CLI that a script or typed code starts with the wallet, whatever flag names it, where its command line is fully known and gets no opinion typed in Bash. Every program code starts with the wallet gets the verdict of its line typed, through a launcher (`env`, `sh -c`, `timeout`, `npx`, `yarn`, `pnpm`) and in the folder it runs in, so one whose line typed would be refused is denied at that tier (a `cp` of the wallet at every tier), and a Solana CLI that signs with the wallet on a test cluster keeps the ask its line gets typed (a devnet transfer or deploy at High). A script zx runs is read as Node code, and a keygen over the default wallet is denied when code starts it or `yarn` or `pnpm` runs it. Every Solana-family program, and every program that runs a script file, that code starts gets the verdict of its line typed, with or without the wallet. On a known test cluster that is exactly the verdict at every tier (a devnet transfer or deploy asks at High); on mainnet or a cluster that can't be told, where the line asks, the code is refused. The guard follows three nested starts and judges up to 128 command lines for one start and the starts below it. Each of a script's own starts has its own budget. Past either limit the outermost start asks, denied headless, and names the limit. A denial already found still stands. A quoted command in a document or test string stays text. Code that runs strings as code (Python's `exec`, `eval` and `compile`, Node's `eval`, `Function` and `vm`) also has the commands in its strings checked. A method such as `obj.exec(...)` or a method declaration with that name alone does not trigger the extra string check. `.split(/\s+/)` splits on whitespace. `.split(/s+/)` splits on the letter `s`. Code typed with `node -e` or `python3 -c` that names the wallet only to sign, take its public key or give it to such a CLI is silent, as in a file; typed code that prints, writes or copies the key keeps its deny. Typed code that names a Solana CLI the gate could not read is judged by the lines it starts, typed, when every start is known. Playwright's code runner's code is read as JavaScript too.
3. The gates hold a session key to its SOL cap, counting what they let through in the signed session record; with the record deleted or edited, a SOL transfer that names a key of the session folder is refused.
4. A deploy grant counts the rent a deploy leaves locked and its fees against its limits (#89); a grant without limits covers no deploy that counts any SOL, and `allow` says so.
5. At Relaxed the sandbox closes, by name, the mainnet hosts that the project's env files, `Anchor.toml` or the Solana CLI config name under the domains Helius, Triton, Syndica and extrnode share between clusters.
6. More relays of a local port to mainnet are read (netcat listeners, websocat, mitmproxy in reverse mode, nginx, HAProxy and Envoy configs, local-ssl-proxy, http-proxy-cli); PayBox's SOL swaps and sends are read in lamports.
7. Denied at every tier: a file that holds a Solana keypair deleted, read or sent, whatever its name (a folder that holds one asks when it is sent, and from Medium when it is archived on this machine, and a keypair in a temporary folder outside the project gets these verdicts for a read, a copy or a send, though not for a delete), Orca's helper programs killed, a key or wallet uploaded through a curl or wget config whose text is known or an sftp, ftp or lftp batch, and `cat */.env*` now that wildcards see dot files. `busybox` and `toybox` applets are judged as typed. A stash made with another repository or work tree, and a discard over a folder that became a link, ask.
8. Codex: the prompt guard and the session report, in two new template groups, and `doctor --codex` checks project trust. Grok: the Agents Window's calls are read, in offline tests (an ask there is a deny, `Delete` is judged as a removal), `doctor` warns about a Grok older than 1.0.106, and a session's report stays under its own id.
9. Windows: a discard that loses nothing is silent after git's line-ending conversion, and eight resolved-path checks match, a copy of Claude Code's session records among them. Linux: a file name that is not UTF-8 no longer makes wildcards ask. An engine short of file descriptors stops as a crash, but at Off it stays out of the way, and the shim runs the engine wherever its shell can make the pipes to it.
10. The Rugcheck and Squads helpers and their `swap.*` settings are removed. Vulnerability reports go to tech@superteam.com.br; bug reports have a form, and testers a guide.
11. Paths are judged as written and where the system opens them, through links, `..`, patterns and the values the line sets ([how paths are judged](tiers.md#how-paths-are-judged)).
12. New scripts a line runs, Perl, Ruby and awk ones included, and what they start in their turn, are read for lines that would be refused if typed, for something nothing brings back, and for reading a Solana keypair or writing over one: an ask at Relaxed and Medium, a deny at High and headless ([scripts the line runs](tiers.md#scripts-the-line-runs)).
13. Refused: moving away or locking a personal folder or a keypair, locking or opening Claude Code's config folder, `claude plugin disable --all`, removing the marketplace the plugin came from, and a settings entry that moves Claude Code's config or plugins. A file put in the place of a program that is run all the time, such as `git` or `ssh`, ahead of the system's in `PATH`, asks at Relaxed; from Medium, one named like any system program is denied.
14. The audit log keeps the redacted text of a call that was asked about or refused, and records hooks that ran out of time; `status` lists the last ten.
15. Fewer needless questions: the notice about two installed copies counts only those that load in this project, and pipes that keep only the names of an env dump pass.

Most of these changes refine existing features. The sandbox is Claude Code's own, which the plugin now configures by itself. They do not introduce a new tier model or eliminate the host and static-analysis boundaries described above. [Changelog][changelog]

[snapshot]: https://github.com/solanabr/safe-ai-skill/tree/v1.3.13
[architecture]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/ARCHITECTURE.md
[cli]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/docs/cli.md
[hooks]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/plugins/safe-ai-skill/hooks/hooks.json
[main]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/main.rs
[shim]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/plugins/safe-ai-skill/bin/safe-ai-skill
[tiers]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/docs/tiers.md
[tiers-off]: tiers.md#names-order-and-off
[tier-source]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/policy/tier.rs
[ratchet]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/policy/ratchet.rs
[bash-gate]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/bash.rs
[wallet]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/wallet.rs
[context]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/context.rs
[solana-switch]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/policy/solana.rs
[tamper-fix]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/tamper.rs
[spend]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/spend.rs
[mcp]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/mcp.rs
[mcpexec]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/mcpexec.rs
[shellcmd]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/shellcmd.rs
[credpaths]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/credpaths.rs
[creddump]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/creddump.rs
[credentials]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/policy/shared/credentials.list
[secretpath]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/secretpath.rs
[history-gate]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/history.rs
[redact]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/redact.rs
[env-values]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/env/values.rs
[envread]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/envread.rs
[promptguard]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/promptguard.rs
[bip39]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/bip39.rs
[env]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/env/mod.rs
[env-schema]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/env/schema.rs
[exfil]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/exfil.rs
[secrets]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/secrets.rs
[exfil-list]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/policy/shared/exfil-hosts.list
[publish]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/publish.rs
[fetchexec]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/fetchexec.rs
[encoded]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/encoded.rs
[shell-parser]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/context/shell.rs
[gitguard]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/gitguard.rs
[keyfiles]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/keyfiles.rs
[containers]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/containers.rs
[volumes]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/volumes.rs
[wipe]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/wipe.rs
[kill]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/kill.rs
[tamper]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/tamper.rs
[sshdir]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/sshdir.rs
[fw-guard]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/firewall/guard.rs
[configchange]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/configchange.rs
[refusals]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/refusals.rs
[told]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/told.rs
[permreq]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/gates/permreq.rs
[confirm]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/confirm.rs
[grants]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/grants.rs
[relax]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/relax.rs
[headless]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/headless.rs
[rules]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/rules/mod.rs
[scanner]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/docs/scanner-coverage.md
[verify-state]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/state.rs
[deps]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/rules/deps/mod.rs
[deppin]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/deppin.rs
[history]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/history.rs
[gitobj]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/gitobj.rs
[verify]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/mod.rs
[enforce]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/enforce.rs
[trust]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/trust.rs
[verify-check]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/check.rs
[provenance]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/provenance.rs
[osv]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/verify/osv.rs
[registry]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/registry.rs
[firewall]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/firewall/mod.rs
[fw-sync]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/firewall/sync.rs
[fw-list]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/policy/builtin-solana/sandbox.list
[sandbox]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/sandbox.rs
[sb-failure]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/sandbox/failure.rs
[doctor]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/doctor.rs
[codex-doctor]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/adapt/codex_doctor.rs
[notice]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/notice.rs
[datadir]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/datadir.rs
[statefile]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/statefile.rs
[audit]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/audit.rs
[report]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/report.rs
[policy]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/plugins/safe-ai-skill/policy/default.policy.yaml
[manifest]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/policy/shared/MANIFEST
[lists]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/lists.rs
[adapters]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/docs/adapters.md
[codex-hooks]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/adapters/codex/hooks.json
[opencode-plugin]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/adapters/opencode/safe-ai-skill.js
[readme]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/README.md
[installer]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/install.sh
[localfs]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/localfs.rs
[upgrading]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/docs/upgrading.md
[migrate]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/crates/engine/src/migrate.rs
[changelog]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/CHANGELOG.md
[tests]: https://github.com/solanabr/safe-ai-skill/tree/v1.3.13/crates/engine/tests
[scripts]: https://github.com/solanabr/safe-ai-skill/tree/v1.3.13/scripts
[workflows]: https://github.com/solanabr/safe-ai-skill/tree/v1.3.13/.github/workflows
[releasing]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/docs/RELEASING.md
[security]: https://github.com/solanabr/safe-ai-skill/blob/v1.3.13/SECURITY.md
