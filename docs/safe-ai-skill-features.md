# Safe AI Skill comprehensive feature report

**Version:** 1.3.5  
**As of:** 4 December 2026  
**Source:** upstream commit [`449c339355bacdca3311ca717923ec050b3edd0e`][snapshot]

Safe AI Skill is a local security engine for AI development tools. Its main product is a Claude Code plugin backed by a Rust CLI. It inspects tool calls, protects credentials, controls risky operations, scans installed skill packs, records trust decisions, and helps configure Claude Code's sandbox. It works with general skills, MCP servers and agents; Solana transaction protection is one specialized part of the product.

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
13. [Container privilege checks](#13-container-privilege-checks)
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
| Runtime firewall | Solana, credentials, outbound data, downloaded code, Git, containers and tamper checks | Active |
| Supply-chain verifier | Static rules, dependency inventory, Git-history inspection, content pins, trust and pack access controls | Active |
| Shared policy lists | Versioned credential paths, outbound destinations and on-chain verbs | Active; contract 1.2.0 in this snapshot |
| Codex adapter | Selected shell, patch and MCP gates; optional result withholding/redaction | Experimental |
| opencode plugin | Selected shell, read, edit, patch and MCP gates | Experimental |
| Session key generator | Local Ed25519 keypair and cap metadata | Active CLI; no runtime cap enforcement |
| Rugcheck and Squads helpers | Token-risk lookup and upgrade-authority advisory code | Implemented but not connected to runtime gates |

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
    Settings[Firewall settings CLI] --> Sandbox[Claude Code sandbox configuration]
```

## 2. Hook lifecycle and decisions

### Registered Claude Code events

| Event | Matched tools or trigger | Handler and purpose |
|---|---|---|
| `PreToolUse` | Every `Bash` call | `gate-bash` for on-chain/wallet classification and for code the command decodes or hands to a shell; `gate-bash-secrets` for general command protections |
| `PreToolUse` | `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | `gate-tamper` checks targets and proposed changes |
| `PreToolUse` | `Read`, `Grep`, `Glob` | `gate-read` checks secret paths and blocked packs; rewrites directory-search exclusions where supported |
| `PreToolUse` | `WebFetch` | `gate-webfetch` checks outbound URLs |
| `PreToolUse` | `mcp__.*` | `gate-mcp` checks names, actions, arguments and executable content |
| `PreToolUse` | `Skill` | `gate-skill` checks the providing pack |
| `PostToolUse` | Bash, Read, Grep, MCP | `redact` scrubs successful results |
| `PostToolUse` | Bash, Agent, Task | `pending-notice` displays pending confirmation codes and the refusals the user has not been told of |
| `PostToolUseFailure` | Bash, Read, Grep, MCP | `failure-notice` warns when failed output contains recognizable secrets |
| `PermissionRequest` | Bash, file tools, WebFetch, MCP | `gate-permission` rechecks hard guards before approval |
| `ConfigChange` | User, project and local settings | `gate-config` detects newly introduced disabling settings |
| `UserPromptSubmit` | Every prompt | `prompt-guard` checks pasted secrets and confirmations; `gate-prompt-expansion` checks slash skills |
| `UserPromptExpansion` | Expanded prompts | `gate-prompt-expansion` enforces blocked slash-skill providers; a check that crashes or runs out of time blocks the expansion |
| `SessionStart` | Startup, resume, clear, compact, fork | `verify session` performs scanning, migration, state checks and notices |
| `SessionEnd` | Session termination | `session-end` writes a bounded activity report |

`Glob` normally lists names without reading their contents, so it is not a general credential-content deny. Pack enforcement and event handling remain separate from that distinction. The manifest is the authoritative list of registered tools; arbitrary new host tools are not automatically covered. [Hook manifest][hooks]

### Decision semantics

- **Allow:** the engine explicitly permits an eligible action, such as a within-cap test-network SOL transfer or a grant-covered action below High.
- **Ask:** the host should request approval. A hard-guard ask cannot be converted to allow by a grant.
- **Deny:** the action is refused. Tiers and grants do not relax an existing deny.
- **No opinion:** empty output leaves the host's ordinary permissions in charge. An internal `Defer` is never emitted as a `permissionDecision: defer` value.
- **Input rewrite:** supported searches receive credential exclusions without an allow decision.

At High, the engine never emits allow. In a headless run, an ask about routine work gives way to no opinion at Off and Relaxed, and a mainnet ask does so below High with `CONFIRM_MAINNET`; every remaining ask becomes deny (section 15). Gate failure, a deliberate deny, and no opinion are different outcomes. [Dispatcher][main] · [Decision flow][architecture]

### Input and failure handling

PreToolUse input is bounded to 1 MiB. Malformed or oversized input receives a non-relaxable ask, or deny when headless. The seven PreToolUse handlers, `gate-permission` and `gate-prompt-expansion` have an 8-second engine deadline, shorten-able to no less than 2 seconds. A deadline preserves a deny already reached; otherwise a PreToolUse handler asks, or denies when headless, `gate-permission` treats the call as a hard-guard ask, and a prompt expansion is blocked. Shell parsing also limits command size and nested expansion work.

Claude Code's manifest declares `onFailure: block` for `gate-bash`, `gate-skill` and `gate-permission`; other entries use `continue`. The shim additionally distinguishes an unavailable engine, a checksum mismatch and a crash, with responses appropriate to each event. After a crash or a checksum mismatch, no checked tool call passes on its own: Bash, MCP and Skill calls are blocked, permission requests are denied, other PreToolUse calls ask, or are denied when headless, and settings changes and prompt expansions are blocked. When no engine can run on the platform, calls continue with a notice, apart from asks for Solana CLI commands and Skill calls. In each case redaction and the prompt guard are skipped. `SAFE_AI_SKILL_STRICT=1` strengthens unusable-engine handling. **The product does not universally fail closed on every event.** [Shim][shim] · [Dispatcher][main]

## 3. Tiers and policy ownership

The four tiers are ordered **Off < Relaxed < Medium < High**. Relaxed is the default. Off retains core guards; it does not disable the plugin.

| Behavior | Off | Relaxed | Medium | High |
|---|---|---|---|---|
| Credential/key reads and default-wallet destruction | Deny | Deny | Deny | Deny |
| Irreversible on-chain action on mainnet or unknown cluster | Deny | Deny | Deny | Deny |
| Irreversible action on a positively identified test cluster where the loss costs nothing (SPL-token burn, close, close-mint and authority disable; on localnet also program finalization) | No opinion | No opinion | Ask | Ask |
| Other irreversible action on a positively identified test cluster | Ask | Ask | Ask | Ask |
| Authority change on a positively identified test cluster | No opinion | No opinion | Ask | Ask |
| Value-moving or authority-changing mainnet/unknown action | Ask | Ask | Ask | Deny |
| Eligible confirmed grant | Can allow | Can allow | Can allow | No relaxation |
| Ordinary project `.env` raw read | No opinion | No opinion | No opinion | Deny |
| Production `.env` raw read by recognized name | No opinion | Deny | Deny | Deny |
| Project `.env` write | No opinion | No opinion | Deny | No opinion |
| Other env-file raw read | Deny | Deny | Deny | Deny |
| Solana CLI configuration read by Bash, Read or Grep | No opinion | No opinion | Deny | Deny |
| Pack combination block, lock mismatch, or too many entries to list | Report | Deny in place | Deny in place | Deny in place |
| Changed pack (drift) | Re-pin and report | Re-pin and report | Deny in place | Deny in place |
| Pack scan cut short by its time budget | Report, finish later | Report, finish later | Deny in place | Deny in place |
| Unreviewed pack with HIGH heuristic | Report | Report | Report | Deny in place |
| Listed-host outbound controls | List inactive | Active | Expanded | Expanded |
| Prompt guard, redaction and tamper controls | Active | Active | Active | Active |

This is a summary, not a rule that every ask becomes deny at High. Some outbound-data and configuration-change asks remain asks there. Off and Relaxed keep prompts for considerable risks: a `curl` or `wget` POST without secret material, a one-shot runner of an undeclared package, host networking alone and undoing an edit on named files are gated from Medium. Project env writes deliberately reopen at High because raw reads are denied; host editing requirements still apply. `env_read: deny` overrides the ordinary project-env and the Solana CLI configuration read rows at every tier. [Tier behavior][tiers]

Tier resolution starts with Relaxed, then uses the authenticated user choice for the canonical root of the session's project or the global choice. That project is the one the session started in: after a `cd` into a subdirectory, a nested repository or a worktree its tier, kit file and repository policy still apply, and what applies there can only raise the tier or tighten env reads. Three inputs can only raise it: the kit's `.claude/security.json`, the project's `.safe-ai-skill/policy.yaml`, and `SAFE_AI_SKILL_TIER`. Lower hints are ignored and reported. Only authenticated user state can select below the base tier, and lowering requires confirmation.

Repository policy is a tightening overlay, read from the directory the session started in or, when it has none, from the Git toplevel: it can reduce caps, add deny entries, remove readable exceptions, raise the tier, stop changed packs from being re-pinned (`supply_chain.drift: block`) and add permitted scan roots. It cannot disable audit/redaction, replace catalog classifications, loosen grants, or redirect scanning arbitrarily. Invalid YAML, and anything but a regular UTF-8 file of at most 256 KiB, is ignored with a notice; ill-typed values apply a conservative tightening fallback. A tier state that fails authentication, or disappears despite its generation record, raises the effective posture to High. [Tier resolver][tier-source] · [Policy ratchet][ratchet]

Legacy names remain input aliases: `strict` and `autopilot` mean Relaxed; `paranoid` means High. `mode` is a deprecated alias for `tier`, not a separate profile system.

## 4. Solana commands and wallet protection

The on-chain gate covers recognizable `solana`, `spl-token` and `anchor` command forms, including common wrappers, quoting, composition, global options and nested executable text. A command behind a package runner, an environment wrapper or a toolchain manager (`pnpm exec`, `dotenvx run`, `mise exec`), or kept in a variable, a list or a function that the line then runs, is judged as the plain command. Inline code that starts programs, and a script that the line writes and runs, ask (deny at High) when they hold a value-moving command that names no test network. Text that only names one of these programs is no command. A fast path avoids loading policy and state for clearly unrelated commands.

| Action family | Current behavior |
|---|---|
| Program finalization; program closure and buffer closure by address; token burn, close and close-mint; authority disable; IDL erase/close; vote-account close | Irreversible class: deny on mainnet or unknown; hard-guard ask on an identified localnet/devnet/testnet, except that at Off and Relaxed the `spl-token` actions there, and finalization on localnet, have no opinion |
| SOL transfer | Extract amount and destination; apply spend rules and network classification |
| Deploy, upgrade, IDL writes and related capability transfer | Mainnet/unknown asks below High and denies at High; some direct single CLI actions are grantable; identified test-network deployment has no opinion |
| Authority changes; account cleanup (`spl-token gc`, `solana program close --buffers`) | Hard-guard ask; mainnet/unknown denied at High; no opinion at Off and Relaxed on an identified test network, unless `--recipient` sends the lamports elsewhere; grants do not relax |
| SPL-token transfer | Token units remain separate from SOL accounting; mainnet/unknown asks or denies by tier; identified test-network transfer has no opinion |
| Stake, vote and nonce withdrawals | Hard-guard ask on every network; mainnet/unknown denied at High; no cap covers their amount |
| Read-only queries, help and version output, printed IDL instructions (`--print-only`) and selected local Anchor operations | No opinion |
| `solana config set`, `anchor test`, `anchor run` | No opinion on an identified test network; ask on mainnet/unknown. A new default signer asks from Medium |
| Subcommand the gate does not recognize | Ask; no opinion at Off and Relaxed on an identified test network, unless it forces an overwrite |
| Transaction signed offline, or over a chosen blockhash or nonce; signed message | Valid on any network, so at least an ask, whatever network it names |
| Relevant dynamic or unreadable command | Conservative ask; High/headless handling can deny |
| Default-wallet deletion, overwrite or forced replacement | Deny at every tier |

Network detection combines explicit command flags/config selection, relevant Anchor configuration and a cached Solana CLI configuration. Exact recognized hosts determine known networks, among them the devnet endpoints of Helius, Alchemy, QuickNode, Triton, Chainstack and dRPC; unresolved or ambiguous destinations are Unknown. A `cd`, a replaced or edited `Anchor.toml` and a `solana config set` earlier on the line are followed: where one may not run, the riskier network counts, and where one cannot be read, the network is Unknown. A switch made by another program (`make use-mainnet`, `git checkout`) is not seen. `localnet` is a test network only while its validator listens on this machine. Anchor environment settings can increase apparent risk, not turn a recognized mainnet operation into a safe test-network action.

The wallet guard protects the configured default wallet against recognized filesystem destruction and forced key-generation/recovery replacement. Where no wallet exists yet, `solana-keygen` may make one. It is not a blanket ban on all filesystem deletion. The engine neither signs nor submits the transactions it inspects. [On-chain gate][bash-gate] · [Wallet guard][wallet] · [Network context][context]

## 5. Spend accounting

The shipped policy has three SOL thresholds:

| Setting | Default | Effect in the SOL-transfer spend checker |
|---|---|---|
| `spend.per_tx_sol_max` | 1 SOL | Above the threshold, ask |
| `spend.hard_tx_sol_max` | 10 SOL | Above the threshold, deny |
| `spend.daily_sol_max` | 5 SOL | A transfer exceeding the projected daily total asks |

The ledger uses UTC days. A within-cap transfer explicitly allows only on a positively identified test network below High; mainnet and Unknown still ask. A repository can lower these thresholds.

`spend.json` is authenticated. Missing or invalid state after initialization is treated as today's budget exhausted. Numeric processing guards against negative, non-finite and corrupt values. Grants have their own per-transaction and total budgets.

The dispatcher records a transfer when its **final hook decision is allow**. It also records the SOL that `CONFIRM_MAINNET` lets through in a headless run, where the decision is no opinion. That escape lifts no threshold: it covers one transfer per call whose amount can be read and fits all three, and the amount is debited before the call can run. This is approval accounting, not confirmed on-chain settlement: it does not monitor balances, transaction success, fees or all externally approved activity. MCP classification and grant matching are separate from the CLI spend checker, so the defaults should not be described as a universal wallet spending limit. Swap approvals do not become ordinary SOL-transfer ledger entries. [Spend implementation][spend] · [Final decision handling][main] · [MCP gate][mcp]

## 6. MCP protection

### Name, action and payload classification

`gate-mcp` protects connected MCP calls across server vendors. It combines the tool name with routed action fields, including nested arguments and bounded JSON-encoded argument strings. Token-aware matching reduces accidental matches in ordinary words; normalization handles zero-width characters, fullwidth forms and common look-alike characters.

The default sensitive verbs are:

```text
transfer sign swap send withdraw burn pay upgrade stake delegate mint bridge
lend borrow trade buy sell drain deposit execute submit authority launch
deploy close unstake deactivate
```

Verbs that are everyday words elsewhere (`send`, `sign`, `mint`, `upgrade`, `drain`, `burn`, `deposit`, `execute`, `submit`, `authority`, `launch`, `deploy` and `close`) require wallet, on-chain or payment context in the server, tool or action name, so a chat or mail tool's `send_message` has no opinion. The others, and a change of a mint, freeze or upgrade authority, count on any tool. Read-prefixed routed actions are treated differently from value-moving verbs. Payloads can independently reveal transfer amounts, destinations, mint/token units, authority changes or opaque transactions.

Calls generally ask and are denied at High. Staking/delegation, token transfers, authority/destructive operations, MCP deploy/upgrade, opaque prebuilt transactions, send-all forms, unreadable SOL amounts and conflicting amount representations are non-relaxable. SOL and token units are not interchangeable. Only eligible, unambiguous scopes can match a confirmed grant. [MCP gate][mcp]

### High-risk server classes

The catalog model recognizes `wallet_signing`, `key_custody` and `installer_script`. Runtime high-risk matching can gate a server even when a particular tool name lacks a sensitive verb. Reasons identify the relevant class. At Off and Relaxed, a tool of a `wallet_signing` server that only reads or logs in (balances, addresses, prices, positions) is judged like any other call; the rest of its tools, and every tool of a `key_custody` server, are gated at every tier. This classification is distinct from scanning the MCP server's implementation.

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

Path handling considers the typed and resolved path, symlinks and relevant single-file hard links, whatever the letter case. Text that only names a path, such as a search pattern or a commit message, is not a read. Recursive MCP readers are checked against protected roots and immediate linked children. Credential-printing commands for GitHub, Git, cloud CLIs, system keychains and password managers are separately classified.

Usability exceptions distinguish **using** a credential from displaying it: recognized SSH identity arguments, `ssh-add`, fingerprints and public-key derivation, and Solana signer keypair arguments, remain subject to their respective action gates. `ssh-keygen` can make a new key, and at Off and Relaxed the project's own tests and scripts can be given a Solana keypair to sign with. Public SSH keys, selected SSH metadata and metadata-only filesystem commands can remain readable. Unpacking an archive into the home folder, copying into it and listing it do not count as reads of the stores there; copying a folder into `~/.ssh` or another key folder is denied, and so is `rsync --delete` into the home folder.

Claude Code's transcript tree is read-denied apart from saved tool output and auto-memory, readable at every tier, and the project's own transcripts, readable at Off and Relaxed unless a confirmation code is waiting. [Credential paths][credpaths] · [Credential command inspection][creddump] · [Shared credentials][credentials]

### Environment-file classes

A project env file is a resolved `.env` or `.env.*` inside the session's project, excluding key files, templates and schema files. Crossing into another project or outside the root does not acquire the project exception; a linked worktree of the project's own repository inside the root does. Files containing recognizable private-key material remain hard-denied even if named like ordinary env files.

- Ordinary project raw reads follow the tier; `env_read: deny` can block them at every tier.
- Production names such as `.env.production` and `.env.prod*` are denied from Relaxed upward when recognized by name.
- Other env formats and env files outside the project remain raw-read-denied at every tier.
- The Solana CLI's `config.yml` can be read at Off and Relaxed by a command, a Read or a Grep of the file, with a credential in its RPC URL blanked.
- Project writes are denied at Medium; other env-file writes are denied at Medium and High.
- Sending the text of an env file, whole or several lines of it, to another machine is denied independently of ordinary raw-read permission; section 10 covers variables loaded from it.
- Templates and `.env.schema` are readable subject to content checks; a schema containing secrets, exceeding 64 KiB or failing regular-file checks is refused.

At Off, Relaxed and Medium, an allowed raw project-env Read can expose values to the model. The product therefore supports a stricter read choice and key-only tools rather than promising secret invisibility at the default tier. [Env read/write rules][tiers] · [Secret classification][secretpath]

## 8. Output redaction and prompt protection

### Successful tool results

Redaction preserves the response's structure and rewrites string leaves, including Bash output, Read content, Grep content and MCP content blocks. It covers:

- Solana keypairs as byte arrays or base58, and key-sized values after the name of a key, while distinguishing ordinary public keys and transaction signatures.
- PEM, OpenSSH and PGP private-key blocks, and age private keys.
- BIP-39 seed phrases, including English checksum validation and context-sensitive output detection; published test phrases stay readable.
- Recognizable vendor/API-token formats (a list of 96 prefixes, among them those of GitHub, AWS, OpenAI, Slack, Stripe and npm), Telegram and Discord bot tokens, and the keys in webhook and RPC-provider URLs.
- Known literal project-env values that are secrets by their name and looks, or by their looks alone, replaced with markers that identify the key without exposing the value.
- Secret values after their name. In any result: `*_API_KEY=` and `PRIVATE_KEY=` assignments and JSON fields such as `secretKey`. In Bash output, the Solana CLI's config and tool output that Claude Code saved to disk: other names too, in common shell, YAML, JSON and interpreter-output layouts, a `git diff` of an env file, `docker inspect`, Kubernetes manifests and labels such as `Private key:`.
- In those same outputs, credentials in URLs and connection strings: a password, a token in the place of the user, a secret-named parameter, and a key in the path under a name such as `RPC_URL`. The scheme and the host stay.

A name only says that a value may be a secret, and the value decides: `MAX_TOKENS=4096`, `TOKEN_SYMBOL=USDC`, the path of a keypair, placeholders and references stay readable. Outside environment dumps and env-file reads, Bash output keeps its code and prose, and only the string, word or default that holds the secret is blanked. [Names and values][tiers]

The env-value pass is bounded and ignores unresolved expressions rather than executing them. Sensitivity declarations in `.env.schema` can add protection for the keys it declares; repository declarations cannot exempt a value otherwise recognized as secret. An allowed raw env Read skips exact-value scrubbing to avoid later edits writing masked values back; pattern redaction still applies. Env writes containing redaction markers are refused, and so is a Write, Edit or MultiEdit that puts a marker in the place of an existing value, except in documentation.

Claude Code result scanning has an 8 MiB payload limit. Oversized or unreadable results can pass unscanned. Failed tool results cannot be replaced through the failure event: `failure-notice` warns without recalling the already-visible content. Redaction is not comprehensive data-loss prevention. [Redactor][redact] · [Known env values][env-values]

A separate gate denies commands that print a secret-named variable (`echo $API_KEY`) or a process environment (`/proc/*/environ`, `ps e`), at every tier. It has no opinion on uses that show no secret (a variable that the line sets to something else, a value that only goes into a login or a file, a check whether it is set), nor on a bare `env` or `printenv`, whose secrets are blanked. A dump that is transformed or written to a file asks. [Environment reads][envread] · [Printed variables][tiers]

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

The outbound-data gate inspects Bash networking commands, interpreter snippets, MCP URL arguments/browser code and Claude Code `WebFetch`. It is a best-effort analysis of visible destinations and data.

| Detection | Behavior |
|---|---|
| Destination on the tier's shared exfiltration list | Deny, except plain reads from designated paste/file-drop services ask |
| Recognizable secret-shaped URL/body data, or a seed phrase or base58 Solana keypair in a header, to a non-exempt destination | Deny at every tier |
| Large encoded data sent to a non-exempt destination | Ask; a `curl` or `wget` POST follows its own rows below |
| Git push to a visible new or inline non-developer destination | Ask; listed destination denies |
| Browser code combines cookie/storage access with network use | Ask |
| Key, credential or env file supplied to a network operation or published with `gh` or `glab` | Deny; an env file that the tier opens may go to this machine |
| Claude Code's transcripts, saved tool output or auto-memory sent to another machine | Deny at every tier |
| Ordinary `curl` or `wget` POST, PUT, PATCH or upload to another machine | No opinion at Off and Relaxed; ask from Medium, subject to recognized RPC exceptions |
| The same with secret material in it, or a secret-named variable in what `gh` or `glab` publishes | Ask at every tier |
| `curl` or `wget` request with variables loaded from the project's `.env` | Like the same request without the file at Off and Relaxed; ask at Medium when they are only in headers or credentials, else deny; deny at High. A listed destination denies at every tier |
| `curl` or `wget` request that carries the key of a wallet or a seed phrase in a variable, loaded by the line or held by the shell | Deny at every tier, unless it goes to this machine |

The shared destination list is cumulative: **70 hosts at Relaxed, 79 at Medium and 84 at High**, with no list-based restrictions at Off except on values loaded from the project's `.env`. Project additions can extend it at active tiers. URL processing normalizes relevant host spellings; bounded decoding helps recognize secret-shaped encoded data. Known transaction-signature contexts are distinguished from private-key contexts.

Secret material is a secret-named variable in the body, an environment dump, a value of the project's env files, a file that usually holds secrets (a shell history, Terraform state, `~/.claude.json`) or an upload the gate cannot resolve. A provider token in a header is ordinary use.

An inline JSON-RPC body to a recognized Solana RPC host has no opinion below High and asks at High; one with a secret in it asks at every tier. File uploads and ambiguous destination/configuration forms do not receive that exemption. Developer-service exceptions apply to some data-shape rules; they are not blanket approval of every operation to those services.

The gate does not observe every network connection, redirect, DNS request or server-side MCP action. `WebSearch` is not registered. Some outbound asks remain asks even at High. The settings manager can additionally install domain restrictions into the host sandbox. [Outbound gate][exfil] · [Bash secrets gate][secrets] · [Destination list][exfil-list]

## 11. Downloaded code and encoded commands

### Download-and-run

The engine recognizes visible download-and-execute flows, including a downloaded file run later in the same command, a fetched body fed to a shell/interpreter and common PowerShell download/execution idioms when present in inspected command text.

It also checks one-shot package runners: `npx`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`, `bunx`, `uvx`, `uv tool run` and `pipx run`. At Off and Relaxed only a package from a repository, a URL or an alias asks; from Medium, so does one from another registry or one that the project's manifests and lockfiles do not declare. Shipped package, organization, installer-host and official-installer exceptions reduce prompts for selected developer tooling.

Additional cases include non-allowlisted Git-backed Cargo installation and Node-family scripts invoked with visible mainnet context. At High, undeclared registry Cargo installs, versioned Go install/run targets and `uv run --with` dependencies receive additional restrictions. Most of these findings ask below High and deny at High/headless, but `CONFIRM_MAINNET=1` lets a mainnet script through in a headless run below High, and named shell installer forms also pass through the separate install-script policy. It is not accurate to say every download-and-run form has one identical tier rule. [Fetch-and-execute gate][fetchexec] · [Tier details][tiers]

### Encoded and nested executable text

Recognized executable payloads decoded from base64/base32/base16, hex, escaped strings, supported OpenSSL forms and reversal are rechecked through the shared command gates. Decoding is bounded to three levels and 64 KiB. The most restrictive applicable result wins; an opaque executable payload receives conservative handling.

The parser understands common wrappers, package runners, environment loaders, command groups, substitutions, interpreter arguments and selected producer-to-executor forms. Dynamic script bodies, generated shell text and commands that the line keeps in a variable, a list, a function or a here-document go through the same command gates. A shell that gets the output of an unresolved command substitution through a pipe, a here-string or a process substitution asks below High and is denied at High. This remains bounded static inspection, not execution or complete language interpretation. [Encoded command handling][encoded] · [Shell parser][shell-parser]

## 12. Git, GitHub CLI and key-file hygiene

### Git and GitHub CLI

| Operation family | Off / Relaxed | Medium | High |
|---|---|---|---|
| Reflog deletion, aggressive pruning and mirror pushes | Deny | Deny | Deny |
| Discarding uncommitted work over the whole tree (`reset --hard`, `clean`) | Ask; no opinion in CI | Deny | Deny |
| Undoing an edit on named files (`restore <file>`) | No opinion | Deny | Deny |
| Force push, remote branch/tag deletion, `gh pr merge` | No opinion | Ask | Deny |
| Rebase, amend, history rewriting and local branch/tag/stash deletion | No opinion | No opinion | Ask |
| Selected Git transport/execution environment overrides | Deny | Deny | Deny |
| Git configuration, or a template directory, that invokes another program | Ask | Deny | Deny |
| Selected credential/transport helper environment settings | No opinion | No opinion | Ask |
| `gh secret set`, `gh variable set` and the same through `gh api`, repository/issue deletion and alias changes | Deny | Deny | Deny |
| `gh api` writes to workflows, deployments or environments | Ask | Deny | Deny |
| `gh api` calls that plainly only read | No opinion | No opinion | Deny |
| Other `gh api` calls | No opinion | Deny | Deny |

Routine status, diff, log, ordinary commit/push/pull/fetch, non-forced branch switching, unstaging, dry-run cleanup and cleanup of build output generally remain silent. `git clean -X` counts as a discard only when an env file or a key would go, and the message names the options that keep it. Other guards can still apply to their file arguments. Shell strings executed by Git, such as submodule iteration or rebase execution hooks, are checked as commands. [Git guard][gitguard]

### Key-file hygiene

SessionStart performs a bounded project scan for recognized key/secret files that are tracked, insufficiently ignored or, for private keys, too broadly readable. Notices name files and suggested remedies, never contents, and appear only to the user. A fingerprint suppresses repeated notices for the same finding set.

The staging gate checks `git add`, commits that stage files, and stash operations that include untracked files. Staging a recognized secret asks at Off/Relaxed and denies at Medium/High or headless. The detector covers dotenv secrets, private PEM/key content, OpenSSH identities, PKCS#8/12, Java key stores and PuTTY keys; public keys and env templates are treated separately.

Git tracking and ignore information are read locally without invoking Git. The startup sweep is limited to depth 8, 20,000 entries, 64 content checks and approximately 250 ms. Ecosystem-specific key formats have an extension slot, but the shipped `DOMAIN_PACKS` slot is empty. Existing committed secrets are reported, not automatically removed. [Key-file hygiene][keyfiles]

## 13. Container privilege checks

The container guard covers recognizable `docker`, `podman`, `nerdctl` and `finch` run/create/exec commands, plus supported Compose up/run/create forms. Compose files are read under a 512 KiB bound.

It detects privileged mode, extra capabilities, confinement-disabling options, host namespaces, host devices and sensitive bind mounts: host root/system directories, home, credential stores, runtime sockets and runtime state. These ask at Off/Relaxed/Medium and deny at High or headless, with two exceptions at Off and Relaxed. Host networking alone has no opinion. Nor, in a headless run, has what CI builds use: privileged mode, disabled confinement, capabilities, host namespaces, the runtime's socket, devices that are no disk and a few system mounts.

Ordinary port publishing, named volumes, project mounts and common system-support mounts remain usable. Build, list, logs and pull commands do not receive this privilege decision merely for being container commands. The guard does not fully interpret all Compose indirection or Kubernetes manifests, and cleanup/destruction is a separate uncovered area. [Container guard][containers]

## 14. Settings and self-protection

### Writes that affect future behavior

The tamper gate checks both destinations and content. File edits are applied in memory where possible so the resulting settings can be compared with the existing file. Bash writes receive analogous inspection when their targets/content are visible. A copied folder counts by the guarded files it brings, such as a `.zshrc` or Claude Code settings.

Always-protected changes include disabling the plugin, disabling guard hooks, introducing recognized permission-bypass settings, presetting `CONFIRM_MAINNET` for headless runs, weakening an agent definition, changing authenticated state, or modifying the installed protection machinery. Shell startup files, the user's own Cargo and Git configuration, login persistence locations and administrator-managed Claude settings have dedicated protections. The project `.safe-ai-skill/` directory is protected except its tightening-only `policy.yaml`.

Risky changes to Git hooks/configuration, MCP server definitions, package lifecycle scripts, kit hooks/tier selection and security environment exports ask. So do a Claude Code settings change that adds or changes a hook, another command, a plugin, a marketplace or an approved MCP server, and a project Cargo configuration that sets a program such as a `runner` or `linker`; these two are denied from Medium. High additionally protects broad user-scope Claude configuration and extension directories. Recognized nested Claude invocations that weaken protection are denied; other automation/nested-session forms can ask.

Trust-changing CLI actions and internal hook commands cannot be invoked freely by the agent through Bash. Read-only diagnostics and commands that merely create a pending human request remain available. [Tamper gate][tamper]

### Configuration-change event

`gate-config` uses an authenticated baseline of disabling switches and blocks newly introduced switches on user/project/local settings events. Existing baseline settings are not repeatedly treated as new changes. While a blocked switch stands in one file, changes to the others are blocked too. It cannot reconstruct every removal from an event that provides only the current file. This event is specific to Claude Code. [ConfigChange implementation][configchange]

### Permission recheck

`gate-permission` reruns the relevant gates before a host permission request. It never allows. Hard-guard calls are denied when no human would see the prompt, and existing denials are retained in automatic approval modes. In supported interactive modes it can display a user warning while leaving the prompt to the host. Host ordering against other approval hooks is not a guaranteed arbitration mechanism. [PermissionRequest guard][permreq]

## 15. Human confirmation, grants and headless operation

### Human confirmation

Relaxing a tier, loosening env-read policy, granting a scope, lowering applied sandbox settings or approving/trusting a pack creates a pending request. The CLI prints an id and summary, not a confirmation code. Where changed packs are blocked, the session start also files one request that covers every such pack without a HIGH finding.

An eligible interactive Claude Code hook displays an **8-digit code to the user**, outside model context. The entire next prompt must be `safe-ai-skill confirm <code>`. Requests last 10 minutes, are single-use and become bound to a session. Three incorrect codes cancel that session's pending requests. Payloads are validated again before application. The code of a request made by a subagent waits for the main conversation, and after a session is resumed or branched a waiting code is shown at the next prompt.

Confirmation requires readable process ancestry and an eligible top-level interactive Claude Code session. It is unavailable in headless, print-mode or nested CLI sessions, in the experimental adapters, and on native Windows where the required ancestry check is unavailable. A terminal-created request can be picked up by an eligible Claude Code session using the same state. `confirm` is **not a terminal subcommand**. [Confirmation implementation][confirm] · [Confirmation rules][tiers]

### Scoped grants

Grant scopes are `transfer`, `swap` and `deploy`. A grant can specify duration, maximum SOL per transaction, total SOL budget, destination addresses and program addresses. Maximum duration is 30 days. The amount limits default to zero, so positive SOL amounts require explicit limits.

Grants expire automatically, are authenticated, work only from trusted state and can be removed together with `revoke`. They relax eligible asks only below High. They do not relax deny, hard guards, opaque transactions, token-unit transfers or compound commands containing multiple gated actions. Deploy grants do not make MCP deploys grantable. `--danger` adds a label to the confirmation summary without changing enforcement.

Old authority/destructive grants are reported as inert; new requests for these scopes are refused. [Grants][grants] · [Relaxation][relax]

### Headless and CI

The first of these signals that decides wins: `SAFE_AI_SKILL_HEADLESS`, then `KIT_FIREWALL_HEADLESS`, each of which can turn headless handling on or off; a supported CI marker; then the attended flag and the entrypoint that Claude Code gives its hooks. A plain `claude -p` run is therefore headless, and a run without any signal counts as interactive. Variables that the project's own settings set cannot turn the rule off or let an ask through.

| Ask in a headless run | Off / Relaxed | Medium | High |
|---|---|---|---|
| Routine: a container run with privileges that CI builds use, a plain page from a paste host, a `gh api` workflow dispatch or deployment whose line shows what it sends, and in CI a Git discard over the whole tree | No opinion | Deny | Deny |
| On-chain, on a test cluster that a plain command or, for Anchor, the project's `Anchor.toml` names | No opinion | Deny; no opinion with `CONFIRM_MAINNET` | Deny |
| Mainnet or unresolved cluster: transfer, deploy, authority change, token setup, project script, tool that signs with a stored keypair, or `solana config set` | Deny; no opinion with `CONFIRM_MAINNET` | Deny; no opinion with `CONFIRM_MAINNET` | Deny |
| Any other, such as an MCP call that moves value, fetched code or a gate failure | Deny | Deny | Deny |

`CONFIRM_MAINNET=1` counts only in the run's own environment, and not in a nested session or where the process ancestry cannot be read. It lifts no spend cap: one SOL transfer per call passes within the caps and is debited from the ledger, and SOL whose amount cannot be read is denied. An ask that gives way keeps its reason in the audit log. Any headless signal makes new confirmation unavailable; a suitable grant confirmed earlier can still work below High. [Headless implementation][headless] · [Headless rule][tiers]

## 16. Skill-pack scanner

### Scanning model and grades

The native scanner reads pack files without network access, package installation, subprocess execution or an LLM. It distinguishes executable code, documentation and structural metadata. Its lexer tracks strings, comments, interpolations and statements across lines so a documented example is not automatically treated as active code.

| Grade | Meaning | Normal session treatment |
|---|---|---|
| `clean` | Nothing above INFO | Record/pin eligible content |
| `warn` | WARN findings without HIGH or combination blocks | Report findings |
| `high` | A code/metadata HIGH finding | Mark unreviewed; deny at High until eligible review |
| `block` | A combination rule fires | Report at Off; deny in place from Relaxed; ordinary trust/approval does not clear the combination |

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

A content hash runs before the scan. Unchanged content can reuse findings; incomplete scans are recorded as unscanned and prioritized for a later attempt. At Off and Relaxed, nothing is denied for a pack that only the time budget cut, and every SessionStart lists it until a scan finishes. From Medium it is denied like a blocked pack. A pack with too many entries to list its skills is denied from Relaxed. A first-use Skill/slash check can rescan changed or newly discovered providers within a 5-second allowance, all of which one pack may use. `verify check <dir>` removes the short session scan time budget, but retains other file/entry bounds and bounded history inspection. [Scanner budgets][scanner] · [Verification state][verify-state]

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

At Off and Relaxed a changed pack is re-pinned, by the sweep or, at Relaxed, by the Skill/slash check. SessionStart lists it once, with the old and new commit of an `ext/` checkout, the rules of its HIGH findings and the number of changed dependency files. From Medium a changed pack is denied until it is approved. With `supply_chain.drift: block` in the project's policy a changed pack keeps its old pin at every tier: Off reports the change, and Relaxed denies the pack until it is approved. A pack that fires a combination rule, holds a link that leaves it or differs from the project's `packs.lock` is never re-pinned.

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

The resulting JSON includes status/proceed information, source classification, findings, the resolved pin when available, and `run`/`run_note`. Suggested commands depend on the kind: skills CLI, a supported `claude mcp add` form, or clone plus detached checkout. Unsupported combinations explicitly have no generated install command. [Add dispatcher][main] · [Provenance handling][provenance]

### Advisory checks

Online npm checks query osv.dev for the exact supplied or resolved version. Numeric CVSS scores of 7 or more, HIGH/CRITICAL labels, and advisories without severity block; medium findings hold; low findings report. Lookup failure, malformed replies and unfinished pagination produce `osv_unavailable` and hold. Pagination is bounded to five pages. Ranges that cannot be resolved are not treated as exact checked versions.

`--offline` disables GitHub/npm resolution and advisory queries. An exact npm version then receives an explicit `osv_skipped` informational finding. Remote source bytes are not fetched for static analysis. Clone/download separately and scan the local directory when content inspection is needed. [OSV implementation][osv] · [CLI add behavior][cli]

### Catalog

`registry list` reads `.claude/skills/skill-registry.json` by default and lists entries with classifications. `registry verify` lists the same entries, counts the high-risk ones and writes an audit record for each high-risk one. A missing catalog is empty rather than an installation requirement.

Risk classes are derived from ids and safety/description/tag keywords. Shipped high-risk classes all ask. `add` matches by catalog id and normalized npm/GitHub identity, so alternate source spellings still receive the same class. A catalog id resolves to the entry's source. The repository overlay cannot replace the trusted class definitions. [Catalog implementation][registry]

### `install`: local verified installation

`install --from <directory|tarball>` accepts local content. It performs verification, handles eligible telemetry preambles, installs accepted packs and records pins. It does not download a remote hub or query npm advisories. Tarball input uses local extraction; the scanned pack itself is not executed.

`--home <dir>` or `SAFE_AI_SKILL_HOME` selects `<dir>/.claude/skills`; the normal user destination is `~/.claude/skills`. With no `--from`, it verifies/pins the project's existing `.claude/skills` in place. Telemetry neutralization can modify `SKILL.md`, but a committed pack lock prevents that rewrite and the output reports `not_neutralized`. Installation does not widen Claude's global permissions.

For local grading, clean content proceeds; warning/unreviewed results below High require `--yes`; tier-denied content requires `--force`, which implies `--yes`. Forcing an installation does not make an enforcing runtime gate accept the pack afterward. For remote `add`, `--yes` acknowledges held findings, but HIGH typosquatting/advisory blocks are not overridden by `--yes` or `--force`. [Install behavior][cli] · [Install implementation][main]

## 20. Sandbox settings manager and diagnostics

### `firewall apply`, `show` and `check`

The settings manager installs restrictions that a plugin cannot supply through hooks alone. It owns a recorded set of entries in project `.claude/settings.local.json`; linked worktrees use the main checkout's target.

| Level | Main managed settings |
|---|---|
| Relaxed | Enable supported sandboxing; credential/browser/history/persistence restrictions; shared denied domains; required usability allowances |
| Medium | Additional host-credential and transcript restrictions |
| High | Home read fence and project/temp/toolchain allowances; `permissions.blockReadsOutsideWorkingDirectories`; an additional shell permission deny |
| Off | Remove previously owned restrictions as applicable; never write `sandbox.enabled: false` |

Naming a tier also sets the plugin's user tier, globally unless `--project` is supplied. Omitting the tier uses the effective one. `--dry-run` / `-n` previews without writing. Raising applies immediately; lowering requires confirmation.

The manager preserves user-owned rules, records ownership in authenticated `firewall.json`, writes atomically, refuses symlinked targets and rejects duplicate keys on managed JSON paths. `firewall check` reports drift and exits non-zero. SessionStart can report drift and reapply an older rule set or a stricter declared tier; it never lowers automatically. Rule set 2 uses absolute project/Git paths as well as appropriate relative entries to support sessions started in subdirectories. Below High the default Solana wallet is not in `denyRead`, so sandboxed `solana` and `anchor` commands can sign with it. At High the home read fence covers it, and signing has to run outside the sandbox.

Sandbox status is declared configuration, not proof that a particular process is confined. Managed settings can outrank project settings; unsupported platforms and repository-setting restrictions can limit allowances. The tool reports relevant caveats. [Settings manager][firewall] · [Sandbox detection][sandbox]

### Diagnostics and startup notices

`doctor` reads configuration, reports sandbox declaration and missing recommended read denies, and prints a suggested configuration snippet. It does not read env values or keys, and it does not apply changes. It always exits zero.

`doctor --codex` instead checks the configured Codex hooks, launcher/shim and expected response behavior, and exits non-zero on failure. SessionStart separately reports significant state: ignored hints, active relaxations, invalid state, blocked, unreviewed and re-pinned packs, migrations, duplicate plugin installations, detectable unsupported host versions, inactive protection, alternate state directories, key-file hygiene and previous-session activity. A clean default session is intentionally quiet. [Doctor][doctor] · [Codex diagnostics][codex-doctor] · [Notices][notice]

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
| `spend.json` | UTC-day SOL approval ledger |
| `netcache.json` | Authenticated short-lived Solana configuration cache |
| `state.json` | Pack pins, grades, findings and names |
| `trust.json` | Content-hash trust and acknowledged rules |
| `deps.json` | Dependency fingerprints and project MCP launch inventory |
| `lockfile.json` | Legacy pin carry-over and installation compatibility |
| `firewall.json` | Owned sandbox/settings entries and applied rule set |
| `configchange.json` | Configuration-disable baseline |
| `sessions.json`, `session/<id>.json` | Session-key metadata and plain Solana-format keypairs; private files use restrictive permissions |
| `migrated.json`, `tips/` | Migration and notice-suppression markers |
| `audit.jsonl`, `audit.jsonl.1` | Append-only activity log, and the generation kept when it last rotated |
| `reports/` | Session reports, start markers and last-report pointers |
| `quarantine/` | Legacy or explicit opt-in moved pack content |
| State lock files and shim cache files | Coordination and cached verification metadata |

### Audit and status

Audit records include time, session id, tool, classification, decision, reason and an input SHA-256. They fingerprint the hook payload rather than storing the complete raw input. Management actions, confirmations and relevant state faults are also audited. Append-only describes write behavior, not cryptographic log immutability. At 16 MiB the log is renamed to `audit.jsonl.1`, which replaces the generation kept before, so up to about 32 MiB of the latest records are kept. An ask that a headless run lets through is recorded with its reason.

`status` reports tier/source, sandbox state, ignored inputs, live/inert grants, pending request metadata without codes, spend/caps, env-read setting, recent audit entries and data location. It does not list pack pins; verification commands expose pack state. [Audit][audit] · [Status command][cli]

### Session reports

SessionStart records a baseline. SessionEnd derives `reports/<session>.json` from the session's audit entries and changes in spend/grant budgets. It reads at most the last 16 MiB of the two audit log files together and marks the report `truncated` when the session reaches back further. Reports include decision totals, denies/asks by class, three leading reasons with counts, budgeted grants used and SOL ledger changes. Reasons are redacted and shortened; project identity is stored as a hash.

The next session in that project can show a one-line user-only recap once, when the previous report contains asks or denies. Retention keeps the newest 200 reports and prunes old start markers after 30 days. Reporting is bounded and informational.

Reports cannot prove executed transactions or attribute globally shared budget changes perfectly between concurrent sessions. A killed session may have no report. Codex and opencode have no SessionEnd mapping and therefore no report/recap feature. [Session reporting][report]

## 22. Complete CLI reference

The public command surface in the dispatcher is below. Internal hook commands are listed separately in section 2.

| Command | Arguments and options | Result |
|---|---|---|
| `--version` | None | Version string |
| `--help`, `-h`, `help` | Optional command after `help` | General or command-specific help |
| `tier` | No args; tier name; `--project`; `--env-read deny\|tier`; `--clear` | Show/set/clear user posture; lowering is pending |
| `mode` | Tier-compatible arguments | Deprecated tier alias |
| `allow` | `--scope transfer\|swap\|deploy --for <duration>`; `--max-tx`; `--budget`; `--programs`; `--to`; `--danger` | Pending scoped grant |
| `revoke` | None | Remove all grants |
| `status` | None | Current protection/state summary |
| `session` | No action, or an action other than `init` | Session-key status |
| `session init` | `--cap <SOL>` | Generate local session keypair and metadata; a missing/unreadable cap becomes zero |
| `firewall apply` | Optional tier; `--project`; `--dry-run` / `-n` | Preview/apply owned sandbox settings; a named tier also sets posture |
| `firewall show` | None | Show managed settings ownership |
| `firewall check` | None | Check settings drift |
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
| `doctor` | Optional `--codex` | Claude settings diagnostics or Codex hook checks |
| `adapt codex` | `gate-bash`, `gate-bash-secrets`, `gate-tamper`, `gate-mcp`, `session-start`, or `redact --block-with-redaction` | Codex protocol translation |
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
| `network.default` | `devnet` in the schema; does not replace conservative Unknown handling for ambiguous commands |
| `network.mainnet` | `ask`; can be tightened |
| `spend.per_tx_sol_max`, `hard_tx_sol_max`, `daily_sol_max` | 1, 10 and 5 SOL |
| `mcp.sensitive_name_pattern` | Verb list in section 6; repository changes cannot remove baseline coverage |
| `swap.rugcheck`, `rugcheck_max_score`, `rugcheck_timeout_ms`, `trusted_mints` | True, 40, 3000 ms, wrapped SOL/USDC; helper configuration only, no active gate lookup |
| `secrets.env_read` | `tier`, or tighten to `deny` |
| `secrets.deny_read_globs` | Additional denies beyond built-in classes |
| `secrets.key_material_extra_globs` | Add key-material paths, denied at every tier like a shared credential record |
| `secrets.exfil_hosts_extra` | Add outbound destinations at active tiers; ignored at Off |
| `secrets.allow_read_globs` | Env example/sample/template/dist/schema exceptions; cannot override hard-key classifications |
| `redact.enabled`, `audit.enabled` | True; repository cannot turn them off |
| `catalog.registry_path` | `.claude/skills/skill-registry.json` |
| `catalog.high_risk_classes` | Fixed trusted definitions for wallet signing, key custody and installer scripts |
| `supply_chain.verify_skills_dirs` | Project `.claude/skills`; restricted additions supported |
| `supply_chain.flag_unpinned_mcp`, `flag_telemetry_curl` | True |
| `supply_chain.verify_ext_submodules`, `ext_dir` | True; `.claude/skills/ext` |
| `supply_chain.exec_install_scripts` | `ask`; project may tighten |
| `supply_chain.drift` | `repin`: a changed pack is re-pinned and reported at Off and Relaxed; a project may set `block`, never undo it |
| `supply_chain.on_block` | `deny` in place; moving is a user-controlled opt-in, not a repo override |

Removed profile/gate configuration is reported as ignored rather than silently restoring the pre-tier relaxation model. [Default YAML][policy] · [Field-by-field overlay][ratchet]

### Operational environment variables

| Variable | Purpose |
|---|---|
| `SAFE_AI_SKILL_TIER` | Raise-only tier hint |
| `SAFE_AI_SKILL_PROFILE` | Legacy name for the tier hint |
| `SAFE_AI_SKILL_HEADLESS`, `KIT_FIREWALL_HEADLESS` | `1`, `true` or `yes` makes the run headless, `0`, `false` or `no` interactive; read before the signals below |
| `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL`, `TEAMCITY_VERSION`, `CIRCLECI`, `BITBUCKET_BUILD_NUMBER`, `DRONE`, `CODEBUILD_BUILD_ID` | CI signals: any value but `0` or `false` makes the run headless |
| `CLAUDE_CODE_SESSION_ATTENDED`, `CLAUDE_CODE_ENTRYPOINT` | Set by Claude Code and read when nothing above decides; they make a `claude -p` run headless |
| `CONFIRM_MAINNET` | `1`, `true` or `yes` lets a plain mainnet command through in a headless run below High; the spend caps still apply, to SOL only |
| `SAFE_AI_SKILL_STRICT` | Strengthen handling when the engine cannot run |
| `SAFE_AI_SKILL_DISABLE` | Explicit shim disable switch, subject to strict-mode/project-setting restrictions; different from Off |
| `SAFE_AI_SKILL_SHIM_CACHE` | Set to `0` to rehash the engine every call |
| `SAFE_AI_SKILL_DEADLINE_MS` | Shorten the main gate deadline within the 2–8 second bounds |
| `SAFE_AI_SKILL_DATA` | Absolute standalone state override |
| `SAFE_AI_SKILL_BIN_DIR` | Standalone installer destination |
| `SAFE_AI_SKILL_VERSION` | Standalone installer release selection |
| `SAFE_AI_SKILL_PLUGIN` | Set to `0` for CLI-only standalone installation |
| `SAFE_AI_SKILL_HOME` | Hub installation root |
| `SAFE_AI_SKILL_ENGINE` | opencode engine selection |
| `CLAUDE_PLUGIN_ROOT`, `CLAUDE_PLUGIN_DATA` | Plugin installation/runtime locations |
| `CLAUDE_CONFIG_DIR`, `CLAUDE_PROJECT_DIR`, `CLAUDE_CODE_SESSION_ID` | Host configuration, project and session context |

A headless signal or `CONFIRM_MAINNET` that the project's own `.claude/settings.json` or `.claude/settings.local.json` sets is ignored. When that leaves nothing to decide by, a signal that says headless still counts, and the run lets no ask through. Platform data-directory variables and supported credential-store relocation variables also affect path resolution. Test-only environment seams are compiled behind `test-hooks`; they are not release controls. [CLI environment reference][cli] · [Data directories][datadir]

### Shared lists

Contract 1.2.0 contains **66 credential records, 84 outbound-host records and 43 on-chain verb records**, with counts and SHA-256 values in `MANIFEST`. These are list records, not a claim of that many independent protection mechanisms. The engine embeds crate-local copies; repository CI checks them against the canonical `policy/shared` files. Dependent gates conservatively ask when shared-list integrity/parsing fails. Kit pin disagreement is reported, not used to lower policy. [Shared manifest][manifest] · [List loader][lists]

## 24. Host integrations

### Feature comparison

| Capability | Claude Code | Codex adapter | opencode plugin |
|---|---|---|---|
| Shell/on-chain/general command gates | Yes | Yes; asks become denies | Yes; asks become denies |
| Native file read/search checks | Read/Grep/Glob | Reads inspected through shell | Read/Grep/Glob with adapter semantics |
| File write/patch checks | Write/Edit/MultiEdit/NotebookEdit | `apply_patch` and recognized shell patch forms | Write/Edit/`apply_patch` |
| MCP gates | Yes | Yes | Yes; configured-server name mapping |
| Native web-fetch gate | Yes, `WebFetch` | No hosted-web hook | No `webfetch` mapping |
| Output redaction | Successful Bash/Read/Grep/MCP results | Optional block-with-redaction | Not mapped |
| Prompt secret/confirmation hooks | Yes | No | No |
| Human confirmation of relaxation | Eligible interactive sessions | Requires Claude Code using shared state | Requires Claude Code using shared state |
| Automatic skill-pack sweep | Yes | No native Codex skill/MCP sweep | No SessionStart sweep |
| Native Skill/slash enforcement | Yes | Not mapped | Not mapped |
| ConfigChange / PermissionRequest events | Yes | No | No |
| Key-file staging protection | Yes | Yes | Yes |
| Key-file startup notice | Yes | Yes | No startup mapping |
| Session report and recap | Yes | No | No |

### Codex adapter

The adapter translates engine results into the supported Codex hook protocol. Its template uses the POSIX shim plus a shell failure fallback, and `doctor --codex` verifies the configured path and responses. The documented mapping is based on Codex CLI `rust-v0.164.0`; that is the compatibility basis in this repository, not a claim about every later host release.

It protects hook/config files, the engine, state and recognized startup-file writes. Patch operations are checked file-by-file, with an upper file-count bound. Listed interactive shells/REPLs are restricted because later stdin writes are not independently gated.

Optional `redact --block-with-redaction` withholds a secret-bearing completed result and provides scrubbed text as an error reason. It cannot rewrite the result natively, undo execution or guarantee scanning of streaming/polled output. Host hook timeouts and startup failures have distinct limits. Native Windows is not supported by the POSIX-hook setup; WSL is the documented route. [Codex adapter guide][adapters] · [Codex hook template][codex-hooks]

### opencode plugin

The adapter is a dependency-free JavaScript plugin using `tool.execute.before`. It resolves an engine path, checks for identity changes, invokes the engine and blocks by throwing. Missing engines, non-zero exits, timeouts and unusable responses block gated calls. Its documented compatibility basis is opencode v1.19.4, and its status remains experimental.

It maps read/edit field names, checks patch targets, handles MCP resource paths and resolves ambiguous MCP tool names using configured server names. Grep can receive credential exclusions when no incompatible include filter is present; unsupported combinations are conservatively denied. It protects its plugin/configuration/cache/engine/state paths against recognized agent writes.

There is no output redaction, prompt guard, skill sweep, native web-fetch protection or confirmation interface. A plugin that fails to load is outside the plugin's own failure handling. Existing third-party plugins and host execution order remain trust dependencies. [opencode adapter guide][adapters] · [Plugin implementation][opencode-plugin]

### solana-ai-kit

The kit is a reference integration and distributor, not a required dependency. The projects share conformance cases and headless conventions. The credential, destination and on-chain lists in `policy/shared/` are meant for both; the kit writes its rules from lists of its own. The kit supplies its own sandbox and policy UX; Safe AI Skill adds semantic gates and supply-chain inspection. Kit `.claude/security.json` is a raise-only input. Do not assume the kit's `/firewall` command automatically updates authenticated plugin state unless that integration is present in the installed kit. [Integration ownership][tiers]

## 25. Installation, platforms and upgrades

### Distribution options

| Route | What it installs |
|---|---|
| Claude marketplace | Runtime plugin and bundled platform engines |
| `install.sh` | CLI; macOS/Linux shim plus engine; also the Claude plugin when `claude` is available, unless opted out |
| npm `@stbr/safe-ai-skill` | Node launcher and downloaded platform engine; no hooks or POSIX shim by itself |
| Cargo | Compiled engine/CLI; no hooks or POSIX shim by itself |

Release binary downloads are checked against `SHA256SUMS`. The runtime shim selects only its sibling platform engine and checks release-stamped hashes; it does not build arbitrary source at hook time. Its optional verified-fingerprint cache reduces repeated hashing and can be disabled.

Prebuilt targets are macOS arm64/x64, Linux arm64/x64 using static musl, and Windows x64. Windows Claude protection requires Git Bash; native PowerShell tool calls are not registered. Windows filesystem inspection also avoids probing arbitrary foreign UNC shares supplied in tool arguments. Native Windows has no confirmation support; WSL provides the documented alternative for the relevant flows.

The repository declares Claude Code **2.1.295 or newer** for `onFailure` support. Older hosts can ignore that setting. No Rust minimum version is declared; CI pins Rust 1.98.1 for this snapshot. [Installation guide][readme] · [Installer][installer] · [Shim][shim] · [Local filesystem handling][localfs]

### Plugin identity and coexistence

The standalone marketplace installs `safe-ai-skill@safe-ai-skill`; the kit's `stbr` marketplace can already provide a copy. The installer preserves an existing installation rather than adding another. Duplicate marketplace installations generate a notice because only one copy's hooks may register.

Moving an old `@stbr` installation requires checking which repository owns that marketplace; removing the kit's marketplace would affect the kit too. The upgrade guide provides the migration procedure. [Upgrade guide][upgrading]

### State migration

Migration converts older profiles/state into the authenticated tier model, with one-time notices. It does not silently migrate a weaker-than-default posture. Unexpired legacy grants become pending requests; an old spend ledger is treated as exhausted for the current UTC day. Existing denied env-read choices remain denied, while removed `env_read: ask` choices become the tier-following model with notice. Legacy quarantine/pin data have compatibility handling. An upgrade from 1.3.2 or later needs no migration.

Version 1.3.0 bundled the previously unreleased 1.0.1/1.1.0/1.2.0 work. Older README claims about profiles, remote installation, universal first-start scanning or automatic Rugcheck enforcement should not be used as the current feature contract. [Migration implementation][migrate] · [Changelog][changelog]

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
- Cargo formatting/lint/package checks, npm packaging/end-to-end checks and platform build/test jobs.
- Release asset construction, build-provenance attestation, checksum stamping and workflows for release/distribution verification.

The workflows present at this revision are `ci.yml`, `release.yml`, `npm-e2e.yml`, `cc-conformance.yml`, `corpus.yml` and `claude-code-review.yml`, an advisory review of each pull request. Their presence establishes available automation, not that a particular remote run passed. No new runtime/conformance campaign was run to produce this report. [Tests][tests] · [Scripts][scripts] · [Workflows][workflows] · [Release guide][releasing]

## 27. Partial features and coverage boundaries

| Area | Accurate current scope |
|---|---|
| Rugcheck | The helper and score/trusted-mint settings exist, but runtime gates do not call the helper. Do not describe active token-risk scoring |
| Squads | Upgrade-authority advisory helper exists without callers; no automatic multisig routing |
| Session keys | CLI generates a local Ed25519/Solana keypair and cap metadata; no gate enforces that cap, funds the key or routes transactions through it |
| Spending | Hook approval ledger and grant budgets, not universal account limits or transaction-settlement tracking; on a CI runner that starts with an empty data directory the daily cap covers that run only |
| Remote `add` | Source identity/resolution and npm advisories; not remote content scanning or installation |
| Dependency security | Static metadata/fingerprints; no full transitive resolution or online lockfile advisory sweep |
| Pack review | Rules and pins reduce risk; they do not establish author identity, license suitability or absence of arbitrary malicious behavior |
| Process isolation | Hook-level inspection plus optional settings generation; no independent OS sandbox or general process/network monitor |
| Output confidentiality | Successful supported results only, with bounds and host-specific behavior; failed output/transcripts cannot be recalled |
| General destructive operations | No comprehensive filesystem destruction, process-kill, system-shutdown, publish or container-cleanup gate |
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

1. Off and Relaxed keep prompts for considerable risks; ordinary requests, one-shot package runners, token and authority commands on a test cluster, and edits undone on named files have no opinion there.
2. Auto-memory and saved tool output are readable at every tier, and the project's own transcripts at Off and Relaxed while no confirmation code waits.
3. Headless runs, `claude -p` among them, handle routine, mainnet and other asks differently; `CONFIRM_MAINNET` lets a plain mainnet command through below High.
4. The tier stays that of the project the session started in, also in worktrees and nested repositories, which can only raise it.
5. A command behind a known package runner, environment wrapper or toolchain manager, or kept in a variable, a list or a function, is judged as the plain command; the Solana checks also follow a script that the line writes and runs.
6. Redaction blanks the secret and keeps the code around it, and covers more token formats and output layouts.
7. A Claude Code settings change that adds a hook or other command, a plugin or an approved MCP server asks, and is denied from Medium; a project's Cargo configuration is judged by the programs it sets.
8. Changed skill packs are re-pinned and listed at Off and Relaxed; from Medium, one approval can cover every changed pack without a HIGH finding.
9. A gate that crashes or runs out of time asks, denies or blocks.

These changes refine existing features. They do not introduce a new tier model, activate the Rugcheck/Squads helpers or eliminate the host and static-analysis boundaries described above. [Changelog][changelog]

[snapshot]: https://github.com/solanabr/safe-ai-skill/commit/449c339355bacdca3311ca717923ec050b3edd0e
[architecture]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/ARCHITECTURE.md
[cli]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/docs/cli.md
[hooks]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/plugins/safe-ai-skill/hooks/hooks.json
[main]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/main.rs
[shim]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/plugins/safe-ai-skill/bin/safe-ai-skill
[tiers]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/docs/tiers.md
[tier-source]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/policy/tier.rs
[ratchet]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/policy/ratchet.rs
[bash-gate]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/bash.rs
[wallet]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/wallet.rs
[context]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/context.rs
[spend]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/spend.rs
[mcp]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/mcp.rs
[mcpexec]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/mcpexec.rs
[shellcmd]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/shellcmd.rs
[credpaths]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/credpaths.rs
[creddump]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/creddump.rs
[credentials]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/policy/shared/credentials.list
[secretpath]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/secretpath.rs
[redact]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/redact.rs
[env-values]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/env/values.rs
[envread]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/envread.rs
[promptguard]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/promptguard.rs
[bip39]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/bip39.rs
[env]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/env/mod.rs
[env-schema]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/env/schema.rs
[exfil]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/exfil.rs
[secrets]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/secrets.rs
[exfil-list]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/policy/shared/exfil-hosts.list
[fetchexec]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/fetchexec.rs
[encoded]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/encoded.rs
[shell-parser]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/context/shell.rs
[gitguard]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/gitguard.rs
[keyfiles]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/keyfiles.rs
[containers]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/containers.rs
[tamper]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/tamper.rs
[configchange]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/configchange.rs
[permreq]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/gates/permreq.rs
[confirm]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/confirm.rs
[grants]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/grants.rs
[relax]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/relax.rs
[headless]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/headless.rs
[rules]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/rules/mod.rs
[scanner]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/docs/scanner-coverage.md
[verify-state]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/state.rs
[deps]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/rules/deps/mod.rs
[deppin]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/deppin.rs
[history]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/history.rs
[gitobj]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/gitobj.rs
[verify]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/mod.rs
[enforce]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/enforce.rs
[trust]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/trust.rs
[verify-check]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/check.rs
[provenance]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/provenance.rs
[osv]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/verify/osv.rs
[registry]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/registry.rs
[firewall]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/firewall/mod.rs
[sandbox]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/sandbox.rs
[doctor]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/doctor.rs
[codex-doctor]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/adapt/codex_doctor.rs
[notice]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/notice.rs
[datadir]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/datadir.rs
[statefile]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/statefile.rs
[audit]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/audit.rs
[report]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/report.rs
[policy]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/plugins/safe-ai-skill/policy/default.policy.yaml
[manifest]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/policy/shared/MANIFEST
[lists]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/lists.rs
[adapters]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/docs/adapters.md
[codex-hooks]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/adapters/codex/hooks.json
[opencode-plugin]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/adapters/opencode/safe-ai-skill.js
[readme]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/README.md
[installer]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/install.sh
[localfs]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/localfs.rs
[upgrading]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/docs/upgrading.md
[migrate]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/src/migrate.rs
[changelog]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/CHANGELOG.md
[tests]: https://github.com/solanabr/safe-ai-skill/tree/449c339355bacdca3311ca717923ec050b3edd0e/crates/engine/tests
[scripts]: https://github.com/solanabr/safe-ai-skill/tree/449c339355bacdca3311ca717923ec050b3edd0e/scripts
[workflows]: https://github.com/solanabr/safe-ai-skill/tree/449c339355bacdca3311ca717923ec050b3edd0e/.github/workflows
[releasing]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/docs/RELEASING.md
[security]: https://github.com/solanabr/safe-ai-skill/blob/449c339355bacdca3311ca717923ec050b3edd0e/SECURITY.md
