# Testing SafeAI

SafeAI checks an AI coding agent's tool calls before they run, and denies or asks about the ones that read secrets, send data out, move funds, destroy work or tamper with the firewall. This page is for people who try it in their own work: how to install it, what to try, where to report, and how to turn it off when it gets in your way. It has known limits ([SECURITY.md](../SECURITY.md#what-this-plugin-cannot-protect-on-its-own)), so keep your usual care with keys and mainnet while you test.

## Installing

You need Claude Code 2.1.295 or newer; on Windows, Claude Code must use Git Bash. The recommended install sets up the CLI and the Claude Code plugin, which runs the hooks:

```bash
curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh
```

To test one release and stay on it, name it: `curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh -s -- --version 1.3.13` ([a pinned plugin](#a-pinned-plugin)).

With `--solana`, it also turns on the Solana rules for every project:

```bash
curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh -s -- --solana
```

It puts the CLI in `~/.local/bin` and tells you when that folder isn't on your `PATH`. Without `install.sh`, the plugin commands give you the hooks, and npm or cargo the CLI; for Codex, use `install.sh` ([README](../README.md#install)):

```bash
claude plugin marketplace add https://github.com/solanabr/safe-ai-skill.git
claude plugin install safe-ai-skill@safe-ai-skill

npm install -g @stbr/safe-ai-skill
cargo install safe-ai-skill --version <version> --locked
```

`claude plugin install` may say a userConfig option isn't set: that is the plugin's "Manage Claude Code's sandbox" option, which counts as `ask` until you set it ([docs/cli.md](cli.md#environment-variables), `CLAUDE_PLUGIN_OPTION_SANDBOX`).

The hooks run from your next Claude Code session. To see them work, ask Claude to run `echo "$DEMO_API_KEY"`: it is denied.

**Which version you run.** `claude plugin list` shows the plugin, `safe-ai-skill@safe-ai-skill`, with its version: the hooks run that one. `safe-ai-skill --version` prints the CLI's.

**If you see `safe-ai-skill@stbr`** in `claude plugin list`, or `install.sh` says it is installed (it leaves an installed copy alone), you have either solana-ai-kit's copy, at the version the kit pins, which can be older than the latest release, or one installed from SafeAI's own marketplace (`safe-ai-skill`) under that name, as its README said between 1.0.0 and 1.0.1. The kit's marketplace is also named `stbr`, and removing it uninstalls the kit and deletes its data. Check which one you have before you remove anything: [Moving from `safe-ai-skill@stbr`](upgrading.md#moving-from-safe-ai-skillstbr) shows how, and what to do with each. Don't add a second copy: with two copies installed, only one copy's hooks run, and you can't tell which.

## Updating

Claude Code doesn't update this plugin by itself: auto-update is off by default for this marketplace, as for most that aren't Anthropic's ([Claude Code docs](https://code.claude.com/docs/en/plugins/loading#when-auto-update-runs)). To take a new release:

```bash
claude plugin marketplace update safe-ai-skill
claude plugin update safe-ai-skill@safe-ai-skill
```

Tried with Claude Code 2.1.330 on a copy at 1.3.11: the first refreshed the marketplace's copy of the repository, and the second printed `Plugin "safe-ai-skill" updated from 1.3.11 to 1.3.12 for scope user. Restart to apply changes.` When nothing is newer, it prints `safe-ai-skill is already at the latest version (1.3.12).` `claude plugin list` then shows the new version. Per Claude Code's docs, the new version loads in your next session, or after `/reload-plugins` in a running one; until then, a running session keeps the old copy's hooks ([plugin update](https://code.claude.com/docs/en/plugins/cli-reference#plugin-update), [loading](https://code.claude.com/docs/en/plugins/loading#when-auto-update-runs)).

[install.sh](../install.sh) doesn't update an installed plugin. Run again, it installs the CLI at its release, then reads `claude plugin list --json` copy by copy. A copy installed for your user is left as it is: for its own, it prints `the Claude Code plugin is already installed for your user as safe-ai-skill@safe-ai-skill <version>; left as it is.` and, when that version is not its own release, the two commands above. For another marketplace's copy (`safe-ai-skill@stbr`) it names the source and points to [Moving from `safe-ai-skill@stbr`](upgrading.md#moving-from-safe-ai-skillstbr). When only projects have a copy, it installs none for your user, since Claude Code would then list the plugin twice there, and prints the projects and the command to install it anyway. That comes from reading the script and from `tests/install_plugin.rs`, which runs it with a fake `claude`, not from running it on an account.

### A pinned plugin

`install.sh --version X.Y.Z` installs that release's CLI, adds the plugin's marketplace at the tag `vX.Y.Z`, installs the plugin from it, and stops with an error when Claude Code ends up with another version. From 1.3.13 on, each GitHub release also has an `install-pinned.sh` that does the same for its own version. The marketplace stays at that tag, so the two update commands keep the plugin at that release.

The installer never moves or removes a plugin or a marketplace that is already there. When the marketplace is not where the release you ask for needs it, it installs the CLI, leaves the plugin alone and prints the steps. Whenever you ask for a release and the plugin ends up at another version, or not installed for you, the installer exits with status 1, so a script can tell. To have a pinned plugin follow new releases again:

1. In `settings.json` in Claude Code's config folder (`~/.claude`, or `$CLAUDE_CONFIG_DIR`), delete `"ref"` from `extraKnownMarketplaces.safe-ai-skill.source`.
2. Run `claude plugin marketplace add https://github.com/solanabr/safe-ai-skill.git`.
3. Run `claude plugin update safe-ai-skill@safe-ai-skill`.

`install.sh` without a version prints these steps too when it finds a pinned marketplace.

## What to test

Your everyday work in a Solana project, in Claude Code. Codex and Grok Build are experimental, have known gaps and are outside the support contract ([SECURITY.md](../SECURITY.md#codex-opencode-and-grok-build-experimental)); try them after Claude Code, with the setup in [docs/adapters.md](adapters.md).

Grok Build, its Agents Window included, and Windows have not been run live: CI runs their tests (real `grok -p` turns against a local model, and the test suite on Windows), but they have not been tried in a real session. If you use them, you can help by testing there and reporting in [#87](https://github.com/solanabr/safe-ai-skill/issues/87) for Grok and [#83](https://github.com/solanabr/safe-ai-skill/issues/83) for Windows.

1. **Turn on the Solana rules.** They are off by default. Put `solana: on` in the project's `.safe-ai-skill/policy.yaml`, or install with `--solana` for every project.
2. **Work at Relaxed,** the default tier: build, test, deploy to devnet, run your scripts, use your MCP servers.
3. **Then at Medium.** `safe-ai-skill tier medium --project`, run in the project, raises its tier at once. Medium also denies the agent's reads of the project's `.env` files, among [other things](../README.md#firewall-tiers). Coming back down takes your confirmation code (below), which native Windows can't take: there, use WSL for this step.

`safe-ai-skill tier` prints the tier, whether the Solana rules are on, and the state of Claude Code's sandbox, which SafeAI turns on at every tier but Off where it can ([details](../README.md#the-sandbox-firewall)). Note each time SafeAI denies or asks about something you needed, and each time a command fails in the sandbox. Copy the reason it shows.

## What to report, and where

- **A false deny or ask, or any other bug:** open an issue with the [bug report form](https://github.com/solanabr/safe-ai-skill/issues/new?template=bug_report.yml). It asks for the versions, the tier, the Solana switch, the exact command or tool call, and the reason shown.
- **A way around a gate, or a leak of key material:** email tech@superteam.com.br, not a public issue. [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) says what to include.

Never put real keys, seed phrases or `.env` values in either. What [Known limits](../SECURITY.md#known-limits) lists is known already.

## Turning it off

If it gets in your way, report it, then:

- **The tier Off.** `safe-ai-skill tier off --project`, run in the project, turns the hooks off there. `safe-ai-skill tier off` does so in every project without a tier of its own, so use `--project` where you set one. Claude Code shows you an 8-digit code (at your next prompt, when you ran the command in a terminal), and the change takes effect when your next prompt is exactly `safe-ai-skill confirm <code>`, within 10 minutes. Confirming needs an interactive Claude Code session, and doesn't work on native Windows: use WSL. At Off SafeAI still guards its own files, and it takes its sandbox settings out of the project. `safe-ai-skill tier relaxed` (with `--project` if you used it) turns the hooks back on at once, and the next session start puts the sandbox back.
- **`SAFE_AI_SKILL_DISABLE=1`.** Start Claude Code with it in the environment (`SAFE_AI_SKILL_DISABLE=1 claude`) and the hooks are off, with no code. It is ignored with `SAFE_AI_SKILL_STRICT=1` or when the project's committed `.claude/settings.json` mentions it. Codex's hooks ignore it: there, choose the tier Off, confirmed in a Claude Code session, or take SafeAI's groups out of Codex's `hooks.json`.
- **Only the sandbox.** Pick No Sandbox in `/sandbox`. SafeAI leaves that choice alone.

A repository's `.safe-ai-skill/policy.yaml` and `SAFE_AI_SKILL_TIER` can only raise the tier: where one names a tier, the hooks act at that tier even after you choose Off.

## Removing it

Do this yourself, in your own terminal: an agent can't, since SafeAI refuses the uninstall when one tries.

1. **The sandbox settings.** In each project you used it in, run `safe-ai-skill firewall apply off --project` and confirm it with the code, as above. Otherwise its settings stay in `.claude/settings.local.json` ([why](tiers.md#taking-it-back)).
2. **Codex and other tools.** If you added SafeAI's hooks to Codex, take its groups out of `hooks.json`, since they start the program that step 5 deletes. For opencode and Grok Build, see [docs/adapters.md](adapters.md).
3. **The plugin.** `claude plugin list` shows which copy you have.
   - `safe-ai-skill@safe-ai-skill`: run `claude plugin uninstall safe-ai-skill@safe-ai-skill`, with `--scope project` or `--scope local` if you installed it that way. This also deletes its data: the tier, grants, pins and the audit log. `--keep-data` keeps them. `claude plugin marketplace remove safe-ai-skill` takes its catalog off the list as well.
   - `safe-ai-skill@stbr`: this copy came with solana-ai-kit, which relies on it. Turn it off instead, or remove the kit. If your `stbr` is SafeAI's own old marketplace, [Moving from `safe-ai-skill@stbr`](upgrading.md#moving-from-safe-ai-skillstbr) shows how to tell.
4. **Open sessions.** Restart them: they keep running the plugin until then.
5. **The command.** From `install.sh`: `rm ~/.local/bin/safe-ai-skill ~/.local/bin/safe-ai-skill-*`, or the same in the folder you gave as `SAFE_AI_SKILL_BIN_DIR`. From npm: `npm uninstall -g @stbr/safe-ai-skill`. From cargo: `cargo uninstall safe-ai-skill`.

What stays: `~/.safe-ai-skill/policy.yaml`, if you turned the Solana rules on for every project, and a project's own `.safe-ai-skill/` folder. Claude Code clears the plugin's files out of its cache by itself, two weeks later or more.
