# safe-ai-skill

A hook-based security firewall and supply-chain verifier for Claude Code skills,
MCPs and agents. Before a tool call runs, its hooks check the call's text against
a policy: destructive git commands, secret and credential reads, data leaving for
known exfiltration hosts, download-and-run, tampering with its own settings, and,
for Solana work, irreversible or value-moving on-chain actions (irreversible ones
such as `--final`, `program close` and `spl-token close|burn` are denied on
mainnet or any cluster not identified as localnet, devnet or testnet, and so is a
SOL transfer there). Credential stores and keypairs are read-denied at every tier;
the agent's raw reads of project `.env` files are denied from Medium
(`.env.production` from Relaxed), and commands that act on the machine (`sudo`,
`crontab`, `shutdown`, `mkfs`) are refused. The firewall takes a tier
(`off < relaxed < medium < high`) as an input; `off` turns the hooks off but for
the guard of the plugin's own files. A supply-chain verifier runs at every session
start above Off: it grades and pins the project's skill
packs, and blocks a pack that drifted (in place, never moved) until you approve
it.

This npm package installs the `safe-ai-skill` CLI binary (the same binary that backs
the Claude Code plugin). The plugin, which runs the hooks, is installed separately:
see [Claude Code plugin](#claude-code-plugin-the-hooks).

## Install

```bash
npm install -g @stbr/safe-ai-skill
# or
npx @stbr/safe-ai-skill <command>
```

The package is scoped (`@stbr/safe-ai-skill`); the installed CLI command is `safe-ai-skill`.

## Quick start

```bash
# Check a source before you install it: installs nothing, and prints an install
# command pinned to the commit or version it checked where it can (see the
# project README for what is and isn't checked)
safe-ai-skill add skill <owner/repo|url|dir>
safe-ai-skill add mcp <pkg|url|dir>
safe-ai-skill add repo <owner/repo|url|dir>

# List the commands, or print one command's usage
safe-ai-skill --help
safe-ai-skill help add

# Run the session sweep now: grade and pin the installed packs
safe-ai-skill verify

# Request approval of a blocked (drifted) pack after you reviewed it; confirm with
# the code safe-ai-skill shows you in Claude Code
safe-ai-skill verify approve <name>

# Show status: tier, live grants, spend, recent decisions
safe-ai-skill status

# Show or change the firewall tier (lowering needs your confirmation in Claude Code)
safe-ai-skill tier
safe-ai-skill tier high [--project]

# Verified install from a local skill directory or tarball (no network)
safe-ai-skill install --from <dir|tarball>
```

## Claude Code plugin (the hooks)

The hooks run from the Claude Code plugin, which needs Claude Code 2.1.295 or
newer. This package doesn't install it. The install script sets up the plugin
and the CLI together:

```bash
curl -fsSL https://raw.githubusercontent.com/solanabr/safe-ai-skill/main/install.sh | sh
```

Or install the plugin alone:

```bash
claude plugin marketplace add https://github.com/solanabr/safe-ai-skill.git
claude plugin install safe-ai-skill@safe-ai-skill
```

Once installed, the hooks run in every session, with no per-skill configuration.
What they can't catch is in the
[README](https://github.com/solanabr/safe-ai-skill/blob/main/README.md#security-model-and-limitations).
solana-ai-kit users already have the plugin through the kit and should not add
it again (the install script leaves it alone). If you installed `safe-ai-skill@stbr`, follow
the migration steps in [docs/upgrading.md](https://github.com/solanabr/safe-ai-skill/blob/main/docs/upgrading.md#moving-from-safe-ai-skillstbr)
before removing anything: the solana-ai-kit marketplace is also named `stbr`.

## How this package works

`postinstall` downloads the prebuilt `safe-ai-skill-<platform>` binary for your OS and
architecture from the GitHub Release matching this package version, verifies
its SHA-256 against the published `SHA256SUMS` file, and marks it executable.
The install fails loudly if the download or checksum verification fails — this
is a security tool; a broken silent install is unacceptable.

### When npm doesn't run the install script

npm 12 blocks the install scripts of packages you haven't approved. npm 11.16 and
later 11.x releases still run them and print a warning. `--ignore-scripts` skips
them on any version. In each case the first `safe-ai-skill` command does what
`postinstall` would have done: it downloads the binary from the same release,
checks it against the same `SHA256SUMS` and runs nothing on a mismatch. It needs
write access to the package's folder and the network once.

To let npm run the script at install time:

```bash
# Global install, this time only
npm install -g --allow-scripts=@stbr/safe-ai-skill @stbr/safe-ai-skill

# Global installs from now on (this replaces your allow-scripts list, so name the
# packages already on it too)
npm config set allow-scripts=@stbr/safe-ai-skill --location=user

# In a project: approve it, then run the script now if npm skipped it
npm install-scripts approve @stbr/safe-ai-skill
npm rebuild @stbr/safe-ai-skill
```

`npm install-scripts approve` writes to the project's `package.json`, so it
doesn't work for `npm install -g`. It approves the installed version only, so
approve again after an upgrade.

### Behind a proxy

Both downloads, by `postinstall` and by the first run, go through the proxy npm
uses for an https URL: npm's `https-proxy` setting, then its `proxy` setting,
then `https_proxy` or `HTTPS_PROXY`. Hosts in npm's `noproxy` setting, or else
in `no_proxy` or `NO_PROXY`, are reached directly. npm's settings count only
when npm runs the command (`postinstall`, `npx`); a plain `safe-ai-skill` run
reads the environment variables. `HTTP_PROXY` is not used, since every download
is https. This works on every supported Node version, without
`NODE_USE_ENV_PROXY`.

The proxy URL may be `http://` or `https://` and may carry credentials
(`http://user:password@proxy.example:3128`), which go to the proxy only. TLS
with GitHub runs inside the proxy's tunnel and checks GitHub's certificate as a
direct connection does, so a proxy that inspects TLS needs its CA certificate
in `NODE_EXTRA_CA_CERTS`.

Supported platforms: macOS arm64, macOS x64, Linux x64, Linux arm64, Windows x64
(also used on ARM). The Linux binaries are static (musl), so they run on any
distribution, Alpine included.

For unsupported platforms, install the same release from crates.io, where every
release from 1.3.1 on is published (the install error prints this command with
the package's version filled in):
```bash
cargo install safe-ai-skill --version <version> --locked
```

Or build from the matching release tag:
```bash
git clone --branch v1.3.11 https://github.com/solanabr/safe-ai-skill && cd safe-ai-skill
cargo install --locked --path crates/engine
```

## Further reading

- [GitHub repository](https://github.com/solanabr/safe-ai-skill)
- [README](https://github.com/solanabr/safe-ai-skill/blob/main/README.md)
- [Security policy](https://github.com/solanabr/safe-ai-skill/blob/main/SECURITY.md)
- [Firewall tiers](https://github.com/solanabr/safe-ai-skill/blob/main/docs/tiers.md)
