//! The per-tier rule tables: what `firewall apply <tier>` writes.
//!
//! Ported from ai-kit `.claude/bin/firewall.sh` at `main@72aca8c` (line numbers below are that
//! file's), restricted to the sandbox settings and deny rules below. The kit's `permissions.allow`
//! list and its other deny groups are not written: this writer only adds deny rules and
//! sandbox restrictions, and the other deny groups are hook verdicts in this engine.
//!
//! Departures from the kit, each by a decision already in force:
//! - `sandbox.enabled` is written `true` from Relaxed up and **never `false`**: at Off the key
//!   is removed instead of being set false (kit `plan()`, `"sandbox.enabled": not off`, l.1786).
//! - No domain's paths or tools are named here. The kit's Solana entries (the toolchain dirs,
//!   `surfpool` and `anchor test` outside the sandbox, the default wallet) are data
//!   ([`super::domain`]), added to these tables by [`plan`] through [`MachineInputs::domain`].
//!   The data denies writes to the default wallet at every tier, and its reads at Relaxed and Medium,
//!   where `solana`, `spl-token` and the deploys of `anchor` sign outside the sandbox (from Medium every
//!   keypair file beside it, as the kit closes them). The shared contract's `credentials.list` still marks
//!   `~/.config/solana/` `sb=never`. High's `~/` fence covers it too (kit behaviour).
//! - High writes the kit's `ASK_HIGH` (the Workflow tool, a Bash call with `dangerouslyDisableSandbox`)
//!   as `permissions.ask`, its project half of `DENY_SELF_PROTECTION` (the project's Claude Code settings,
//!   `.claude/security.json`, `.mcp.json`) as `Edit` denies, and closes the project's env files to
//!   sandboxed reads as the kit's `DENY_ENV_READ` does (user decisions for 1.3.7).
//! - `sandbox.failIfUnavailable` is written at High, where Claude Code has a sandbox for the OS
//!   at all: there it must not start without one (user decision 2026-12-02).
//! - `deniedDomains` comes from the shared `policy/shared/exfil-hosts.list` (seeded from the
//!   kit's `DOMAINS_*` groups, l.1638–1696) through [`crate::lists::exfil_hosts`].
//! - At Relaxed every other host is open ([`ALL_HOSTS`]), and the host credentials that the shared
//!   `credentials.list` closes from Medium are closed there too ([`closed_reads`]).

use std::path::Path;

use super::domain::SandboxData;
use super::json::Json;
use crate::policy::tier::Tier;

/// The rule-set version this engine ships. Bump whenever a tier's generated block changes in a
/// way an existing install needs; SessionStart re-applies a record below it.
///
/// - 1: first rule set (from kit rule set 10).
/// - 2: the repository's `.git` write carve-out is absolute ([`MachineInputs::git_dir`]), and
///   the project root is added absolute ([`MachineInputs::project_root`]) beside `"."` in
///   `allowWrite` and High's `allowRead`: relative entries anchor at the session's working
///   directory, not the repository root.
/// - 3: High sets `sandbox.failIfUnavailable`, the Solana carve-outs come from data, the logins of the cloud
///   CLIs are closed from Medium on, package managers reach their stores, Node uses the sandbox's network
///   ([`NODE_PROXY`]), on Linux and WSL2 cargo and git find nothing in their way ([`SB_CARGO_PARTS`],
///   `PROTECTED`), on a Mac programs see file changes ([`FILE_WATCHER`]), and at Relaxed daily commands that
///   can't work inside are let out or helped ([`excluded_at_relaxed`], [`OPEN_HOSTS`], [`OPENING_SCALARS`]).
/// - 4: at Relaxed every host is open but the denied ones ([`ALL_HOSTS`]), and the logins of git, npm, cargo, `gh`,
///   docker, kubectl and the cloud CLIs are closed as from Medium ([`closed_reads`]).
/// - 5: with the Solana rules on, Medium closes the wallet's keypair files and lets what signs with them out (the
///   Solana data); High asks before the Workflow tool and a Bash call outside the sandbox ([`HIGH_ASK`]), denies edits
///   of the project's Claude Code settings ([`HIGH_DENY_EDITS`]) and closes the project's env files
///   ([`SB_PROJECT_ENV`]).
pub const RULE_SET_VERSION: u32 = 5;

/// Entries an earlier rule set wrote that no tier writes now, per list: still owned, so a
/// record naming one removes it on the next apply. A Mac still has [`SB_CARGO`].
const RETIRED: &[(&str, &str)] = &[
    ("sandbox.filesystem.allowWrite", ".git"),
    ("sandbox.filesystem.allowWrite", "~/.cargo"),
    ("sandbox.filesystem.allowWrite", "~/.avm"),
    ("sandbox.filesystem.allowWrite", "~/.local/share/solana"),
];

/// The entries an earlier rule set wrote into the list `path` and no tier writes now, on some system at least.
pub fn retired(path: &str) -> impl Iterator<Item = &'static str> + '_ {
    RETIRED
        .iter()
        .filter(move |(p, _)| *p == path)
        .map(|(_, entry)| *entry)
}

/// `DENY_BASH_C` (l.1032–1034), written at High only (the kit: Medium and High, l.1747): a
/// skill's set-up line reaches Claude Code's permission rules only, never a hook.
pub const DENY_BASH_C: &[&str] = &["Bash(bash -c *)"];

/// The kit's `ASK_HIGH` (l.680), written at High only: a workflow can start many agents at once, and a
/// command the sandbox stopped can be retried outside it. Claude Code asks for a matching ask rule in every
/// permission mode, and before a matching allow rule.
pub const HIGH_ASK: &[&str] = &["Workflow", "Bash(dangerouslyDisableSandbox:true)"];

/// The project half of the kit's `DENY_SELF_PROTECTION` (l.617), written at High only: the agent may not
/// rewrite the settings that constrain it. The tamper gate reads the content of such an edit at every tier;
/// at High none passes, a new `permissions.allow` rule included.
pub const HIGH_DENY_EDITS: &[&str] = &[
    "Edit(/.claude/settings.json)",
    "Edit(/.claude/settings.local.json)",
    "Edit(/.claude/settings.*.json)",
    "Edit(/.claude/security.json)",
    "Edit(/.mcp.json)",
];

/// The project env files the kit's `DENY_ENV_READ` (l.747) names, closed to sandboxed reads at High: a build
/// there does not load them (High is for a repository whose own scripts should not see them). Templates and
/// `.env.schema` stay readable.
pub const SB_PROJECT_ENV: &[&str] = &[
    ".env",
    ".env.local",
    ".env.*.local",
    ".env.development",
    ".env.production",
    ".env.staging",
    ".env.test",
];

/// [`SB_PROJECT_ENV`] in the folder `dir` and every folder below it.
fn project_env(dir: &str) -> impl Iterator<Item = String> + '_ {
    let dir = dir.trim_end_matches('/');
    SB_PROJECT_ENV
        .iter()
        .flat_map(move |name| [format!("{dir}/{name}"), format!("{dir}/**/{name}")])
}

/// The generic part of `EXCLUDED_COMMANDS` (l.1393–1402), Relaxed and up (l.1777): git and gh
/// cannot authenticate inside the sandbox. This engine's own commands that use the state it keeps
/// under `~/.claude` cannot write it there (a request for a grant, say), nor read it at High. Each is
/// named, since others read or run what the project holds.
pub const EXCLUDED_COMMANDS: &[&str] = &[
    "git push *",
    "git pull *",
    "git fetch *",
    "gh pr *",
    "gh run *",
    "gh issue *",
    "safe-ai-skill allow *",
    "safe-ai-skill tier *",
    "safe-ai-skill firewall *",
    "safe-ai-skill session *",
    "safe-ai-skill status",
    "safe-ai-skill doctor",
];

/// The daily commands that can't work inside, and no form of them that can ([`excluded_at_relaxed`]).
const DAILY: &[&str] = &[
    // The socket of the daemon is closed.
    "docker *",
    "docker-compose *",
    // They write `.git/config`, `.git/hooks`, `.git/worktrees` or `.gitmodules`, which Claude Code's sandbox protects.
    "git branch -m *",
    "git branch -M *",
    "git branch -u *",
    "git branch --set-upstream-to*",
    "git clone *",
    "git config *",
    "git init *",
    "git remote *",
    "git submodule add *",
    "git submodule init *",
    "git submodule sync *",
    "git submodule update *",
    "git worktree add *",
    "git worktree move *",
    "git worktree prune *",
    "git worktree remove *",
    // They log in with what is closed inside: an SSH key, the keychain, `~/.aws`, or a login they have to renew.
    "git ls-remote *",
    "gh *",
    "aws *",
    "az *",
    "gcloud *",
    "terraform *",
    "kubectl *",
    "helm *",
    "ssh *",
    "scp *",
    "sftp *",
    // To or from a host: `host:/srv`, `host:www/`.
    "rsync *:*/*",
    // As `expo` below.
    "npx create-expo-app*",
    // They install programs for the user, into folders that are closed ([`SB_ON_THE_PATH`]).
    "brew *",
    "cargo install *",
    "cargo uninstall *",
    "cargo binstall *",
    "rustup self *",
    "rustup update *",
    // Inside they see and reach only what the same command has started. `lsof` says nothing then, as if a port were
    // free.
    "ps *",
    "pgrep *",
    "top *",
    "lsof *",
    "netstat *",
    "kill *",
    "killall *",
    "pkill *",
];

/// The same for tools that a project brings along, and [`RUNNERS`] start.
///
/// - `playwright`: no browser starts inside, and the download of one ends at a host that takes anybody's files.
/// - The others write, whenever they start, into the folder that holds the user's login.
const PROJECT_TOOLS: &[&str] = &["playwright", "expo", "vercel", "wrangler"];

/// What stands before one of [`PROJECT_TOOLS`].
const RUNNERS: &[&str] = &["", "npx ", "pnpm ", "pnpm exec ", "yarn ", "bunx "];

/// What runs outside the sandbox at Relaxed besides [`EXCLUDED_COMMANDS`]. It goes through Claude Code's permissions
/// like any command, which lets a line out only when entries cover every command in it.
pub fn excluded_at_relaxed() -> Vec<String> {
    let started = |tool| {
        RUNNERS
            .iter()
            .map(move |runner| format!("{runner}{tool} *"))
    };
    let daily = DAILY.iter().map(|c| (*c).to_string());
    daily
        .chain(PROJECT_TOOLS.iter().flat_map(started))
        .collect()
}

/// The service that tells a program on a Mac that a file has changed, at every tier. Without it a dev server goes on
/// with the old page or does not start, and `--watch` sees nothing. It gives names of files, not what is in them.
pub const FILE_WATCHER: &str = "com.apple.FSEvents";

/// Every host, at Relaxed. Without it a host nobody named asks, and is refused in auto mode and where nobody can
/// answer. Claude Code (2.1.330) takes it from `allowedDomains` in the local settings file and still refuses the hosts
/// of `deniedDomains`: those that take anybody's data, and Solana's RPC hosts.
pub const ALL_HOSTS: &str = "*";

/// The hosts a command reaches at Relaxed by name as well, should a Claude Code take [`ALL_HOSTS`] no more:
/// - what an install of packages talks to, downloads included: npm, Yarn, PyPI, crates.io and Go's modules;
/// - Google's fonts, which the build of a new Next.js project loads;
/// - the components of shadcn/ui;
/// - the Rust toolchain a project's `rust-toolchain.toml` names, which rustup loads at the first build (`anchor init`
///   writes such a file) into `~/.rustup`, which is open;
/// - GitHub, where a git dependency of cargo and the template of a new project come from. Its API host is one of
///   them: github.com takes a push with a token that a script brings along, and npm's registry takes a package, so
///   leaving it out would protect nothing.
pub const OPEN_HOSTS: &[&str] = &[
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "ui.shadcn.com",
    "static.rust-lang.org",
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// `SB_CREDENTIALS` (l.1467–1481) without the Solana wallet.
pub const SB_CREDENTIALS: &[&str] = &[
    "~/.ssh",
    "~/.gnupg",
    "~/.aws",
    "~/.claude/.credentials.json",
    "~/Library/Keychains",
    "/Library/Keychains",
    "~/.local/share/keyrings",
    "~/.gnome2/keyrings",
    "~/.password-store",
    "~/.config/1Password",
    "~/.config/Bitwarden",
    "~/.config/keepassxc",
];

/// `SB_HOST_CREDENTIALS` (l.1483–1494).
pub const SB_HOST_CREDENTIALS: &[&str] = &[
    "~/.netrc",
    "~/.git-credentials",
    "~/.npmrc",
    "~/.cargo/credentials",
    "~/.cargo/credentials.toml",
    "~/.docker/config.json",
    "~/.config/gh/hosts.yml",
    "~/.kube/config",
    "~/.pypirc",
    "~/.gem/credentials",
];

/// The logins of the cloud and infrastructure CLIs. The shared list closes them from Medium on, this block at every
/// tier, as [`SB_HOST_CREDENTIALS`].
pub const SB_CLOUD_LOGINS: &[&str] = &[
    "~/.azure",
    "~/.config/doctl",
    "~/.config/gcloud",
    "~/.config/helm",
    "~/.terraform.d/credentials.tfrc.json",
    "~/.vault-token",
];

/// `SB_BROWSER_STORES` (l.1496–1519).
pub const SB_BROWSER_STORES: &[&str] = &[
    "~/Library/Application Support/Google/Chrome",
    "~/Library/Application Support/BraveSoftware/Brave-Browser",
    "~/Library/Application Support/Microsoft Edge",
    "~/Library/Application Support/Firefox",
    "~/Library/Application Support/Chromium",
    "~/Library/Application Support/Vivaldi",
    "~/Library/Application Support/Arc",
    "~/Library/Application Support/com.operasoftware.Opera",
    "~/.config/google-chrome",
    "~/.config/BraveSoftware/Brave-Browser",
    "~/.config/microsoft-edge",
    "~/.mozilla/firefox",
    "~/.config/chromium",
    "~/.config/vivaldi",
    "~/.config/opera",
    "~/AppData/Local/Google/Chrome/User Data",
    "~/AppData/Local/BraveSoftware/Brave-Browser/User Data",
    "~/AppData/Local/Microsoft/Edge/User Data",
    "~/AppData/Roaming/Mozilla/Firefox",
    "~/AppData/Local/Chromium/User Data",
    "~/AppData/Local/Vivaldi/User Data",
    "~/AppData/Roaming/Opera Software",
];

/// `SB_PERSISTENCE` (l.1521–1539).
pub const SB_PERSISTENCE: &[&str] = &[
    "~/.cargo/config.toml",
    "~/.cargo/config",
    "~/.gitconfig",
    "~/.config/git/config",
    "~/.zshenv",
    "~/.zshrc",
    "~/.zprofile",
    "~/.zlogin",
    "~/.bashrc",
    "~/.bash_profile",
    "~/.profile",
    "~/.config/fish/config.fish",
    "~/.config/fish/conf.d",
    "~/Library/LaunchAgents",
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "~/.config/autostart",
];

/// What puts programs on the `PATH`: the folder cargo installs into, what a shell reads at its start to find it, and
/// the lists of what is installed there, without which `cargo install` ends before it compiles.
///
/// `git push`, `gh` and others leave the sandbox by themselves. A program that a command inside had put before them on
/// the `PATH` would run outside in their place. The kit opens the whole of `~/.cargo`, and a closed name counts there too.
pub const SB_ON_THE_PATH: &[&str] = &[
    "~/.cargo/bin",
    "~/.cargo/env",
    "~/.cargo/env.fish",
    "~/.cargo/env.nu",
    "~/.cargo/env.tcsh",
    "~/.cargo/.crates.toml",
    "~/.cargo/.crates2.json",
];

/// `SB_HISTORY` (l.1541–1552).
pub const SB_HISTORY: &[&str] = &[
    "~/.zsh_history",
    "~/.zhistory",
    "~/.bash_history",
    "~/.local/share/fish/fish_history",
    "~/.config/fish/fish_history",
    "~/.python_history",
    "~/.node_repl_history",
    "~/.psql_history",
    "~/.sqlite_history",
    "~/.lesshst",
];

/// `SB_POLICY_FILES` (l.1554–1558).
pub const SB_POLICY_FILES: &[&str] = &[
    "~/.claude/settings.json",
    "~/.claude/settings.local.json",
    "/Library/Application Support/ClaudeCode/managed-settings.json",
];

/// What Claude Code's sandbox keeps commands from writing in the folder a session starts in, besides
/// [`PROTECTED_ABOVE`]. On Linux and WSL2 it holds the place of a name the project lacks for as long as a command runs,
/// and what it puts there is a device to the command: `git status` lists it, and `git add -A` stops at the first
/// (<https://github.com/anthropics/claude-code/issues/78419>). Where another closed path lies beneath the name, it puts
/// an empty folder there instead, and git passes over that. So [`folders_in_place`] closes one beneath each.
const PROTECTED: &[&str] = &[
    ".bash_profile",
    ".bashrc",
    ".gitconfig",
    ".gitmodules",
    ".idea",
    ".profile",
    ".ripgreprc",
    ".vscode",
    ".zprofile",
    ".zshrc",
];

/// What it keeps them from writing in the folders above that one too. `.claude/settings.json` is left out: Claude Code
/// takes the end of a folder there for a deletion of the shared settings, after every command.
const PROTECTED_ABOVE: &[&str] = &[
    ".mcp.json",
    ".claude/agents",
    ".claude/commands",
    ".claude/hooks",
    ".claude/launch.json",
    ".claude/loop.md",
    ".claude/output-styles",
    ".claude/routines",
    ".claude/scheduled_tasks.json",
    ".claude/skills",
    ".claude/workflows",
];

/// The paths beneath the names above, for the session's folder and for the project's root. They close nothing that
/// isn't closed already. Two levels down, so that even in a folder Claude Code doesn't protect a folder is put.
fn folders_in_place(root: Option<&str>) -> Vec<String> {
    let here = PROTECTED.iter().chain(PROTECTED_ABOVE);
    let above = root.into_iter().flat_map(|root| {
        let names = PROTECTED_ABOVE.iter();
        names.map(move |name| format!("{root}/{name}/empty/folder"))
    });
    here.map(|name| format!("./{name}/empty/folder"))
        .chain(above)
        .collect()
}

/// cargo's folder on a Mac, as the kit has it. Its configuration, its logins and the programs it installs are closed by
/// name.
pub const SB_CARGO: &[&str] = &["~/.cargo"];

/// The parts of it that a build writes, for Linux and WSL2. There the sandbox puts a device over a closed file that
/// doesn't exist, where the folder is open, and no cargo command starts with one in place of `config.toml`. What
/// `cargo install` writes stays closed.
pub const SB_CARGO_PARTS: &[&str] = &[
    "~/.cargo/registry",
    "~/.cargo/git",
    "~/.cargo/.package-cache",
    "~/.cargo/.package-cache-mutate",
];

/// `SB_TOOLCHAIN_WRITE` (l.1568–1579), the generic toolchains, and what the kit leaves out: where package
/// managers keep what they download, without the programs they install. cargo's comes before them ([`SB_CARGO`]).
///
/// - The caches of bun and Yarn 4.
/// - pnpm's store. On macOS that takes its whole home, closed again by name ([`SB_PNPM_CLOSED`]): pnpm uses the
///   store only when it can link a file right beside it. On Linux patterns don't work for writes.
/// - The lock file `uvx` takes, and the file it keeps beside that one.
/// - Go's modules and their checksums.
/// - What `create-next-app` was last answered, on macOS and on Linux. It gives up when it can't write that.
pub const SB_TOOLCHAIN_WRITE: &[&str] = &[
    "~/.rustup",
    "~/.cache",
    "~/.npm",
    "~/Library/Caches",
    "~/.bun/install/cache",
    "~/.yarn/berry",
    "~/Library/pnpm",
    "~/.local/share/pnpm/store",
    "~/.local/share/uv/tools/.lock",
    "~/.local/share/uv/tools/.gitignore",
    "~/go/pkg",
    "~/Library/Preferences/create-next-app-nodejs",
    "~/.config/create-next-app-nodejs",
];

/// What stays closed in pnpm's home on macOS: the programs it installs and, up to pnpm 10, their launchers,
/// which are on the `PATH`. That is every name that starts neither with `sto`, as the store does, nor with `_`,
/// as pnpm's temporary files do. Letter case does not count.
pub const SB_PNPM_CLOSED: &[&str] = &[
    "~/Library/pnpm/[.+0-9@a-rt-z-]*",
    "~/Library/pnpm/s[.+0-9_a-su-z-]*",
    "~/Library/pnpm/st[.+0-9_a-np-z-]*",
];

/// `SB_TEMP` (l.1584): absolute only, since a project-settings entry resolves against the root.
pub const SB_TEMP: &[&str] = &["/tmp", "/private/tmp", "/var/folders"];

/// `SB_TOOLCHAIN_READ` (l.1595–1630), the generic toolchains: each root in a glob-free and a
/// `/**` spelling.
pub const SB_TOOLCHAIN_READ: &[&str] = &[
    "~/.cargo/registry",
    "~/.cargo/registry/**",
    "~/.cargo/git",
    "~/.cargo/git/**",
    "~/.cargo/bin",
    "~/.cargo/bin/**",
    "~/.cargo/env",
    "~/.rustup",
    "~/.rustup/**",
    "~/.npm",
    "~/.npm/**",
    "~/.nvm",
    "~/.nvm/**",
    "~/.bun",
    "~/.bun/**",
    "~/.local/share/pnpm",
    "~/.local/share/pnpm/**",
    "~/Library/pnpm",
    "~/Library/pnpm/**",
    "~/.yarn/berry",
    "~/.yarn/berry/**",
    "~/Library/Caches",
    "~/Library/Caches/**",
];

/// The Medium `denyRead` extras (l.1851–1858) minus the Solana ones (module docs).
pub const MEDIUM_DENY_READ_EXTRA: &[&str] =
    &["~/.claude/projects/**/*.jsonl", "~/.claude/history.jsonl"];

/// High's read fence (l.1862).
pub const HIGH_FENCE: &[&str] = &["~/"];

/// The list settings this writer manages, in write order.
pub const LISTS: &[&str] = &[
    "permissions.deny",
    "permissions.ask",
    "sandbox.excludedCommands",
    "sandbox.network.allowedDomains",
    "sandbox.network.allowMachLookup",
    "sandbox.network.allowUnixSockets",
    "sandbox.network.deniedDomains",
    "sandbox.filesystem.denyRead",
    "sandbox.filesystem.allowRead",
    "sandbox.filesystem.denyWrite",
    "sandbox.filesystem.allowWrite",
];

/// The [`LISTS`] whose entries restrict; the entries of the others are carve-outs.
pub const RESTRICTING_LISTS: &[&str] = &[
    "permissions.deny",
    "permissions.ask",
    "sandbox.network.deniedDomains",
    "sandbox.filesystem.denyRead",
    "sandbox.filesystem.denyWrite",
];

/// Tells Node to go through the proxy that the sandbox hands to every command, as other programs do by themselves.
/// Node 22.21, 24.5 and later know it. Without it `fetch` and `https` reach no host at all.
pub const NODE_PROXY: &str = "env.NODE_USE_ENV_PROXY";

/// The switch that turns Claude Code's sandbox on.
pub const ENABLED: &str = "sandbox.enabled";

/// The scalar settings this writer manages. Each is only ever written with one value ([`scalar_value`]).
pub const SCALARS: &[&str] = &[
    ENABLED,
    "sandbox.network.allowLocalBinding",
    "sandbox.enableWeakerNetworkIsolation",
    "sandbox.failIfUnavailable",
    "permissions.blockReadsOutsideWorkingDirectories",
    NODE_PROXY,
];

/// The ones of [`SCALARS`] that restrict nothing: any other value is the user's to choose.
///
/// - Local servers have to bind.
/// - On a Mac, programs written in Go check a certificate through the system's trust service.
/// - [`NODE_PROXY`].
pub const OPENING_SCALARS: &[&str] = &[
    "sandbox.network.allowLocalBinding",
    "sandbox.enableWeakerNetworkIsolation",
    NODE_PROXY,
];

/// What the block writes for the scalar `path`: `true`, and the text `1` for the variable.
pub fn scalar_value(path: &str) -> Json {
    match path {
        NODE_PROXY => Json::Str("1".to_string()),
        _ => Json::Bool(true),
    }
}

/// Whether `doc` holds the scalar `path` as the block writes it.
pub fn holds_scalar(doc: &Json, path: &str) -> bool {
    doc.at(path) == Some(&scalar_value(path))
}

/// The scalar `path` with its value, as messages show it.
pub fn shown_scalar(path: &str) -> String {
    match path {
        NODE_PROXY => format!("{path}: \"1\""),
        _ => format!("{path}: true"),
    }
}

/// What one tier generates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// `(list path, entries)` for each of [`LISTS`], in that order.
    pub lists: Vec<(&'static str, Vec<String>)>,
    /// The [`SCALARS`] this tier sets; the rest it leaves unset.
    pub scalars: Vec<&'static str>,
}

impl Block {
    /// The entries generated for `path`.
    pub fn list(&self, path: &str) -> &[String] {
        self.lists
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[])
    }
}

/// Machine-specific inputs to a block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineInputs {
    /// The git directory of the checkout, absolute (a relative sandbox path anchors at the
    /// session's working directory, which may be a subdirectory of the repository).
    pub git_dir: Option<String>,
    /// The directory holding the settings file (the repository root), absolute. `"."` stays
    /// beside it: it is the session's own working directory, which for a linked worktree
    /// outside the main checkout is not under this root.
    pub project_root: Option<String>,
    /// The domain carve-outs in force ([`super::domain`]).
    pub domain: SandboxData,
    /// Whether Claude Code has a sandbox for this OS ([`crate::sandbox::os_has_sandbox`]).
    pub sandbox_os: bool,
    /// Whether this is a Mac.
    pub macos: bool,
    /// Claude Code's temp folder ([`super::claude_temp`]). On a Mac it is open to Unix sockets at Relaxed: `tsx`
    /// puts the one it talks to itself over there, also behind `npm run dev`.
    pub claude_temp: Option<String>,
}

/// The paths no tier lets a sandboxed command write: credentials, host tokens, browser stores,
/// persistence files, histories and Claude Code's settings files. No domain carve-out may
/// cover one of them.
pub fn protected_paths() -> impl Iterator<Item = &'static str> {
    [
        SB_CREDENTIALS,
        SB_HOST_CREDENTIALS,
        SB_BROWSER_STORES,
        SB_PERSISTENCE,
        SB_ON_THE_PATH,
        SB_HISTORY,
        SB_POLICY_FILES,
    ]
    .into_iter()
    .flatten()
    .copied()
}

/// The credential stores some tier closes to sandboxed reads: what no read carve-out may open.
pub fn protected_reads() -> impl Iterator<Item = &'static str> {
    [
        SB_CREDENTIALS,
        SB_HOST_CREDENTIALS,
        SB_CLOUD_LOGINS,
        SB_BROWSER_STORES,
        SB_HISTORY,
    ]
    .into_iter()
    .flatten()
    .copied()
}

/// The credential stores of [`protected_reads`] that `tier` closes to sandboxed reads: all of them at every tier
/// with a sandbox. The shared list closes the host credentials from Medium; Relaxed opens every host
/// ([`ALL_HOSTS`]), so what is read inside could go anywhere.
pub fn closed_reads(tier: Tier) -> Vec<&'static str> {
    match tier {
        Tier::Off => Vec::new(),
        Tier::Relaxed | Tier::Medium | Tier::High => protected_reads().collect(),
    }
}

/// The index of `path` in [`LISTS`] (and so in [`Block::lists`]).
fn idx(path: &str) -> usize {
    LISTS.iter().position(|p| *p == path).unwrap_or(0)
}

fn push_all<S: AsRef<str>>(out: &mut Vec<String>, items: &[S]) {
    for item in items.iter().map(AsRef::as_ref) {
        if !out.iter().any(|e| e == item) {
            out.push(item.to_string());
        }
    }
}

/// The block for `tier` (kit `plan()`, l.1714–1879, within this writer's items). `domains` is
/// the exfil host list for the tier ([`crate::lists::exfil_hosts`]); the domain carve-outs of
/// `machine` follow the generic entries of their list.
pub fn plan(tier: Tier, domains: &[&str], machine: &MachineInputs) -> Block {
    let mut lists: Vec<(&'static str, Vec<String>)> =
        LISTS.iter().map(|p| (*p, Vec::new())).collect();
    if tier == Tier::Off {
        return Block {
            lists,
            scalars: Vec::new(),
        };
    }
    let relaxed = tier == Tier::Relaxed;
    let medium_up = tier >= Tier::Medium;
    let high = tier == Tier::High;

    // High only (user decision 2026-10-26); the kit also denies it at Medium.
    let i = idx("permissions.deny");
    if high {
        push_all(&mut lists[i].1, DENY_BASH_C);
        push_all(&mut lists[i].1, HIGH_DENY_EDITS);
        let j = idx("permissions.ask");
        push_all(&mut lists[j].1, HIGH_ASK);
    }

    let domain = &machine.domain;
    let i = idx("sandbox.excludedCommands");
    push_all(&mut lists[i].1, EXCLUDED_COMMANDS);
    if relaxed {
        push_all(&mut lists[i].1, &excluded_at_relaxed());
        let j = idx("sandbox.network.allowedDomains");
        push_all(&mut lists[j].1, &[ALL_HOSTS]);
        push_all(&mut lists[j].1, OPEN_HOSTS);
        push_all(&mut lists[j].1, &domain.allow_domains);
    }
    if machine.macos {
        let j = idx("sandbox.network.allowMachLookup");
        push_all(&mut lists[j].1, &[FILE_WATCHER]);
    }
    if machine.macos && relaxed {
        let j = idx("sandbox.network.allowUnixSockets");
        push_all(&mut lists[j].1, machine.claude_temp.as_slice());
    }
    push_all(&mut lists[i].1, &domain.exclude_commands_at(tier));
    if relaxed {
        push_all(&mut lists[i].1, &domain.exclude_at_relaxed);
    }
    if tier == Tier::Medium {
        push_all(&mut lists[i].1, &domain.exclude_at_medium);
    }

    let i = idx("sandbox.network.deniedDomains");
    push_all(&mut lists[i].1, domains);
    push_all(&mut lists[i].1, &domain.deny_domains_at(tier));

    let i = idx("sandbox.filesystem.denyWrite");
    push_all(&mut lists[i].1, &protected_paths().collect::<Vec<_>>());
    push_all(&mut lists[i].1, SB_PNPM_CLOSED);
    push_all(&mut lists[i].1, SB_CLOUD_LOGINS);
    push_all(&mut lists[i].1, &domain.deny_write_at(tier));
    if machine.sandbox_os && !machine.macos {
        let in_place = folders_in_place(machine.project_root.as_deref());
        push_all(&mut lists[i].1, &in_place);
    }

    let i = idx("sandbox.filesystem.allowWrite");
    push_all(&mut lists[i].1, &["."]);
    push_all(&mut lists[i].1, machine.project_root.as_slice());
    push_all(&mut lists[i].1, SB_TEMP);
    let cargo = if machine.macos {
        SB_CARGO
    } else {
        SB_CARGO_PARTS
    };
    push_all(&mut lists[i].1, cargo);
    push_all(&mut lists[i].1, SB_TOOLCHAIN_WRITE);
    push_all(&mut lists[i].1, &domain.allow_write_at(tier));
    push_all(&mut lists[i].1, machine.git_dir.as_slice());

    let i = idx("sandbox.filesystem.denyRead");
    push_all(&mut lists[i].1, SB_CREDENTIALS);
    push_all(&mut lists[i].1, SB_BROWSER_STORES);
    push_all(&mut lists[i].1, SB_HISTORY);
    push_all(&mut lists[i].1, SB_HOST_CREDENTIALS);
    push_all(&mut lists[i].1, SB_CLOUD_LOGINS);
    if medium_up {
        push_all(&mut lists[i].1, MEDIUM_DENY_READ_EXTRA);
    }
    push_all(&mut lists[i].1, &domain.deny_read_at(tier));
    if relaxed {
        push_all(&mut lists[i].1, &domain.deny_read_at_relaxed);
    }
    if high {
        push_all(&mut lists[i].1, HIGH_FENCE);
        let dirs = std::iter::once(".").chain(machine.project_root.as_deref());
        let env: Vec<String> = dirs.flat_map(project_env).collect();
        push_all(&mut lists[i].1, &env);
        let j = idx("sandbox.filesystem.allowRead");
        push_all(&mut lists[j].1, &["."]);
        push_all(&mut lists[j].1, machine.project_root.as_slice());
        push_all(&mut lists[j].1, SB_TEMP);
        push_all(&mut lists[j].1, SB_TOOLCHAIN_READ);
        push_all(&mut lists[j].1, &domain.allow_read_entries());
        // A submodule's, say: the project root does not cover it.
        let outside = |git: &&String| {
            let root = machine.project_root.as_deref().unwrap_or_default();
            !Path::new(git.as_str()).starts_with(root)
        };
        push_all(
            &mut lists[j].1,
            machine.git_dir.as_ref().filter(outside).as_slice(),
        );
    }

    let mut scalars = vec!["sandbox.enabled", "sandbox.network.allowLocalBinding"];
    if relaxed && machine.macos {
        scalars.push("sandbox.enableWeakerNetworkIsolation");
    }
    if high {
        if machine.sandbox_os {
            scalars.push("sandbox.failIfUnavailable");
        }
        scalars.push("permissions.blockReadsOutsideWorkingDirectories");
    }
    scalars.push(NODE_PROXY);
    Block { lists, scalars }
}

/// Every string some tier can write into `path` on this machine (the ownership test for a
/// recorded entry: a record names an entry, and only an entry some tier emits is removed).
pub fn emittable(path: &str, domains_high: &[&str], machine: &MachineInputs) -> Vec<String> {
    let mut out = Vec::new();
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        for e in plan(tier, domains_high, machine).list(path) {
            if !out.contains(e) {
                out.push(e.clone());
            }
        }
    }
    for e in retired(path) {
        if !out.iter().any(|o| o == e) {
            out.push(e.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::SbTier;

    const D: &[&str] = &["webhook.site"];

    #[test]
    fn off_generates_nothing() {
        let b = plan(Tier::Off, D, &MachineInputs::default());
        assert!(b.lists.iter().all(|(_, v)| v.is_empty()));
        assert!(b.scalars.is_empty());
    }

    #[test]
    fn the_stores_a_tier_closes_are_in_its_block() {
        let all: Vec<&str> = protected_reads().collect();
        for tier in Tier::ALL {
            let block = plan(tier, D, &MachineInputs::default());
            let deny_read = block.list("sandbox.filesystem.denyRead");
            let closed = closed_reads(tier);
            for store in &all {
                let is_closed = deny_read.iter().any(|d| d == store);
                assert_eq!(closed.contains(store), is_closed, "{store} at {tier:?}");
            }
        }
        assert_eq!(closed_reads(Tier::High), all);
    }

    #[test]
    fn tier_matrix() {
        let m = MachineInputs {
            domain: super::super::domain::builtin().clone(),
            ..MachineInputs::default()
        };
        let r = plan(Tier::Relaxed, D, &m);
        let md = plan(Tier::Medium, D, &m);
        let h = plan(Tier::High, D, &m);
        assert!(r.list("permissions.deny").is_empty());
        assert!(md.list("permissions.deny").is_empty());
        let mut deny = vec!["Bash(bash -c *)"];
        deny.extend(HIGH_DENY_EDITS);
        assert_eq!(h.list("permissions.deny"), deny);
        // High asks before a workflow and before a command outside the sandbox.
        assert!(r.list("permissions.ask").is_empty() && md.list("permissions.ask").is_empty());
        assert_eq!(
            h.list("permissions.ask"),
            ["Workflow", "Bash(dangerouslyDisableSandbox:true)"]
        );
        assert!(r.list("sandbox.filesystem.allowRead").is_empty());
        assert!(h
            .list("sandbox.filesystem.denyRead")
            .contains(&"~/".to_string()));
        assert!(!md
            .list("sandbox.filesystem.denyRead")
            .contains(&"~/".to_string()));
        for b in [&r, &md, &h] {
            for login in ["~/.npmrc", "~/.config/gh/hosts.yml", "~/.config/gcloud"] {
                assert!(b
                    .list("sandbox.filesystem.denyRead")
                    .contains(&login.to_string()));
                assert!(b
                    .list("sandbox.filesystem.denyWrite")
                    .contains(&login.to_string()));
            }
        }
        assert!(!r
            .list("sandbox.filesystem.denyRead")
            .contains(&"~/.claude/history.jsonl".to_string()));
        assert!(h
            .scalars
            .contains(&"permissions.blockReadsOutsideWorkingDirectories"));
        assert!(!md
            .scalars
            .contains(&"permissions.blockReadsOutsideWorkingDirectories"));
        // At Relaxed and Medium `solana` and `anchor` sign outside the sandbox, which closes the
        // wallet, and from Medium every keypair file beside it; High's fence closes it too.
        let wallet = |b: &Block| -> Vec<String> {
            let dr = b.list("sandbox.filesystem.denyRead").iter();
            dr.filter(|e| e.starts_with("~/.config/solana"))
                .cloned()
                .collect()
        };
        assert_eq!(wallet(&r), ["~/.config/solana/id.json"]);
        let keypairs = ["~/.config/solana/*.json", "~/.config/solana/id.json"];
        assert_eq!(wallet(&md), keypairs);
        assert_eq!(wallet(&h), keypairs);
        let out = |b: &Block, c: &str| b.list("sandbox.excludedCommands").iter().any(|e| e == c);
        for signer in [
            "solana *",
            "spl-token *",
            "anchor deploy*",
            "anchor upgrade*",
            "anchor idl init*",
            "anchor idl upgrade*",
            "anchor idl write-buffer*",
            "anchor idl set-buffer*",
            "anchor idl set-authority*",
            "anchor idl close*",
            "anchor idl erase-authority*",
        ] {
            assert!(out(&r, signer) && out(&md, signer), "{signer}");
            assert!(!out(&h, signer), "{signer}");
        }
        // `anchor idl build` compiles and `anchor migrate` runs the project's script: inside.
        for b in [&r, &md, &h] {
            let excluded = b.list("sandbox.excludedCommands");
            for kept in ["anchor idl build", "anchor migrate"] {
                let lets_out = excluded.iter().any(|p| match p.strip_suffix('*') {
                    Some(start) => kept.starts_with(start),
                    None => kept == p,
                });
                assert!(!lets_out, "{kept}");
            }
        }
        // What Relaxed alone lets out stays inside at Medium.
        for daily in ["avm *", "anchor localnet*", "docker *"] {
            assert!(out(&r, daily) && !out(&md, daily), "{daily}");
        }
        // High closes the project's env files to sandboxed reads, here and below, in the session's
        // folder and at the root; templates stay open.
        let rooted = MachineInputs {
            project_root: Some("/w/app".to_string()),
            ..m.clone()
        };
        let high = plan(Tier::High, D, &rooted);
        let read = high.list("sandbox.filesystem.denyRead");
        for env in ["./.env", "./**/.env", "/w/app/.env", "/w/app/**/.env.local"] {
            assert!(read.iter().any(|e| e == env), "{env}");
        }
        assert!(!read.iter().any(|e| e.contains(".env.example")));
        for b in [&r, &md] {
            let read = b.list("sandbox.filesystem.denyRead");
            assert!(!read.iter().any(|e| e.contains(".env")));
        }
        for b in [&r, &md, &h] {
            assert!(b
                .list("sandbox.filesystem.denyWrite")
                .contains(&"~/.config/solana/id.json".to_string()));
        }
    }

    /// The shared list names the lowest tier whose sandbox keeps commands from each store. Relaxed keeps them from
    /// the logins that the list closes from Medium as well: with every host open, a login read inside could go anywhere.
    #[test]
    fn the_shared_credential_stores_are_closed_from_their_tier_on() {
        let mut checked = 0;
        for store in crate::lists::credentials().unwrap() {
            let from = match store.sb {
                SbTier::Relaxed | SbTier::Medium => Tier::Relaxed,
                SbTier::High => Tier::High,
                SbTier::Never => continue,
            };
            // A store inside a browser's profile is closed with the profile.
            if store.exception || store.glob.starts_with("**/") {
                continue;
            }
            let path = store
                .glob
                .replace("${CLAUDE_CONFIG_DIR:-~/.claude}", "~/.claude");
            let path = path.trim_end_matches('/');
            for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
                let block = plan(tier, D, &MachineInputs::default());
                let closed = |list: &str| block.list(list).iter().any(|e| e == path);
                assert_eq!(
                    closed("sandbox.filesystem.denyRead"),
                    tier >= from,
                    "{path} at {tier:?}"
                );
                if tier >= from {
                    assert!(closed("sandbox.filesystem.denyWrite"), "{path} at {tier:?}");
                }
            }
            checked += 1;
        }
        assert!(checked > 40, "{checked}");
    }

    /// Whether a sandbox pattern that is one name long fits `name`. A set has characters and ranges, and can't
    /// be negated.
    fn fits(pattern: &str, name: &str) -> bool {
        let (Some(p), Some(n)) = (pattern.chars().next(), name.chars().next()) else {
            return pattern.is_empty() && name.is_empty() || pattern == "*";
        };
        let rest = &name[n.len_utf8()..];
        if pattern == "*" {
            return true;
        }
        let Some((set, after)) = pattern.strip_prefix('[').and_then(|p| p.split_once(']')) else {
            return p == n && fits(&pattern[p.len_utf8()..], rest);
        };
        let set: Vec<char> = set.chars().collect();
        let mut at = 0;
        let mut is_member = false;
        while let Some(from) = set.get(at) {
            let to = set.get(at + 2).filter(|_| set[at + 1] == '-');
            is_member |= (*from..=*to.unwrap_or(from)).contains(&n);
            at += if to.is_some() { 3 } else { 1 };
        }
        is_member && fits(after, rest)
    }

    /// A package manager that can't write what it keeps in the user's home refuses a project that was installed
    /// from there. The programs it has installed for the user run outside the sandbox.
    #[test]
    fn package_managers_reach_their_stores_but_no_installed_program() {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let block = plan(tier, D, &MachineInputs::default());
            let list = |name: &str| block.list(&format!("sandbox.filesystem.{name}"));
            let has = |name: &str, path: &str| list(name).iter().any(|entry| entry == path);
            for store in [
                "~/.npm",
                "~/.bun/install/cache",
                "~/.yarn/berry",
                "~/Library/pnpm",
                "~/.local/share/pnpm/store",
                "~/.local/share/uv/tools/.lock",
            ] {
                assert!(has("allowWrite", store), "{store} at {tier:?}");
            }
            for store in [
                "~/.npm",
                "~/.yarn/berry",
                "~/Library/pnpm",
                "~/.local/share/pnpm",
            ] {
                let is_open = has("allowRead", store) && has("allowRead", &format!("{store}/**"));
                assert_eq!(is_open, tier == Tier::High, "{store} at {tier:?}");
            }
            let is_closed = |name: &str| {
                let in_pnpm = list("denyWrite")
                    .iter()
                    .filter_map(|e| e.strip_prefix("~/Library/pnpm/"));
                // Letter case does not count for the sandbox.
                in_pnpm
                    .into_iter()
                    .any(|pattern| fits(pattern, &name.to_lowercase()))
            };
            for name in [
                ".tools", "bin", "global", "vercel", "serve", "stripe", "git", "sh", "SH", "ssh",
                "stat", "7z", "@x", "+x", "-x",
            ] {
                assert!(is_closed(name), "{name} at {tier:?}");
            }
            for name in ["store", "_tmp_52_a1b2"] {
                assert!(!is_closed(name), "{name} at {tier:?}");
            }
        }
    }

    /// On Linux and WSL2 the sandbox puts a device over a closed file that doesn't exist, where the folder is open. A
    /// program that looks for the file then can't go on: no cargo command starts with one in place of `config.toml`.
    #[test]
    fn on_linux_no_closed_file_lies_in_an_open_folder() {
        let m = MachineInputs {
            domain: super::super::domain::builtin().clone(),
            ..MachineInputs::default()
        };
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let block = plan(tier, D, &m);
            let open = block.list("sandbox.filesystem.allowWrite");
            let in_open = |closed: &&String| {
                open.iter().any(|o| {
                    o.starts_with("~/") && closed.as_str() != o && Path::new(closed).starts_with(o)
                })
            };
            let closed = block.list("sandbox.filesystem.denyWrite").iter();
            let found: Vec<&String> = closed
                .filter(|e| !e.starts_with("~/Library/"))
                .filter(in_open)
                .collect();
            // Who looks for the wallet needs it, and says so without it as well. Solana's installer runs outside.
            let without_trouble = [
                "~/.config/solana/id.json",
                "~/.config/solana/install/config.yml",
            ];
            assert_eq!(found, without_trouble, "{tier:?}");
        }
    }

    /// On Linux and WSL2 the sandbox holds the place of a protected name that the project lacks, and git stops at what it
    /// holds it with, unless that is a folder.
    #[test]
    fn git_passes_over_the_names_the_sandbox_protects() {
        let closed = |tier, sandbox_os, macos| {
            let m = MachineInputs {
                project_root: Some("/repo".into()),
                sandbox_os,
                macos,
                ..MachineInputs::default()
            };
            let block = plan(tier, D, &m);
            let added = |e: &&String| e.ends_with("/empty/folder");
            let list = block.list("sandbox.filesystem.denyWrite").iter();
            list.filter(added).cloned().collect::<Vec<_>>()
        };
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let on_linux = closed(tier, true, false);
            let has = |entry: &str| on_linux.iter().any(|e| e == entry);
            for name in [
                ".bashrc",
                ".gitmodules",
                ".vscode",
                ".mcp.json",
                ".claude/agents",
                ".claude/loop.md",
            ] {
                assert!(has(&format!("./{name}/empty/folder")), "{name} at {tier:?}");
            }
            // Claude Code protects its own files above the session's folder as well.
            assert!(has("/repo/.mcp.json/empty/folder"));
            assert!(has("/repo/.claude/workflows/empty/folder"));
            assert!(!has("/repo/.bashrc/empty/folder"));
            // It would take the folder for a change of the settings, after every command.
            assert!(!on_linux.iter().any(|e| e.contains("settings")));
            assert_eq!(closed(tier, true, true), [""; 0], "a Mac makes none");
            assert_eq!(closed(tier, false, false), [""; 0], "no sandbox, no names");
        }
        assert_eq!(closed(Tier::Off, true, false), [""; 0]);
    }

    #[test]
    fn cargo_reaches_its_downloads_on_every_system() {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let writes = |macos| {
                let m = MachineInputs {
                    macos,
                    ..MachineInputs::default()
                };
                let block = plan(tier, D, &m);
                let of_cargo = |e: &&String| e.starts_with("~/.cargo");
                let list = block.list("sandbox.filesystem.allowWrite").iter();
                list.filter(of_cargo).cloned().collect::<Vec<_>>()
            };
            assert_eq!(writes(true), ["~/.cargo"], "{tier:?}");
            let by_name = writes(false);
            for folder in ["~/.cargo/registry", "~/.cargo/git"] {
                assert!(by_name.iter().any(|e| e == folder), "{folder} at {tier:?}");
            }
            // It is on the `PATH`.
            assert!(!by_name.iter().any(|e| e.starts_with("~/.cargo/bin")));
        }
        // An older block has the whole folder, on Linux too.
        for macos in [true, false] {
            let m = MachineInputs {
                macos,
                ..MachineInputs::default()
            };
            let known = emittable("sandbox.filesystem.allowWrite", D, &m);
            assert_eq!(known.iter().filter(|e| *e == "~/.cargo").count(), 1);
        }
    }

    /// `git push` and others leave by themselves, so a program that a command inside could put before `git` on the `PATH`
    /// would run outside. The installers that need these places leave at Relaxed.
    #[test]
    fn what_puts_programs_on_the_path_is_closed_at_every_tier() {
        for (macos, tier) in [true, false]
            .into_iter()
            .flat_map(|m| [Tier::Relaxed, Tier::Medium, Tier::High].map(|t| (m, t)))
        {
            let m = MachineInputs {
                domain: super::super::domain::builtin().clone(),
                macos,
                ..MachineInputs::default()
            };
            let block = plan(tier, D, &m);
            let has = |list: &str, entry: &str| block.list(list).iter().any(|e| e == entry);
            for path in [
                "~/.cargo/bin",
                "~/.cargo/env",
                "~/.cargo/env.fish",
                "~/.cargo/.crates.toml",
                "~/.avm/bin",
                "~/.local/share/solana/install",
                "~/.config/solana/install/config.yml",
            ] {
                assert!(
                    has("sandbox.filesystem.denyWrite", path),
                    "{path} at {tier:?}"
                );
            }
            for path in ["~/.avm", "~/.local/share/solana"] {
                assert!(
                    !has("sandbox.filesystem.allowWrite", path),
                    "{path} at {tier:?}"
                );
            }
            for command in [
                "cargo install *",
                "cargo uninstall *",
                "rustup update *",
                "avm *",
                "agave-install *",
                "solana-install *",
            ] {
                let leaves = has("sandbox.excludedCommands", command);
                assert_eq!(leaves, tier == Tier::Relaxed, "{command} at {tier:?}");
            }
        }
        // An older block has both folders open.
        let known = emittable(
            "sandbox.filesystem.allowWrite",
            D,
            &MachineInputs::default(),
        );
        for path in ["~/.avm", "~/.local/share/solana"] {
            assert!(known.iter().any(|e| e == path), "{path}");
        }
    }

    /// What keeps daily commands working inside the sandbox, or lets them out of it, is for Relaxed alone.
    #[test]
    fn relaxed_lets_common_commands_work_and_higher_tiers_do_not() {
        const COMMANDS: &str = "sandbox.excludedCommands";
        const HOSTS: &str = "sandbox.network.allowedDomains";
        for macos in [true, false] {
            let m = MachineInputs {
                domain: super::super::domain::builtin().clone(),
                macos,
                ..MachineInputs::default()
            };
            let relaxed = plan(Tier::Relaxed, D, &m);
            let has = |list: &str, entry: &str| relaxed.list(list).iter().any(|e| e == entry);
            for command in [
                "docker *",
                "docker-compose *",
                "git clone *",
                "git init *",
                "git remote *",
                "gh *",
                "aws *",
                "ssh *",
                "npx playwright *",
                "pnpm exec expo *",
                "wrangler *",
                "brew *",
                "kubectl *",
                "git worktree add *",
                "git branch -M *",
                "ps *",
                "lsof *",
                "kill *",
                "anchor build *--verifiable*",
                "solana-verify *",
            ] {
                assert!(has(COMMANDS, command), "{command}");
            }
            // Their other forms work inside, or run what they are given.
            for command in [
                "git *",
                "git branch *",
                "git worktree *",
                "git submodule *",
                "anchor build *",
                "npx *",
            ] {
                assert!(!has(COMMANDS, command), "{command}");
            }
            // Every host, and by name what installs need, should a Claude Code take the first one no more.
            assert_eq!(
                relaxed.list(HOSTS).first().map(String::as_str),
                Some(ALL_HOSTS)
            );
            for host in [
                "registry.npmjs.org",
                "pypi.org",
                "static.crates.io",
                "fonts.gstatic.com",
                "github.com",
                "api.github.com",
                "static.rust-lang.org",
            ] {
                assert!(has(HOSTS, host), "{host}");
            }
            // A script that sends from inside can't be sure what became of it, and none of the plugin's gates reads it:
            // mainnet stays closed, and from Medium on the test clusters too.
            assert!(!relaxed.list(HOSTS).iter().any(|h| h.contains("solana")));
            for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
                let denied = plan(tier, D, &m)
                    .list("sandbox.network.deniedDomains")
                    .to_vec();
                let is_denied = |host: &str| denied.iter().any(|h| h == host);
                assert!(is_denied("api.mainnet-beta.solana.com"), "{tier:?}");
                for host in ["api.devnet.solana.com", "api.testnet.solana.com"] {
                    assert_eq!(is_denied(host), tier >= Tier::Medium, "{host} at {tier:?}");
                }
                // Claude Code refuses a denied host also where every host is open.
                assert!(denied.iter().any(|h| h == D[0]), "{tier:?}");
            }
            let trust = "sandbox.enableWeakerNetworkIsolation";
            assert_eq!(relaxed.scalars.contains(&trust), macos);
            for tier in [Tier::Medium, Tier::High] {
                let block = plan(tier, D, &m);
                assert!(block.list(HOSTS).is_empty(), "{tier:?}");
                let more = excluded_at_relaxed();
                // What signs with the wallet runs outside at Medium too.
                let signs =
                    |c: &String| tier == Tier::Medium && m.domain.exclude_at_medium.contains(c);
                let alone = |c: &&String| {
                    (more.contains(c) || m.domain.exclude_at_relaxed.contains(c)) && !signs(c)
                };
                assert_eq!(block.list(COMMANDS).iter().filter(alone).count(), 0);
                assert!(!block.scalars.contains(&trust), "{tier:?}");
            }
        }
    }

    /// Without it no program sees that a file changed: a dev server goes on with the old page.
    #[test]
    fn a_mac_tells_of_file_changes_at_every_tier() {
        const SERVICES: &str = "sandbox.network.allowMachLookup";
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let services = |macos| {
                let m = MachineInputs {
                    macos,
                    ..MachineInputs::default()
                };
                plan(tier, D, &m).list(SERVICES).to_vec()
            };
            assert_eq!(services(true), [FILE_WATCHER], "{tier:?}");
            assert!(services(false).is_empty(), "{tier:?}");
        }
    }

    /// `tsx` talks to itself over a socket in the temp folder, which the sandbox closes on a Mac.
    #[test]
    fn a_mac_opens_claude_codes_temp_folder_to_sockets_at_relaxed() {
        const SOCKETS: &str = "sandbox.network.allowUnixSockets";
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let sockets = |macos| {
                let m = MachineInputs {
                    macos,
                    claude_temp: Some("/tmp/claude-501".into()),
                    ..MachineInputs::default()
                };
                plan(tier, D, &m).list(SOCKETS).to_vec()
            };
            let open = sockets(true) == ["/tmp/claude-501"];
            assert_eq!(open, tier == Tier::Relaxed, "{tier:?}");
            assert!(sockets(false).is_empty(), "{tier:?}");
        }
    }

    /// It opens no host: Node then goes where every other program in the sandbox goes.
    #[test]
    fn node_uses_the_sandbox_network_at_every_tier() {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let block = plan(tier, D, &MachineInputs::default());
            assert!(block.scalars.contains(&NODE_PROXY), "{tier:?}");
        }
    }

    /// The guard calls what lets any command out of the sandbox a switch, whoever wrote it.
    #[test]
    fn no_entry_of_the_block_lets_any_command_out() {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let m = MachineInputs {
                domain: super::super::domain::builtin().clone(),
                ..MachineInputs::default()
            };
            for command in plan(tier, D, &m).list("sandbox.excludedCommands") {
                assert!(
                    !super::super::domain::fits_any_command(command),
                    "{command}"
                );
            }
        }
    }

    #[test]
    fn repo_git_dir_is_absolute_and_relative_git_is_retired() {
        let m = MachineInputs {
            git_dir: Some("/repo/.git".into()),
            project_root: Some("/repo".into()),
            ..MachineInputs::default()
        };
        let h = plan(Tier::High, D, &m);
        for list in [
            "sandbox.filesystem.allowWrite",
            "sandbox.filesystem.allowRead",
        ] {
            assert!(h.list(list).contains(&"/repo".to_string()), "{list}");
            assert!(h.list(list).contains(&".".to_string()), "{list}");
        }
        let w = plan(Tier::Relaxed, D, &m);
        let w = w.list("sandbox.filesystem.allowWrite");
        assert!(w.contains(&"/repo/.git".to_string()));
        assert!(!w.contains(&".git".to_string()));
        assert!(emittable("sandbox.filesystem.allowWrite", D, &m).contains(&".git".to_string()));
        assert!(!emittable("sandbox.filesystem.denyWrite", D, &m).contains(&".git".to_string()));
    }

    #[test]
    fn a_git_dir_outside_the_project_is_open_to_git() {
        let git = "/outer/.git/modules/sub".to_string();
        let m = MachineInputs {
            git_dir: Some(git.clone()),
            project_root: Some("/outer/sub".into()),
            ..MachineInputs::default()
        };
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            let b = plan(tier, D, &m);
            assert!(b.list("sandbox.filesystem.allowWrite").contains(&git));
            assert_eq!(
                b.list("sandbox.filesystem.allowRead").contains(&git),
                tier == Tier::High,
                "{tier:?}"
            );
        }
        let inside = MachineInputs {
            git_dir: Some("/repo/.git".into()),
            project_root: Some("/repo".into()),
            ..MachineInputs::default()
        };
        let reads = plan(Tier::High, D, &inside);
        let reads = reads.list("sandbox.filesystem.allowRead");
        assert!(!reads.contains(&"/repo/.git".to_string()), "{reads:?}");
    }
}
