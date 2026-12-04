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
//!   The data denies writes to the default wallet and never its reads, at any tier: the shared
//!   contract's `credentials.list` marks `~/.config/solana/` `sb=never` ("sandboxed
//!   solana/anchor must sign"). High's `~/` fence still covers it (kit behaviour).
//! - `sandbox.failIfUnavailable` is written at High, where Claude Code has a sandbox for the OS
//!   at all: there it must not start without one (user decision 2026-12-02).
//! - `deniedDomains` comes from the shared `policy/shared/exfil-hosts.list` (seeded from the
//!   kit's `DOMAINS_*` groups, l.1638–1696) through [`crate::lists::exfil_hosts`].

use std::path::Path;

use super::domain::SandboxData;
use crate::policy::tier::Tier;

/// The rule-set version this engine ships. Bump whenever a tier's generated block changes in a
/// way an existing install needs; SessionStart re-applies a record below it.
///
/// - 1: first rule set (from kit rule set 10).
/// - 2: the repository's `.git` write carve-out is absolute ([`MachineInputs::git_dir`]), and
///   the project root is added absolute ([`MachineInputs::project_root`]) beside `"."` in
///   `allowWrite` and High's `allowRead`: relative entries anchor at the session's working
///   directory, not the repository root.
/// - 3: High sets `sandbox.failIfUnavailable`, the Solana carve-outs come from data, and the logins of
///   the cloud CLIs are closed from Medium on.
pub const RULE_SET_VERSION: u32 = 3;

/// Entries an earlier rule set wrote that no tier writes now, per list: still owned, so a
/// record naming one removes it on the next apply.
const RETIRED: &[(&str, &str)] = &[("sandbox.filesystem.allowWrite", ".git")];

/// The entries an earlier rule set wrote into the list `path` and no tier writes now.
pub fn retired(path: &str) -> impl Iterator<Item = &'static str> + '_ {
    RETIRED
        .iter()
        .filter(move |(p, _)| *p == path)
        .map(|(_, entry)| *entry)
}

/// `DENY_BASH_C` (l.1032–1034), written at High only (the kit: Medium and High, l.1747): a
/// skill's set-up line reaches Claude Code's permission rules only, never a hook.
pub const DENY_BASH_C: &[&str] = &["Bash(bash -c *)"];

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

/// The logins of the cloud and infrastructure CLIs, closed from Medium on as the shared list has it. At
/// Relaxed there is no rule about them, so a folder the user opens for writing is open.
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

/// `SB_TOOLCHAIN_WRITE` (l.1568–1579), the generic toolchains.
pub const SB_TOOLCHAIN_WRITE: &[&str] = &[
    "~/.cargo",
    "~/.rustup",
    "~/.cache",
    "~/.npm",
    "~/Library/Caches",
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
    "sandbox.excludedCommands",
    "sandbox.network.deniedDomains",
    "sandbox.filesystem.denyRead",
    "sandbox.filesystem.allowRead",
    "sandbox.filesystem.denyWrite",
    "sandbox.filesystem.allowWrite",
];

/// The [`LISTS`] whose entries restrict; the entries of the others are carve-outs.
pub const RESTRICTING_LISTS: &[&str] = &[
    "permissions.deny",
    "sandbox.network.deniedDomains",
    "sandbox.filesystem.denyRead",
    "sandbox.filesystem.denyWrite",
];

/// The scalar settings this writer manages. Each is only ever written `true`.
pub const SCALARS: &[&str] = &[
    "sandbox.enabled",
    "sandbox.network.allowLocalBinding",
    "sandbox.failIfUnavailable",
    "permissions.blockReadsOutsideWorkingDirectories",
];

/// The one of [`SCALARS`] that opens something up (local servers have to bind): any other value
/// is stricter than the block's.
pub const LOOSENING_SCALAR: &str = "sandbox.network.allowLocalBinding";

/// What one tier generates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// `(list path, entries)` for each of [`LISTS`], in that order.
    pub lists: Vec<(&'static str, Vec<String>)>,
    /// The [`SCALARS`] this tier sets `true`; the rest it leaves unset.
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
    let medium_up = tier >= Tier::Medium;
    let high = tier == Tier::High;

    // High only (user decision 2026-10-26); the kit also denies it at Medium.
    let i = idx("permissions.deny");
    if high {
        push_all(&mut lists[i].1, DENY_BASH_C);
    }

    let domain = &machine.domain;
    let i = idx("sandbox.excludedCommands");
    push_all(&mut lists[i].1, EXCLUDED_COMMANDS);
    push_all(&mut lists[i].1, &domain.exclude_commands_at(tier));

    let i = idx("sandbox.network.deniedDomains");
    push_all(&mut lists[i].1, domains);

    let i = idx("sandbox.filesystem.denyWrite");
    push_all(&mut lists[i].1, &protected_paths().collect::<Vec<_>>());
    if medium_up {
        push_all(&mut lists[i].1, SB_CLOUD_LOGINS);
    }
    push_all(&mut lists[i].1, &domain.deny_write_at(tier));

    let i = idx("sandbox.filesystem.allowWrite");
    push_all(&mut lists[i].1, &["."]);
    push_all(&mut lists[i].1, machine.project_root.as_slice());
    push_all(&mut lists[i].1, SB_TEMP);
    push_all(&mut lists[i].1, SB_TOOLCHAIN_WRITE);
    push_all(&mut lists[i].1, &domain.allow_write_at(tier));
    push_all(&mut lists[i].1, machine.git_dir.as_slice());

    let i = idx("sandbox.filesystem.denyRead");
    push_all(&mut lists[i].1, SB_CREDENTIALS);
    push_all(&mut lists[i].1, SB_BROWSER_STORES);
    push_all(&mut lists[i].1, SB_HISTORY);
    if medium_up {
        push_all(&mut lists[i].1, SB_HOST_CREDENTIALS);
        push_all(&mut lists[i].1, SB_CLOUD_LOGINS);
        push_all(&mut lists[i].1, MEDIUM_DENY_READ_EXTRA);
    }
    push_all(&mut lists[i].1, &domain.deny_read_at(tier));
    if high {
        push_all(&mut lists[i].1, HIGH_FENCE);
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
    if high {
        if machine.sandbox_os {
            scalars.push("sandbox.failIfUnavailable");
        }
        scalars.push("permissions.blockReadsOutsideWorkingDirectories");
    }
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
        assert_eq!(h.list("permissions.deny"), ["Bash(bash -c *)"]);
        assert!(r.list("sandbox.filesystem.allowRead").is_empty());
        assert!(h
            .list("sandbox.filesystem.denyRead")
            .contains(&"~/".to_string()));
        assert!(!md
            .list("sandbox.filesystem.denyRead")
            .contains(&"~/".to_string()));
        assert!(md
            .list("sandbox.filesystem.denyRead")
            .contains(&"~/.npmrc".to_string()));
        assert!(!r
            .list("sandbox.filesystem.denyRead")
            .contains(&"~/.npmrc".to_string()));
        assert!(h
            .scalars
            .contains(&"permissions.blockReadsOutsideWorkingDirectories"));
        assert!(!md
            .scalars
            .contains(&"permissions.blockReadsOutsideWorkingDirectories"));
        for b in [&r, &md, &h] {
            let dr = b.list("sandbox.filesystem.denyRead");
            assert!(
                !dr.iter().any(|e| e.starts_with("~/.config/solana")),
                "{dr:?}"
            );
            assert!(b
                .list("sandbox.filesystem.denyWrite")
                .contains(&"~/.config/solana/id.json".to_string()));
        }
    }

    /// The shared list names the lowest tier whose sandbox keeps commands from each store.
    #[test]
    fn the_shared_credential_stores_are_closed_from_their_tier_on() {
        let mut checked = 0;
        for store in crate::lists::credentials().unwrap() {
            let from = match store.sb {
                SbTier::Relaxed => Tier::Relaxed,
                SbTier::Medium => Tier::Medium,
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
