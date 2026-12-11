//! Whether one command of a line can't work in the sandbox ([`Line::cannot`]): the settings files exclude it,
//! it is in the lists of [`rules`] or of the Solana data ([`domain::builtin`]) and its entry holds for it on this
//! system, or git makes a commit or a tag with it, which can't be signed inside. Git that writes the work tree
//! can't replace the files Claude Code protects there ([`Line::checking_out`]).

use std::path::PathBuf;
use std::sync::OnceLock;

use super::failure::Kind;
use super::line::{spelled, Cannot, Line, Os};
use super::{solana, Settings};
use crate::context::shell::{SimpleCommand, Word};
use crate::firewall::{domain, rules};
use crate::gates::gitguard;
use crate::policy::tier;

/// What git makes that it may sign.
const SIGNED: &[&str] = &[
    "am",
    "cherry-pick",
    "commit",
    "merge",
    "rebase",
    "revert",
    "tag",
];

/// What git does that writes the files of the work tree.
const CHECKS_OUT: &[&str] = &[
    "am",
    "apply",
    "checkout",
    "cherry-pick",
    "merge",
    "pull",
    "rebase",
    "reset",
    "restore",
    "revert",
    "stash",
    "switch",
];

/// The lists of what can't work inside, as entries of `sandbox.excludedCommands`: the generic ones and the Solana
/// data's, at every tier.
fn lists() -> &'static [String] {
    static ALL: OnceLock<Vec<String>> = OnceLock::new();
    ALL.get_or_init(|| {
        let always = rules::EXCLUDED_COMMANDS.iter().map(|e| (*e).to_string());
        let solana = domain::builtin();
        let solana_always = solana.exclude_commands.iter().map(|(_, e)| e.clone());
        let mut all: Vec<String> = Vec::new();
        let entries = always
            .chain(rules::excluded_at_relaxed())
            .chain(solana_always)
            .chain(solana.exclude_at_relaxed.iter().cloned())
            .chain(solana.exclude_at_medium.iter().cloned());
        for entry in entries {
            if !all.contains(&entry) {
                all.push(entry);
            }
        }
        all
    })
}

/// Whether `command` has the program of an entry anywhere in its text.
pub(super) fn may_concern(command: &str, settings: &Settings) -> bool {
    let program = |entry: &String| {
        let end = entry.find([' ', '*', ':']).unwrap_or(entry.len());
        command.contains(&entry[..end])
    };
    lists().iter().chain(&settings.excluded).any(program)
}

/// A `git` command without the options before its subcommand.
struct Git<'a> {
    /// The subcommand.
    sub: &'a str,
    /// What follows it.
    rest: &'a [Word],
}

impl<'a> Git<'a> {
    fn of(words: &'a [Word]) -> Option<Git<'a>> {
        let mut rest = words.get(1..)?;
        loop {
            let (word, after) = rest.split_first()?;
            rest = after;
            if !word.text.starts_with('-') {
                return Some(Git {
                    sub: &word.text,
                    rest,
                });
            }
            if gitguard::git_optarg(&word.text) {
                rest = after.get(1..)?;
            }
        }
    }
}

impl Line<'_> {
    /// `cmd`, when it can't work inside.
    pub(super) fn cannot(&self, cmd: &SimpleCommand) -> Option<Cannot> {
        let program = plain_program(cmd)?;
        let git = match program {
            "git" => Some(Git::of(&cmd.words)?),
            _ => None,
        };
        let git = git.as_ref();
        let text = text_of(cmd, git);
        let listed = named(lists(), &text).filter(|name| self.holds(program, git, name));
        let excluded = &self.place.settings.excluded;
        let excluded = named(excluded, &text).or_else(|| named(excluded, &spelled(&cmd.words)));
        // `gh`, rather than `gh pr`
        let entry = listed
            .into_iter()
            .chain(excluded)
            .min_by_key(|name| name.len());
        let signed = git.filter(|git| SIGNED.contains(&git.sub));
        let (name, kind) = match (entry, signed) {
            // The entry `*` spells out none.
            (Some(""), _) => (program.to_string(), kind(program, git, program)),
            (Some(name), _) => (name.to_string(), kind(program, git, name)),
            (None, Some(git)) => (format!("git {}", git.sub), Kind::Signing),
            (None, None) => return None,
        };
        Some(Cannot { name, kind })
    }

    /// `cmd`, when it is `anchor` in a project where it may have to switch the Solana version, which it can't do
    /// inside ([`solana`]). The project is the one in the folder the line has gone to.
    pub(super) fn switching(&self, cmd: &SimpleCommand) -> Option<Cannot> {
        let anchor = plain_program(cmd)? == "anchor";
        (anchor && solana::may_switch(self.place, &self.folder_of(cmd))).then(|| Cannot {
            name: "anchor".to_string(),
            kind: Kind::Toolchain,
        })
    }

    /// `cmd`, when git writes the files of the work tree with it: inside, it can't replace those that Claude Code
    /// protects in the project (`.claude/settings.json`, `.mcp.json` and the like).
    pub(super) fn checking_out(&self, cmd: &SimpleCommand) -> Option<Cannot> {
        if plain_program(cmd)? != "git" {
            return None;
        }
        let git = Git::of(&cmd.words)?;
        CHECKS_OUT.contains(&git.sub).then(|| Cannot {
            name: format!("git {}", git.sub),
            kind: Kind::Protected,
        })
    }

    /// Whether the entry of a list that names this command as `name` holds for it, on this system.
    fn holds(&self, program: &str, git: Option<&Git>, name: &str) -> bool {
        let linux = self.place.os == Os::Linux;
        match (program, git) {
            // With the host open and a key that can be read they work there.
            (_, Some(git)) => {
                !(linux && matches!(git.sub, "clone" | "fetch" | "ls-remote" | "pull" | "push"))
            }
            ("gh", _) => !linux || self.gh_login_is_no_file(),
            ("aws", _) => {
                let mut closed = self.place.settings.closed.iter();
                closed.any(|path| path.trim_end_matches(['/', '*']) == "~/.aws")
            }
            // Programs in Go can't check a certificate in the sandbox of macOS, where surfpool stops, too, and the
            // commands of `anchor` that start it.
            ("helm" | "kubectl" | "surfpool" | "terraform", _) => !linux,
            ("anchor", _) => !linux || !matches!(name, "anchor test" | "anchor localnet"),
            _ => true,
        }
    }

    /// Whether `gh` is logged in and keeps the login in a keyring, which is closed inside: neither in its
    /// own file nor in a variable.
    fn gh_login_is_no_file(&self) -> bool {
        const MAX_BYTES: u64 = 64 * 1024;
        let set = |name| (self.place.env)(name).filter(|value| !value.is_empty());
        if set("GH_TOKEN").or_else(|| set("GITHUB_TOKEN")).is_some() {
            return false;
        }
        let home = || self.place.home.as_ref().map(|home| home.join(".config"));
        let config = set("XDG_CONFIG_HOME").map(PathBuf::from).or_else(home);
        let folder = set("GH_CONFIG_DIR").map(PathBuf::from);
        let folder = folder.or_else(|| Some(config?.join("gh")));
        let hosts = folder.and_then(|dir| tier::read_bounded(&dir.join("hosts.yml"), MAX_BYTES));
        hosts.is_some_and(|text| !text.contains("oauth_token:"))
    }
}

/// What a command of the lists, named `name` by its entry, can't reach inside.
fn kind(program: &str, git: Option<&Git>, name: &str) -> Kind {
    match (program, git.map(|git| git.sub)) {
        ("solana" | "spl-token", _) => Kind::Cluster,
        ("anchor", _) if matches!(name, "anchor deploy" | "anchor upgrade") => Kind::Cluster,
        (_, Some("clone" | "fetch" | "ls-remote" | "pull" | "push")) => Kind::Login,
        (_, Some(_)) => Kind::Settings,
        ("aws" | "az" | "gcloud" | "gh" | "helm" | "kubectl" | "rsync" | "scp" | "sftp", _)
        | ("ssh" | "terraform", _) => Kind::Login,
        ("docker" | "docker-compose", _) => Kind::Daemon,
        ("lsof" | "netstat" | "pgrep" | "ps" | "top", _) => Kind::Processes,
        ("kill" | "killall" | "pkill", _) => Kind::Signals,
        _ => Kind::Other,
    }
}

/// The program of `cmd` as the line spells it: a name, and no path.
pub(super) fn plain_program(cmd: &SimpleCommand) -> Option<&str> {
    let first = cmd.words.first()?;
    let named = !first.dynamic && !first.text.contains(['/', '\\', '=', '~']);
    named.then_some(first.text.as_str())
}

/// The command as an entry names it: `git` without the options before its subcommand.
fn text_of(cmd: &SimpleCommand, git: Option<&Git>) -> String {
    match git {
        Some(git) if git.rest.is_empty() => format!("git {}", git.sub),
        Some(git) => format!("git {} {}", git.sub, spelled(git.rest)),
        None => spelled(&cmd.words),
    }
}

/// The words that the shortest of `entries` spells out that names the command: `anchor test` of `anchor test*`.
fn named<'a>(entries: &'a [String], text: &str) -> Option<&'a str> {
    let naming = entries.iter().filter(|entry| super::names(entry, text));
    let words = naming.filter_map(|entry| entry.split(['*', ':']).next());
    words.map(str::trim).min_by_key(|words| words.len())
}
