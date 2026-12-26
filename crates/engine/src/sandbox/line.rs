//! What a Bash line holds that can't work in Claude Code's sandbox.
//!
//! Claude Code takes a call out of its sandbox only when `sandbox.excludedCommands` covers every command in
//! it (since 2.1.277), and never one with a redirect into a file, `$(…)` or a variable in front, nor git that
//! writes where a path argument points away ([`WRITES_WHERE_IT_POINTS`]). So `gh pr checks 1 | head` stays inside, where `gh` can't reach its login and says that nobody is logged in.
//! [`cannot_work`] names such commands ([`commands`](super::commands)) for the sentence after a failure
//! ([`failure`](super::failure)). Nothing here changes where a call runs.

use std::ffi::OsString;
use std::path::Path;
use std::path::PathBuf;

use serde_json::Value;

use super::failure::Kind;
use super::{commands, Settings};
use crate::context::shell::{self, Parsed, SimpleCommand, Word};
use crate::gates::bash::MAX_PARSE_BYTES;
use crate::gates::gitguard;
use crate::policy::tier;

/// A system that Claude Code has a sandbox for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    /// macOS.
    Mac,
    /// Linux and WSL2.
    Linux,
}

impl Os {
    /// The one this runs on.
    pub fn current() -> Option<Os> {
        if cfg!(target_os = "macos") {
            Some(Os::Mac)
        } else if cfg!(target_os = "linux") {
            Some(Os::Linux)
        } else {
            None
        }
    }
}

/// Where a call runs, and what decides whether a command can work in the sandbox there.
#[derive(Debug, Clone)]
pub struct Place {
    /// The system.
    pub os: Os,
    /// The user's home folder.
    pub home: Option<PathBuf>,
    /// What the settings files say.
    pub settings: Settings,
    /// The environment.
    pub env: fn(&str) -> Option<OsString>,
    /// The session's working folder.
    pub cwd: PathBuf,
}

impl Place {
    /// Where a call of the session in `cwd` runs. `None` where the sandbox lets nothing out, so that there is
    /// nothing to say about it.
    pub fn of(cwd: &Path) -> Option<Place> {
        let settings = Settings::read(&super::settings_files(&tier::session_root(cwd)));
        Some(Place {
            os: Os::current().filter(|_| !settings.strict)?,
            home: crate::datadir::passwd_home(),
            settings,
            env: |name| std::env::var_os(name),
            cwd: cwd.to_path_buf(),
        })
    }
}

/// A command that can't work in the sandbox.
pub(super) struct Cannot {
    /// What it is called (`gh`, `git push`).
    pub(super) name: String,
    /// What it can't reach there.
    pub(super) kind: Kind,
}

/// What the commands of a line are called that can't work in the sandbox, each once, and what they can't
/// reach there. None for a line that Claude Code takes out by itself.
pub fn cannot_work(command: &str, place: &Place) -> Vec<(String, Kind)> {
    let mut found: Vec<(String, Kind)> = Vec::new();
    if let Some(line) = Line::read(command, place).filter(|line| !line.leaves_by_itself()) {
        let commands = line.commands();
        let cannot = commands.flat_map(|cmd| {
            let checking_out = line.checking_out(cmd);
            line.cannot(cmd)
                .into_iter()
                .chain(line.switching(cmd))
                .chain(checking_out)
        });
        // `git merge` may fail at the signing key or at a file that Claude Code protects.
        for Cannot { name, kind } in cannot {
            if !found.iter().any(|(known, k)| *known == name && *k == kind) {
                found.push((name, kind));
            }
        }
    }
    found
}

/// What prints nothing that a failure may be told by: it changes the folder, waits, or prints the words the line
/// gives it ([`alone`]).
const SAYS_NOTHING: &[&str] = &[":", "cd", "echo", "false", "printf", "pwd", "sleep", "true"];

/// Whether the commands of `command` that can't work inside ([`cannot_work`]) are all that may have failed or
/// printed what any program prints that the sandbox has stopped: the others change the folder, wait, print the
/// words they are given ([`SAYS_NOTHING`]), or read only what a pipe brings them (`| tail -3`). In
/// `npm test && git push`, `npm` may have.
pub fn alone(command: &str, place: &Place) -> bool {
    let Some(line) = Line::read(command, place) else {
        return false;
    };
    let parsed = &line.parsed;
    let mut commands = parsed.commands.iter().enumerate();
    commands.all(|(at, cmd)| {
        let streams = parsed.streams_of(at);
        let says_nothing = commands::plain_program(cmd).is_some_and(|p| SAYS_NOTHING.contains(&p));
        // A command that another one runs (`npx playwright`) is that one's.
        streams.is_some_and(|s| s.carried || s.pipes_in)
            || says_nothing
            || line.cannot(cmd).is_some()
            || line.switching(cmd).is_some()
            || line.checking_out(cmd).is_some()
    })
}

/// What only prints what is there, waits, sets something or handles files here, and connects nowhere: what
/// the line prints may be an old failure (`grep -rn ECONNREFUSED logs | head`, `for f in *.log; do tail "$f" |
/// cat; done`). So do the `logs` of any program (`docker logs`, `vercel logs`).
const QUIET: &[&str] = &[
    ":",
    "[",
    "[[",
    "awk",
    "basename",
    "bat",
    "batcat",
    "break",
    "case",
    "cat",
    "cd",
    "cksum",
    "column",
    "comm",
    "continue",
    "cp",
    "cut",
    "date",
    "declare",
    "df",
    "diff",
    "dirname",
    "du",
    "echo",
    "egrep",
    "exit",
    "expand",
    "export",
    "expr",
    "false",
    "fgrep",
    "file",
    "find",
    "fmt",
    "fold",
    "for",
    "git",
    "grep",
    "head",
    "hexdump",
    "install",
    "join",
    "journalctl",
    "jq",
    "less",
    "let",
    "ln",
    "local",
    "ls",
    "md5",
    "md5sum",
    "mkdir",
    "mktemp",
    "more",
    "mv",
    "nl",
    "od",
    "paste",
    "popd",
    "printf",
    "pushd",
    "pwd",
    "read",
    "readlink",
    "readonly",
    "realpath",
    "return",
    "rev",
    "rg",
    "rm",
    "rmdir",
    "sed",
    "select",
    "seq",
    "set",
    "sha256sum",
    "shasum",
    "shift",
    "sleep",
    "sort",
    "stat",
    "strings",
    "tac",
    "tail",
    "tee",
    "test",
    "touch",
    "tr",
    "tree",
    "true",
    "truncate",
    "typeset",
    "uniq",
    "unset",
    "wait",
    "wc",
    "which",
    "xargs",
    "xxd",
    "yq",
    "zcat",
    "zgrep",
];

/// What starts a server and talks to it in the same command: `anchor test` without
/// `--skip-local-validator`, and the runners of a server and its tests (`start-server-and-test` has three names).
const SERVING: &[&str] = &[
    "anchor test",
    "concurrently",
    "server-test",
    "start-server-and-test",
    "start-test",
];

/// A line that runs inside, as the network of the sandbox concerns it ([`inside`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inside {
    /// A pipe may hide that a command in it failed: `curl localhost:3000 | jq`.
    pub piped: bool,
    /// A command in it may connect: one that doesn't only print what is there ([`QUIET`]).
    pub connects: bool,
    /// It may start a server of its own, on the `localhost` of what talks to it there: it runs something in the
    /// background (`next dev &`), or a command that does both ([`SERVING`]).
    pub serves: bool,
}

/// `command` as it runs inside: `None` for a line that Claude Code takes out by itself, and for one too long
/// to read.
pub fn inside(command: &str, place: &Place) -> Option<Inside> {
    if command.len() > MAX_PARSE_BYTES {
        return None;
    }
    let line = Line {
        parsed: shell::parse(command),
        place,
    };
    if line.leaves_by_itself() {
        return None;
    }
    let parsed = &line.parsed;
    let quiet = |cmd: &SimpleCommand| {
        let logs = cmd.words.iter().take(3).any(|w| w.text == "logs");
        logs || commands::plain_program(cmd).is_some_and(|p| QUIET.contains(&p))
    };
    let serving = |cmd: &SimpleCommand| {
        let text = spelled(&cmd.words);
        let elsewhere = cmd.words.iter().any(|w| w.text == "--skip-local-validator");
        !elsewhere
            && SERVING
                .iter()
                .any(|entry| super::names(&format!("{entry} *"), &text))
    };
    Some(Inside {
        piped: parsed.streams.iter().any(|s| s.pipes_out),
        connects: !parsed.commands.iter().all(quiet),
        serves: parsed.background || parsed.commands.iter().any(serving),
    })
}

/// Whether a Bash call asks to run outside the sandbox.
pub fn asks(input: &Value) -> bool {
    input["dangerouslyDisableSandbox"] == Value::Bool(true)
}

/// What the model is told about a call that runs outside, when it names `$TMPDIR`: outside that is another
/// folder.
pub fn note(command: &str, place: &Place) -> Option<String> {
    let set = |name| (place.env)(name).filter(|value| !value.is_empty());
    let folder = set("TMPDIR").or_else(|| set("CLAUDE_CODE_TMPDIR"));
    let folder = folder.unwrap_or_else(|| "/tmp".into());
    command.contains("TMPDIR").then(|| {
        format!(
            "This call runs outside Claude Code's sandbox, where $TMPDIR is {}, not the folder it is inside.",
            folder.to_string_lossy()
        )
    })
}

/// A line, as the parser reads it.
pub(super) struct Line<'a> {
    parsed: Parsed,
    pub(super) place: &'a Place,
}

impl Line<'_> {
    /// `None` for a line without anything that may not work inside, and for one too long to read.
    fn read<'a>(command: &str, place: &'a Place) -> Option<Line<'a>> {
        if command.len() > MAX_PARSE_BYTES || !commands::may_concern(command, &place.settings) {
            return None;
        }
        Some(Line {
            parsed: shell::parse(command),
            place,
        })
    }

    /// Its commands, without those that another one of them runs (`npx playwright`).
    fn commands(&self) -> impl Iterator<Item = &SimpleCommand> {
        let carried = |at: usize| self.parsed.streams_of(at).is_some_and(|s| s.carried);
        let commands = self.parsed.commands.iter().enumerate();
        commands
            .filter(move |(at, _)| !carried(*at))
            .map(|(_, cmd)| cmd)
    }

    /// The folder `cmd` runs in: the session's, after the `cd`s before it in the line that name a folder.
    pub(super) fn folder_of(&self, cmd: &SimpleCommand) -> PathBuf {
        let before = self.parsed.commands.iter();
        let before = before.take_while(|other| !std::ptr::eq(*other, cmd));
        let named = before.filter_map(|other| match other.words.as_slice() {
            [cd, folder] if cd.text == "cd" && !folder.dynamic && !folder.text.starts_with('~') => {
                Some(folder.text.as_str())
            }
            _ => None,
        });
        named.fold(self.place.cwd.clone(), |at, folder| at.join(folder))
    }

    /// Whether Claude Code takes the line out by the settings alone.
    fn leaves_by_itself(&self) -> bool {
        let parsed = &self.parsed;
        let redirects = |at: usize| {
            let streams = parsed.streams_of(at);
            streams.is_some_and(|s| s.redirections.iter().any(|r| !r.op.ends_with('&')))
        };
        let mut commands = parsed.commands.iter().enumerate();
        !parsed.substitution
            && parsed.variables.is_empty()
            && commands.all(|(at, cmd)| {
                !cmd.indirect
                    && !redirects(at)
                    && !writes_away(cmd)
                    && self.place.settings.excludes(&spelled(&cmd.words))
            })
    }
}

/// What git writes a tree with wherever a path points. Claude Code keeps it in the sandbox, whatever entry names it,
/// where a path argument is absolute, starts with `~`, or contains a `..` segment (its settings reference,
/// `sandbox.excludedCommands`): `git clone <url> ~/tools` stays, `git clone <url> vendor/lib` leaves.
const WRITES_WHERE_IT_POINTS: &[&[&str]] = &[
    &["bundle", "create"],
    &["clone"],
    &["init"],
    &["worktree", "add"],
    &["worktree", "move"],
];

/// The words of a git command from its subcommand on, past git's own options (`-C dir`, `-c key=value`); `None` for
/// another program.
pub(super) fn git_words(cmd: &SimpleCommand) -> Option<Vec<&str>> {
    if commands::plain_program(cmd)? != "git" {
        return None;
    }
    let words: Vec<&str> = cmd.words.iter().skip(1).map(|w| w.text.as_str()).collect();
    let mut at = 0;
    while let Some(word) = words.get(at).filter(|word| word.starts_with('-')) {
        at += if gitguard::git_optarg(word) { 2 } else { 1 };
    }
    Some(words.get(at..).unwrap_or_default().to_vec())
}

/// Whether `cmd` is git that writes where a word after its subcommand points away ([`WRITES_WHERE_IT_POINTS`]).
fn writes_away(cmd: &SimpleCommand) -> bool {
    let Some(words) = git_words(cmd) else {
        return false;
    };
    WRITES_WHERE_IT_POINTS.iter().any(|sub| {
        let after = words.strip_prefix(*sub);
        after.is_some_and(|after| after.iter().any(|word| points_away(word)))
    })
}

/// Whether `path` is absolute, starts with `~`, or contains a `..` segment.
fn points_away(path: &str) -> bool {
    path.starts_with(['/', '~']) || path.split('/').any(|part| part == "..")
}

/// The text of a command, with a space between its words.
pub(super) fn spelled(words: &[Word]) -> String {
    let words: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
    words.join(" ")
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::names;
    use super::*;

    /// `sandbox.excludedCommands` of solana-ai-kit.
    const KIT: &[&str] = &[
        "surfpool *",
        "anchor test*",
        "git push *",
        "git pull *",
        "git fetch *",
        "gh pr *",
        "gh run *",
        "gh issue *",
    ];

    fn place(os: Os, excluded: &[&str]) -> Place {
        Place {
            os,
            home: Some("/home/u".into()),
            settings: Settings {
                excluded: excluded.iter().map(|e| e.to_string()).collect(),
                ..Settings::default()
            },
            env: |name| matches!(name, "HOME" | "PATH" | "USER").then(|| "x".into()),
            cwd: "/".into(),
        }
    }

    fn names_in(line: &str, place: &Place) -> Vec<String> {
        cannot_work(line, place)
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    #[test]
    fn the_commands_that_cannot_work_are_named() {
        for (line, named) in [
            ("npm test && git push", &["git push"][..]),
            ("git push 2>&1 | tail -3", &["git push"]),
            (
                "cd app && git add a && git commit -m x && git push",
                &["git commit", "git push"],
            ),
            ("cd app && npx playwright test", &["npx playwright"]),
            ("gh auth status 2>&1 | head", &["gh"]),
            ("gh pr checks 12 | head -40", &["gh"]),
            (
                "B=$(git branch --show-current); gh pr list --head \"$B\"",
                &["gh"],
            ),
            ("timeout 60 gh pr checks 1 --watch", &["gh"]),
            ("cd app && docker ps | head", &["docker"]),
            ("lsof -ti:3000 | xargs kill", &["lsof", "kill"]),
            ("python3 x.py && git config user.name x", &["git config"]),
            ("git worktree add ../x", &["git worktree add"]),
            ("git -C app branch -M main; make", &["git branch -M"]),
            ("make && terraform apply", &["terraform"]),
            (
                "gh pr list; git push; gh run list | cat",
                &["gh", "git push"],
            ),
            ("cd programs && anchor test", &["anchor test"]),
            ("surfpool start | head", &["surfpool"]),
            ("npm test", &[]),
            ("git status && git log --oneline -3", &[]),
            ("ls | head -3", &[]),
        ] {
            assert_eq!(names_in(line, &place(Os::Mac, KIT)), named, "{line}");
        }
    }

    #[test]
    fn a_line_that_claude_code_takes_out_names_none() {
        let kit = place(Os::Mac, KIT);
        for line in [
            "gh pr list",
            "gh pr view 1 2>&1",
            "git push",
            "git push -u origin HEAD",
            "git fetch && git pull",
        ] {
            assert!(names_in(line, &kit).is_empty(), "{line}");
            assert!(!names_in(line, &place(Os::Mac, &[])).is_empty(), "{line}");
        }
        for line in [
            "gh pr view 1 2>/dev/null",
            "GIT_TERMINAL_PROMPT=0 git push",
            "git push $(git remote | head -1)",
            "time git push",
        ] {
            assert!(!names_in(line, &kit).is_empty(), "{line}");
        }
    }

    #[test]
    fn what_the_solana_data_lets_out_counts_as_well() {
        let mac = place(Os::Mac, &[]);
        for (line, named) in [
            ("solana balance | head", &["solana"][..]),
            ("spl-token accounts 2>&1 | tail -3", &["spl-token"]),
            ("avm install 0.32.1 2>&1 | tail -3", &["avm"]),
            (
                "agave-install init 3.1.9 && solana --version",
                &["agave-install", "solana"],
            ),
            (
                "cargo install --locked x && x --version",
                &["cargo install"],
            ),
            (
                "anchor deploy --provider.cluster devnet | tail",
                &["anchor deploy"],
            ),
            ("cd programs && anchor test", &["anchor test"]),
            ("surfpool start | head", &["surfpool start"]),
            ("solana-keygen pubkey k.json | head", &[]),
            ("cargo build-sbf | tail", &[]),
        ] {
            assert_eq!(names_in(line, &mac), named, "{line}");
        }
        let linux = place(Os::Linux, &[]);
        assert_eq!(names_in("anchor deploy | tail", &linux), ["anchor deploy"]);
        assert_eq!(names_in("avm use 0.32.1 | tail", &linux), ["avm"]);
        for line in [
            "anchor test | tail",
            "anchor localnet | tail",
            "surfpool start | head",
        ] {
            assert!(names_in(line, &linux).is_empty(), "{line}");
        }
    }

    #[test]
    fn a_command_that_works_inside_on_linux_is_none() {
        let linux = place(Os::Linux, &[]);
        for line in [
            "git push | tail -3",
            "git fetch -q && git status",
            "anchor test | tail",
        ] {
            assert!(names_in(line, &linux).is_empty(), "{line}");
        }
        assert_eq!(names_in("docker ps | head", &linux), ["docker"]);
        assert_eq!(
            names_in("git push | tail -3", &place(Os::Linux, &["git push *"])),
            ["git push"]
        );
    }

    #[test]
    fn an_entry_of_the_settings_names_commands_as_a_permission_rule_does() {
        for (entry, command, fits_it) in [
            ("git push *", "git push", true),
            ("git push *", "git push origin main", true),
            ("git push *", "git pushx", false),
            ("git push:*", "git push origin main", true),
            ("git push:*", "git pushx", false),
            ("docker", "docker", true),
            ("docker", "docker ps", false),
            ("anchor test*", "anchor test", true),
            ("anchor test*", "anchor test --skip-build", true),
            ("anchor test*", "anchor build", false),
            ("rsync *:*/*", "rsync -a host:/srv/ x", true),
            ("rsync *:*/*", "rsync -a a b", false),
            ("npm run * --ci", "npm run e2e --ci", true),
            ("npm run * --ci", "npm run e2e", false),
            (" git push * ", "git push", true),
            ("*", "anything at all", true),
            ("", "", false),
            ("", "ls", false),
        ] {
            assert_eq!(names(entry, command), fits_it, "{entry}: {command}");
        }
    }

    /// On Linux `gh` can't reach its login inside only where that is in a keyring.
    #[test]
    fn gh_cannot_work_on_linux_when_its_login_is_no_file() {
        let home = std::env::temp_dir().join(format!("line_gh_{}", std::process::id()));
        let hosts = home.join(".config/gh/hosts.yml");
        std::fs::create_dir_all(hosts.parent().unwrap()).unwrap();
        let line = "gh auth status | head -3";
        let at = |env| Place {
            home: Some(home.clone()),
            env,
            ..place(Os::Linux, &[])
        };
        // Nobody is logged in: it can't work outside either.
        assert!(names_in(line, &at(|_| None)).is_empty());
        let user = "github.com:\n    users:\n        u:\n";
        std::fs::write(&hosts, format!("{user}    git_protocol: https\n")).unwrap();
        assert_eq!(names_in(line, &at(|_| None)), ["gh"]);
        let token = names_in(line, &at(|n| (n == "GH_TOKEN").then(|| "x".into())));
        assert!(token.is_empty());
        std::fs::write(&hosts, format!("{user}            oauth_token: x\n")).unwrap();
        assert!(names_in(line, &at(|_| None)).is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn aws_cannot_work_where_the_settings_close_its_folder() {
        let line = "aws s3 ls | head -3";
        for os in [Os::Mac, Os::Linux] {
            let mut place = place(os, &[]);
            assert!(names_in(line, &place).is_empty(), "{os:?}");
            place.settings.closed = vec!["~/.ssh".into(), "~/.aws".into()];
            assert_eq!(names_in(line, &place), ["aws"], "{os:?}");
        }
    }

    #[test]
    fn a_line_inside_is_read_for_the_network() {
        let linux = place(Os::Linux, &[]);
        let at = |line| inside(line, &linux);
        let read = |piped, connects, serves| {
            Some(Inside {
                piped,
                connects,
                serves,
            })
        };
        for (line, want) in [
            ("curl localhost:3000", read(false, true, false)),
            ("curl -s localhost:3000/api | jq .", read(true, true, false)),
            ("cd app && npm test 2>&1 | tail -5", read(true, true, false)),
            ("./scripts/seed.sh", read(false, true, false)),
            (
                "grep -rn ECONNREFUSED logs | head",
                read(true, false, false),
            ),
            ("cd app && git log -p", read(false, false, false)),
            (
                "for f in docs/*.md; do head -5 \"$f\" | cat; done",
                read(true, false, false),
            ),
            (
                "date; export A=1; mkdir -p out && cp notes.md out/ && cat out/notes.md | head",
                read(true, false, false),
            ),
            (
                "for p in a b; do node \"$p.js\" | tail -1; done",
                read(true, true, false),
            ),
            ("docker compose logs api | tail", read(true, false, false)),
            (
                "npm run dev & sleep 3; curl localhost:3000",
                read(false, true, true),
            ),
            (
                "bash -c 'next dev & sleep 2; curl localhost:3000'",
                read(false, true, true),
            ),
            ("cd anchor && anchor test", read(false, true, true)),
            (
                "anchor test --skip-local-validator",
                read(false, true, false),
            ),
            (
                "npx start-server-and-test dev 3000 test",
                read(false, true, true),
            ),
            ("npx start-test 3000 'npm run e2e'", read(false, true, true)),
            (
                "pnpm concurrently 'pnpm:dev' 'pnpm:e2e'",
                read(false, true, true),
            ),
            // `&&` and `&>` run nothing in the background.
            (
                "npm run build && npm start &> log",
                read(false, true, false),
            ),
        ] {
            assert_eq!(at(line), want, "{line}");
        }
        let kit = place(Os::Linux, KIT);
        assert_eq!(inside("git push", &kit), None);
        assert!(inside("git push | tail -3", &kit).is_some());
    }

    /// Claude Code keeps these in the sandbox whatever entry names them (its settings reference,
    /// `sandbox.excludedCommands`): a `git clone`, `git init`, `git worktree add`, `git worktree move` or `git bundle
    /// create` with a path argument that is absolute, starts with `~`, or contains a `..` segment.
    #[test]
    fn git_that_writes_where_a_path_points_away_stays_inside() {
        let block = place(
            Os::Mac,
            &[
                "git worktree add *",
                "git worktree move *",
                "git clone *",
                "git init *",
            ],
        );
        let all = place(Os::Mac, &["git *"]);
        for (line, place, named) in [
            (
                "git worktree add -b feat ../wt-feat",
                &block,
                "git worktree add",
            ),
            ("git worktree add /srv/wt feat", &block, "git worktree add"),
            ("git worktree add ~/wt", &block, "git worktree add"),
            (
                "git worktree add .worktrees/../../x",
                &block,
                "git worktree add",
            ),
            (
                "git worktree move .worktrees/a ../a",
                &block,
                "git worktree move",
            ),
            (
                "git clone https://github.com/a/b.git ~/tools",
                &block,
                "git clone",
            ),
            ("git clone -q . ../b", &block, "git clone"),
            ("git init /srv/x", &block, "git init"),
            ("git bundle create ../repo.bundle --all", &all, "git"),
            ("git clone https://github.com/a/b.git ~/tools", &all, "git"),
            // Past git's own options.
            ("git -c core.autocrlf=false clone -q . ../b", &all, "git"),
        ] {
            assert_eq!(names_in(line, place), [named], "{line}");
            assert!(inside(line, place).is_some(), "{line}");
        }
        for (line, place) in [
            ("git worktree add -b feat .worktrees/feat", &block),
            ("git worktree add .worktrees/a..b", &block),
            ("git init", &block),
            ("git clone https://github.com/a/b.git vendor/lib", &all),
            ("git commit -m ../x", &all),
            ("git log -- ../x", &all),
        ] {
            assert!(names_in(line, place).is_empty(), "{line}");
            assert_eq!(inside(line, place), None, "{line}");
        }
    }

    #[test]
    fn a_call_outside_that_names_tmpdir_is_told_where_that_is() {
        let place = Place {
            env: |name| (name == "TMPDIR").then(|| "/var/tmp/own".into()),
            ..place(Os::Mac, &[])
        };
        let said = note("gh pr create --body-file \"$TMPDIR/body.md\"", &place);
        assert_eq!(
            said.as_deref(),
            Some("This call runs outside Claude Code's sandbox, where $TMPDIR is /var/tmp/own, not the folder it is inside.")
        );
        assert_eq!(note("gh pr create --fill", &place), None);
    }
}
