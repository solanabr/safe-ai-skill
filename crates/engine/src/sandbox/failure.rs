//! What Claude is told after a Bash call that failed in Claude Code's sandbox.
//!
//! A command that can't work there names another cause: `gh` says that nobody is logged in, and Claude
//! believes it. [`sentence`] names the cause, and what the failure doesn't mean. It comes only when the
//! output shows what the sandbox does to that command, also after an exit of 0 (`gh pr list 2>&1 | head`),
//! and for the commands that inside see only what the same command started, when they found nothing.
//!
//! Any command may fail at the sandbox's network ([`network`](super::network)): a host that a client looks up by
//! itself is not found, and on Linux a server on `localhost` that another command started is not there. Then the
//! output alone shows it, after a call that failed or whose pipe hid that.

use std::collections::HashSet;

use super::line::{self, Os, Place};
use super::{network, solana};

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
        quiet || closed || network || signed
    }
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
    kinds.iter().any(|kind| kind.shown(&text, &reading))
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
    let mut shown = shown.into_iter().filter(|(name, kind)| {
        let git = is_git(name);
        kind.shown(&text, &Reading { git, ..reading })
    });
    let Some((first, kind)) = shown.next() else {
        return on_the_network(command, output, &text, place);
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
    Some(said(kind, &names, &files))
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
