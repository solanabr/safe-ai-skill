//! What Claude is told after a Bash call that failed in Claude Code's sandbox.
//!
//! A command that can't work there names another cause: `gh` says that nobody is logged in, and Claude
//! believes it. [`sentence`] names the cause, and what the failure doesn't mean. It comes only when the
//! output shows what the sandbox does to that command, also after an exit of 0 (`gh pr list 2>&1 | head`),
//! and for the commands that inside see only what the same command started, when they found nothing.

use super::line::{self, Place};
use super::solana;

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
}

/// What any program prints that the sandbox has stopped, in lowercase.
const ANY: &[&str] = &["operation not permitted", "read-only file system"];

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
        }
    }

    /// Whether `output` (in lowercase) shows that the sandbox has stopped a command of this kind.
    fn shown(self, output: &str, failed: bool) -> bool {
        let quiet = match self {
            Kind::Processes => failed || output.trim().is_empty(),
            Kind::Signals => failed,
            _ => false,
        };
        // A hook of the repository may have stopped the commit, and a build that doesn't switch anything.
        let any = match self {
            Kind::Signing | Kind::Toolchain | Kind::Protected => &[][..],
            _ => ANY,
        };
        let after_failure = match self {
            Kind::Toolchain if failed => solana::WENT_ON,
            _ => &[],
        };
        let mut signs = any.iter().chain(self.signs()).chain(after_failure);
        let closed = self == Kind::Cluster && solana::names_a_closed_host(output);
        quiet || closed || signs.any(|sign| output.contains(sign))
    }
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
    ];
    kinds.iter().any(|kind| kind.shown(&text, output.failed))
}

/// What Claude is told about a call of `command` that ran inside the sandbox and gave back `output`: one
/// sentence about the commands that failed because they can't work there, or none.
pub fn sentence(command: &str, output: &Output, place: &Place) -> Option<String> {
    let text = output.text.to_ascii_lowercase();
    let shown = line::cannot_work(command, place);
    let mut shown = shown
        .into_iter()
        .filter(|(_, kind)| kind.shown(&text, output.failed));
    let (first, kind) = shown.next()?;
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

/// What git prints for a file it could not replace: `error: unable to unlink old '<file>': …`.
const UNLINKED: &str = "unable to unlink old '";

/// The files git says it could not replace, each once, as it names them.
fn unlinked(text: &str) -> Vec<String> {
    let mut files: Vec<String> = Vec::new();
    for (at, _) in text.match_indices(UNLINKED) {
        let rest = &text[at + UNLINKED.len()..];
        let file = rest.split('\'').next().unwrap_or_default();
        if !file.is_empty() && rest.contains('\'') && !files.iter().any(|f| f == file) {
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
    }
}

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

    #[test]
    fn a_closed_rpc_host_is_explained() {
        let place = place(&[]);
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
        let place = place(&[]);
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

    #[test]
    fn nothing_to_read_is_seen_before_the_line_is() {
        assert!(may_show(&worked("x509: OSStatus -26276")));
        assert!(may_show(&worked(AVM)));
        assert!(!may_show(&worked(WENT_ON)));
        assert!(may_show(&worked("")));
        assert!(may_show(&failed("anything")));
        assert!(!may_show(&worked("7\tupdate the readme\treadme\tOPEN")));
    }
}
