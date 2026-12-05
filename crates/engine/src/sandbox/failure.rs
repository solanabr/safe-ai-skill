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
            Kind::Signing | Kind::Toolchain => &[][..],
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
    Some(said(kind, &names))
}

/// The sentence about `names` of `kind`.
fn said(kind: Kind, names: &[String]) -> String {
    let list = match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, others)) => format!("{} and {last}", others.join(", ")),
        None => String::new(),
    };
    let (them, works, sees) = match names.len() {
        1 => ("it", "works", "sees"),
        _ => ("they", "work", "see"),
    };
    let caused = "The sandbox caused this failure:";
    let inside = "inside Claude Code's sandbox";
    let after = format!("{them} {works} outside the sandbox.");
    match kind {
        Kind::Login => format!(
            "{caused} {list} can't reach the user's login {inside}, so this says nothing about whether the \
             user is logged in or has access; {after}"
        ),
        Kind::Daemon => format!(
            "{caused} {list} can't reach the Docker daemon {inside}, so this says nothing about whether Docker \
             runs; {after}"
        ),
        Kind::Settings => format!(
            "{caused} {list} can't write the repository's settings {inside}, so this says nothing about the \
             repository; {after}"
        ),
        Kind::Processes => format!(
            "{list} {sees} only what the same command started {inside}, so this says nothing about other \
             processes or ports; {after}"
        ),
        Kind::Signals => format!(
            "{caused} {list} can reach only what the same command started {inside}, so this says nothing about \
             other processes; {after}"
        ),
        Kind::Signing => format!(
            "{caused} git can't reach the signing key {inside}, so this says nothing about the key; {list} \
             {works} outside the sandbox."
        ),
        Kind::Toolchain => format!(
            "{caused} {list} can't switch to the Solana version the project needs {inside}, so this says nothing \
             about the project or its code; {after}"
        ),
        Kind::Cluster => format!(
            "{caused} {list} can't reach the cluster's RPC host {inside}, so this says nothing about the cluster \
             or the network; {after}"
        ),
        Kind::Other => format!(
            "{caused} {list} can't work {inside}, so this says nothing about the project or its setup; {after}"
        ),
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

    const GH: &str = "`gh` can't reach the user's login inside Claude Code's sandbox, so this says nothing \
                      about whether the user is logged in or has access; it works outside the sandbox.";

    #[test]
    fn the_sentence_names_the_cause_and_what_it_does_not_mean() {
        let token =
            "X Failed to log in to github.com account example (default)\n  - The token in default \
                     is invalid.\n  - To re-authenticate, run: gh auth login -h github.com";
        let caused = format!("The sandbox caused this failure: {GH}");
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
                "The sandbox caused this failure: `git push` can't reach the user's login inside Claude Code's \
                 sandbox, so this says nothing about whether the user is logged in or has access; it works \
                 outside the sandbox.",
            ),
            (
                "git push 2>&1 | tail -3 && gh pr create --fill",
                worked("fatal: could not read Username for 'https://github.com': Device not configured"),
                "The sandbox caused this failure: `git push` and `gh` can't reach the user's login inside Claude \
                 Code's sandbox, so this says nothing about whether the user is logged in or has access; they \
                 work outside the sandbox.",
            ),
            (
                "cd app && docker ps | head",
                worked("Cannot connect to the Docker daemon at unix:///Users/u/.docker/run/docker.sock. Is the docker daemon running?"),
                "The sandbox caused this failure: `docker` can't reach the Docker daemon inside Claude Code's \
                 sandbox, so this says nothing about whether Docker runs; it works outside the sandbox.",
            ),
            (
                "git remote add upstream https://x/y.git",
                failed("error: could not lock config file .git/config: Operation not permitted"),
                "The sandbox caused this failure: `git remote` can't write the repository's settings inside \
                 Claude Code's sandbox, so this says nothing about the repository; it works outside the sandbox.",
            ),
            (
                "lsof -ti:3000 | head",
                worked(""),
                "`lsof` sees only what the same command started inside Claude Code's sandbox, so this says \
                 nothing about other processes or ports; it works outside the sandbox.",
            ),
            (
                "pgrep -f vite; ps aux | grep vite",
                failed("pgrep: Cannot get process list"),
                "`pgrep` and `ps` see only what the same command started inside Claude Code's sandbox, so this \
                 says nothing about other processes or ports; they work outside the sandbox.",
            ),
            (
                "git add a && git commit -m x && git push",
                failed("error: gpg failed to sign the data\nfatal: failed to write commit object"),
                "The sandbox caused this failure: git can't reach the signing key inside Claude Code's sandbox, so \
                 this says nothing about the key; `git commit` works outside the sandbox.",
            ),
            (
                "cd app && npx playwright test",
                failed("browserType.launch: Target page, context or browser has been closed"),
                "The sandbox caused this failure: `npx playwright` can't work inside Claude Code's sandbox, so \
                 this says nothing about the project or its setup; it works outside the sandbox.",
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
        assert!(said.is_some_and(|s| s.contains("`make deploy` can't work")));
    }

    const CLUSTER: &str = "The sandbox caused this failure: `solana` can't reach the cluster's RPC host inside Claude \
                           Code's sandbox, so this says nothing about the cluster or the network; it works outside \
                           the sandbox.";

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
        assert!(said.is_some_and(|s| s.contains("`spl-token` can't reach the cluster's RPC host")));
        let said = sentence("cd app && anchor deploy", &failed(&devnet), &place);
        assert!(
            said.is_some_and(|s| s.contains("`anchor deploy` can't reach the cluster's RPC host"))
        );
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

    const ANCHOR: &str = "The sandbox caused this failure: `anchor` can't switch to the Solana version the project \
                          needs inside Claude Code's sandbox, so this says nothing about the project or its code; it \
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
