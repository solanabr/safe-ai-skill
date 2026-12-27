//! `git clean -X` removes what git ignores, and that is where a project keeps its env files and keys.
//! The git guard asks when one of them would go, judged here in real repositories.

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use safe_ai_skill::gate::Verdict;
use safe_ai_skill::gates::{gitguard, wipe};
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::policy::Policy;

const ENV: &str = "API_URL=http://localhost:3000\n";
/// What each tier says, from Off to High.
const ASKS: [&str; 4] = ["ask", "ask", "deny", "deny"];
const SILENT: [&str; 4] = [""; 4];

struct Repo(PathBuf);

impl Repo {
    /// A repository with a tracked file, the usual ignore rules, and what tools leave behind. The home is
    /// an empty one, so that the user's own ignore rules change nothing.
    fn new(tag: &str) -> Repo {
        static HOME: OnceLock<()> = OnceLock::new();
        let base = std::env::temp_dir().join(format!("sas-clean-{}", std::process::id()));
        HOME.get_or_init(|| {
            std::env::set_var("HOME", base.join("home"));
            std::env::set_var("XDG_CONFIG_HOME", base.join("home/.config"));
        });
        let dir = base.join(tag);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let repo = Repo(dir.canonicalize().unwrap());
        repo.git(&["init", "-q"]);
        repo.write(
            ".gitignore",
            ".env\n.env.local\n*.pem\n*.log\n/keys/\ntarget/\ntest-ledger/\ndist/\nref/\n",
        );
        repo.write("src/lib.rs", "");
        repo.git(&["add", "."]);
        repo.write("debug.log", "x\n");
        repo.write("target/deploy/app-keypair.json", "[]");
        repo.write("test-ledger/validator-keypair.json", "[]");
        repo.write("dist/.env", ENV);
        repo
    }

    fn git(&self, args: &[&str]) {
        let run = Command::new("git").args(args).current_dir(&self.0).output();
        let run = run.unwrap();
        assert!(run.status.success(), "git {args:?}: {run:?}");
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn verdict(&self, command: &str, tier: Tier) -> (&'static str, String) {
        match gitguard::decide(command, &self.0, &Policy::default(), tier) {
            Some(Verdict::Ask(reason)) => ("ask", reason),
            Some(Verdict::Deny(reason)) => ("deny", reason),
            _ => ("", String::new()),
        }
    }

    fn expect(&self, want: [&str; 4], commands: &[&str]) {
        for command in commands {
            let got = Tier::ALL.map(|tier| self.verdict(command, tier).0);
            assert_eq!(got, want, "{command}");
        }
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A delete of all that git lists as ignored takes what `git clean -fdX` takes, and is judged as that one:
/// silent where tools make it again, asked about where an env file or a key is among it.
#[test]
fn a_delete_of_what_git_lists_as_ignored_is_judged_as_a_clean() {
    let repo = Repo::new("listed");
    let expect = |want: [&str; 3], commands: &[&str]| {
        for command in commands {
            let got = [Tier::Relaxed, Tier::Medium, Tier::High].map(|tier| {
                let mut policy = Policy::default();
                policy.runtime.tier = tier;
                match wipe::decide(command, &repo.0, &policy, tier, false) {
                    Some(Verdict::Ask(_)) => "ask",
                    Some(Verdict::Deny(_)) => "deny",
                    _ => "",
                }
            });
            assert_eq!(got, want, "{command}");
        }
    };
    let ignored = [
        "rm -rf $(git ls-files -o -i --exclude-standard --directory)",
        "rm -rf $(git ls-files -oi --exclude-standard)",
        "rm -rf $(git ls-files --others --ignored --exclude-standard . | sort)",
        "git ls-files -z -oi --exclude-standard --directory | xargs -0 rm -rf",
        "rm -rf $(git -C . ls-files -oi --exclude-standard)",
        "cd src && rm -rf $(git ls-files -oi --exclude-standard :/)",
        // Without `-r` it takes the files, and an env file is one.
        "git ls-files --others --ignored --exclude-standard | xargs rm -f",
        "rm -f $(git ls-files -oi --exclude-standard)",
    ];
    // Without `-i`, with the files under git, and by patterns of its own it lists others.
    let others = [
        "rm -rf $(git ls-files -o --exclude-standard)",
        "git ls-files --others --exclude-standard | xargs rm -rf",
        "rm -rf $(git ls-files)",
        "rm -rf $(git ls-files -c -i --exclude-standard)",
        "rm -rf $(git ls-files -o -i -x '*.rs')",
    ];
    expect(["", "", ""], &ignored);
    expect(["ask", "deny", "deny"], &others);
    // A repository in the project, with commits of its own, goes as it does typed.
    repo.write("ref/lib/.git/refs/heads/main", "1111111\n");
    repo.write(
        "ref/lib/.git/logs/HEAD",
        "0000000 1111111 Dev <d@x> 1764700100 +0000\tcommit: work\n",
    );
    expect(["", "", ""], &["rm -rf ref/lib", "rm -rf ref"]);
    expect(["", "", ""], &ignored);
    repo.write(".env", ENV);
    expect(["ask", "deny", "deny"], &ignored);
    // It lists what is below the folder it runs in.
    expect(
        ["", "", ""],
        &[
            "cd src && rm -rf $(git ls-files -oi --exclude-standard)",
            // Untracked files may go one by one.
            "git ls-files --others --exclude-standard | xargs rm -f",
        ],
    );
}

#[test]
fn what_tools_make_again_may_go() {
    let repo = Repo::new("routine");
    // Env files without a value in them, or for everybody.
    repo.write(".env", "API_KEY=\n");
    repo.write(".env.example", ENV);
    // A certificate.
    repo.write("ca.pem", "-----BEGIN CERTIFICATE-----\nQUJD\n");
    repo.expect(
        SILENT,
        &[
            "git clean -fdX",
            "git clean -fX",
            "git clean -ffdX",
            "git clean -fdX .",
            "git clean -fdX target dist",
            "git clean -fdx target",
        ],
    );
    // One that git holds stays.
    repo.write(".env", ENV);
    repo.git(&["add", "-f", ".env"]);
    repo.expect(SILENT, &["git clean -fdX"]);
}

#[test]
fn an_ignored_env_file_counts_when_the_command_removes_it() {
    let repo = Repo::new("env");
    repo.write(".env", ENV);
    repo.expect(
        ASKS,
        &[
            "git clean -fdX",
            "git clean -fX",
            "git clean -d --force -X .",
            "git clean -fX .env",
            "git clean -fdX -- '.env*'",
            "git clean -fdX \"$DIR\"",
            "git -C . clean -fdX",
            "sh -c 'git clean -fdX'",
            "cargo clean && git clean -fdX && cargo build",
            "cd src && git clean -fdX ..",
            "cd src && git clean -fdX :/",
            // Other files are left out, or more are taken.
            "git clean -fdX -e '!.env.local'",
            "git clean -fdX -e .env",
            "git clean -fdX ':!src'",
        ],
    );
    repo.expect(
        SILENT,
        &[
            "git clean -ndX",
            "git clean -fdX --dry-run",
            // It starts where it runs.
            "git clean -fdX src",
            "cd src && git clean -fdX",
            "git -C src clean -fdX",
            "git clean -fdX '*.log'",
            // The file is left out.
            "git clean -fdX -e '!.env'",
            "git clean -fdXe '!.env*'",
            "git clean -fdX --exclude='!/.env'",
            "git clean -fdX --exclude '!.env' -e '!.env.local'",
            "git clean -fdX ':!.env'",
            "git clean -fdX . ':(exclude).env*'",
        ],
    );
}

/// A folder that git ignores goes as a whole: a pathspec for something in it does not keep it.
#[test]
fn a_key_in_an_ignored_folder_goes_with_the_folder() {
    let repo = Repo::new("folder");
    repo.write("keys/app-keypair.json", "[]");
    repo.expect(
        ASKS,
        &[
            "git clean -fdX",
            "git clean -fX keys",
            "git clean -fdX ':!keys'",
            "git clean -fdX -e '!app-keypair.json'",
        ],
    );
    repo.expect(
        SILENT,
        &[
            // Without `-d` folders stay.
            "git clean -fX",
            "git clean -fdX -e '!keys'",
            "git clean -fdX -e '!/keys/'",
            "git clean -fdX src",
        ],
    );
}

/// Git looks at each file in an ignored folder that also holds tracked ones, with or without `-d`.
#[test]
fn an_ignored_folder_with_tracked_files_does_not_go_whole() {
    let repo = Repo::new("mixed");
    repo.write("keys/README.md", "");
    repo.git(&["add", "-f", "keys/README.md"]);
    repo.write("keys/app-keypair.json", "[]");
    repo.expect(ASKS, &["git clean -fdX", "git clean -fX"]);
    let kept = [
        "git clean -fdX ':!keys/app-keypair.json'",
        "git clean -fX -e '!/keys'",
    ];
    repo.expect(SILENT, &kept);
}

#[test]
fn a_repository_in_the_tree_stays_unless_forced_twice() {
    let repo = Repo::new("nested");
    repo.write("ref/lib/.env", ENV);
    repo.expect(ASKS, &["git clean -fdX"]);
    repo.write("ref/lib/.git/HEAD", "ref: refs/heads/main\n");
    repo.expect(SILENT, &["git clean -fdX"]);
    repo.expect(ASKS, &["git clean -ffdX", "git clean -f -f -d -X"]);
}

/// The reason names a file and the options that keep them all, never what they hold.
#[test]
fn the_reason_tells_how_to_keep_the_files() {
    let repo = Repo::new("reason");
    repo.write(".env", ENV);
    repo.write("keys/app-keypair.json", "[]");
    // Ignored with its folder and by its own name.
    repo.write("keys/server.pem", &pem());
    for tier in Tier::ALL {
        let (_, reason) = repo.verdict("git clean -fdX", tier);
        assert!(
            reason.contains(".env (env file with values) and 2 more"),
            "{reason}"
        );
        assert!(!reason.contains("localhost"), "{reason}");
        let keep = reason.split("(add ").nth(1).unwrap();
        let keep = keep.split(" to keep them)").next().unwrap();
        repo.expect(SILENT, &[&format!("git clean -fdX {keep}")]);
    }
}

fn pem() -> String {
    let body = "QUJD".repeat(16);
    format!(
        "-----BEGIN {0} KEY-----\n{body}\n-----END {0} KEY-----\n",
        "PRIVATE"
    )
}

/// What each tier says, from Off to High, on a line the agent typed whose clean removes no file.
const SPARED: [&str; 4] = ["", "", "deny", "deny"];

impl Repo {
    /// [`Repo::expect`] for a line the agent typed, judged where it runs.
    fn expect_line(&self, want: [&str; 4], commands: &[&str]) {
        for command in commands {
            let got = Tier::ALL.map(|tier| {
                match gitguard::decide_line(command, &self.0, &Policy::default(), tier) {
                    Some(Verdict::Ask(_)) => "ask",
                    Some(Verdict::Deny(_)) => "deny",
                    _ => "",
                }
            });
            assert_eq!(got, want, "{command}");
        }
    }
}

#[test]
fn a_clean_that_removes_no_file_has_no_opinion_below_medium() {
    let repo = Repo::new("lossless");
    // Besides the tracked files, only ignored ones.
    repo.expect_line(
        SPARED,
        &[
            "git clean -fd",
            "git clean -f",
            "git clean -ffd",
            "git clean -fd src/",
            "git clean -fd -- '*.rs'",
            "cd src && git clean -fd",
            "git -C src clean -fd",
            "git status && git clean -fd",
        ],
    );
    // `-x` takes the ignored ones too.
    repo.expect_line(ASKS, &["git clean -fdx", "git clean -fx -- debug.log"]);
    // The same text found in another command, whose directory is not known, keeps its ask.
    repo.expect(ASKS, &["git clean -fd"]);
    repo.write("notes.txt", "mine\n");
    repo.expect_line(
        ASKS,
        &[
            "git clean -fd",
            "git clean -f",
            "git clean -fd -- notes.txt",
            "git clean -fd :/",
            "cd src && git clean -fd ..",
        ],
    );
    // Out of the clean's reach.
    repo.expect_line(SPARED, &["git clean -fd src/", "cd src && git clean -fd"]);
}

#[test]
fn a_repository_in_the_tree_counts_for_a_lossless_clean_only_when_forced_twice() {
    let repo = Repo::new("nested-lossless");
    repo.write("vendor/lib/a.txt", "x\n");
    repo.write("vendor/lib/.git/HEAD", "ref: refs/heads/main\n");
    // Without objects and refs it is no repository to git, which removes what is in it.
    repo.expect_line(ASKS, &["git clean -fd"]);
    std::fs::create_dir_all(repo.0.join("vendor/lib/.git/objects")).unwrap();
    std::fs::create_dir_all(repo.0.join("vendor/lib/.git/refs")).unwrap();
    repo.expect_line(SPARED, &["git clean -fd"]);
    repo.expect_line(ASKS, &["git clean -ffd", "git clean -f -f -d"]);
}
