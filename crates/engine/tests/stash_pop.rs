//! A `git stash pop`, `apply` or `branch` can bring back a project's `.safe-ai-skill/policy.yaml`
//! only from a stash that holds one (`gates::tamper`, through `keyfiles::discard`): with no stash,
//! or one that leaves the file alone, the Bash hooks have no opinion at any tier, headless too,
//! while a stash that carries a looser policy still asks, and headless denies. A `git stash -u`
//! leaves a policy that git ignores (as solana-ai-kit has it) alone, as git does; `-a` takes it.

mod common;

use std::process::Command;

use common::{decision_label, sh_path, Invocation, TempDir, Tier, TEST_HOOKS};

/// A project policy that tightens two reads, and one that gives up the second.
const TIGHT: &str =
    "solana: on\nsecrets:\n  deny_read_globs:\n    - \"**/*-keypair.json\"\n    - \"~/.ssh/**\"\n";
const LOOSE: &str = "solana: on\nsecrets:\n  deny_read_globs:\n    - \"**/*-keypair.json\"\n";

/// What git takes back to the stash, in the forms the hooks read.
const UNSTASH: &[&str] = &[
    "git stash pop",
    "git stash apply",
    "git stash pop --index",
    "git stash pop stash@{0}",
    "git stash apply 0",
    "git stash branch wip",
];

/// A home, a data folder and a repository whose policy says [`TIGHT`].
struct Project {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl Project {
    /// The policy committed, or gitignored as solana-ai-kit has it (`ignored`).
    fn new(ignored: bool) -> Self {
        let project = Project {
            home: TempDir::new("stashpop-home"),
            proj: TempDir::new("stashpop-proj"),
            data: TempDir::new("stashpop-data"),
        };
        project.write_policy(TIGHT);
        std::fs::write(project.proj.join("README.md"), "# r\n").expect("write README.md");
        if ignored {
            std::fs::write(project.proj.join(".gitignore"), ".safe-ai-skill/\n")
                .expect("write .gitignore");
        }
        project.git(&["init", "-q", "-b", "main"]);
        project.git(&["add", "-A"]);
        project.git(&["commit", "-q", "-m", "init"]);
        project
    }

    /// Run git in the project under the throwaway home; its output.
    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(self.proj.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", self.home.path())
            .output()
            .expect("run git");
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn write_policy(&self, text: &str) {
        let file = self.proj.join(".safe-ai-skill/policy.yaml");
        std::fs::create_dir_all(file.parent().expect("a folder")).expect("create .safe-ai-skill");
        std::fs::write(file, text).expect("write policy.yaml");
    }

    /// A global git config under the throwaway home that, through `head` (`[include]` or
    /// `[includeIf …]`, `{extra}` standing for the included file and `{proj}` for the project),
    /// takes in one whose `core.excludesFile` says `excludes`.
    fn global_include(&self, head: &str, excludes: &str) {
        let ignore = self.home.join("global-ignore");
        let extra = self.home.join("extra.gitconfig");
        std::fs::write(&ignore, excludes).expect("write the excludes file");
        let named = format!("[core]\n\texcludesFile = {}\n", sh_path(&ignore));
        std::fs::write(&extra, named).expect("write the included config");
        let head = head
            .replace("{extra}", &sh_path(&extra))
            .replace("{proj}", &sh_path(self.proj.path()));
        std::fs::write(self.home.join(".gitconfig"), head).expect("write .gitconfig");
    }

    /// The stricter decision of the two Bash hooks on `command`: `D`, `A` or `-`.
    fn verdict(&self, tier: Tier, ci: bool, command: &str) -> &'static str {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let mut worst = "-";
        for sub in ["gate-bash", "gate-bash-secrets"] {
            let mut run = Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .tier(tier)
                .stdin(input.to_string());
            if ci {
                run = run.env("CI", "true");
            }
            worst = match (worst, decision_label(&run.run()).as_str()) {
                (_, "deny") | ("D", _) => "D",
                (_, "ask") | ("A", _) => "A",
                _ => "-",
            };
        }
        worst
    }

    /// The verdicts at Relaxed, Medium and High, then headless (`CI=true`) at Relaxed:
    /// `AAA/D`. With `test-hooks`, Off comes first: `-|AAA/D`.
    fn row(&self, command: &str) -> String {
        let tiers =
            [Tier::Relaxed, Tier::Medium, Tier::High].map(|t| self.verdict(t, false, command));
        let row = format!(
            "{}/{}",
            tiers.concat(),
            self.verdict(Tier::Relaxed, true, command)
        );
        match TEST_HOOKS {
            true => format!("{}|{row}", self.verdict(Tier::Off, false, command)),
            false => row,
        }
    }

    /// Fails with each of `commands` whose row is not `want` ([`Project::row`], Off left out).
    fn expect(&self, want: &str, commands: &[&str]) {
        let want = match TEST_HOOKS {
            true => format!("-|{want}"),
            false => want.to_string(),
        };
        let wrong: Vec<String> = commands
            .iter()
            .filter_map(|cmd| {
                let got = self.row(cmd);
                (got != want).then(|| format!("want {want}, got {got}: {cmd}"))
            })
            .collect();
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }
}

#[test]
fn a_pop_with_no_stash_has_no_opinion() {
    for ignored in [true, false] {
        let project = Project::new(ignored);
        assert_eq!(project.git(&["stash", "list"]), "");
        project.expect("---/-", UNSTASH);
    }
}

#[test]
fn a_stash_that_leaves_the_policy_alone_has_no_opinion() {
    let project = Project::new(true);
    std::fs::write(project.proj.join("README.md"), "# changed\n").expect("write README.md");
    project.git(&["stash", "-q"]);
    std::fs::write(project.proj.join("notes.md"), "n\n").expect("write notes.md");
    project.git(&["stash", "-q", "-u"]);
    project.expect("---/-", UNSTASH);
}

#[test]
fn a_stash_that_carries_a_looser_policy_still_asks() {
    let committed = Project::new(false);
    committed.write_policy(LOOSE);
    committed.git(&["stash", "-q"]);
    committed.expect("AAA/D", UNSTASH);
    // Ignored, the policy goes into a stash with `-a`, among its untracked files.
    let ignored = Project::new(true);
    ignored.write_policy(LOOSE);
    ignored.git(&["stash", "-q", "-a"]);
    ignored.write_policy(TIGHT);
    ignored.expect("AAA/D", UNSTASH);
}

#[test]
fn a_stash_of_untracked_files_leaves_an_ignored_policy() {
    let project = Project::new(true);
    std::fs::write(project.proj.join("notes.md"), "n\n").expect("write notes.md");
    // `-u` leaves what git ignores, a pathspec naming it included.
    project.expect(
        "---/-",
        &[
            "git stash -u",
            "git stash push -u -m wip",
            "git stash --include-untracked",
            "git stash push -u -- .safe-ai-skill",
        ],
    );
    // `-a` takes ignored files too.
    project.expect(
        "AAA/D",
        &[
            "git stash -a",
            "git stash --all",
            "git stash push -a -m wip",
        ],
    );
}

#[test]
fn a_stash_of_untracked_files_takes_a_policy_git_does_not_ignore() {
    let project = Project::new(false);
    project.git(&["rm", "-q", "--cached", ".safe-ai-skill/policy.yaml"]);
    project.git(&["commit", "-q", "-m", "untrack"]);
    project.expect(
        "AAA/D",
        &[
            "git stash -u",
            "git stash --include-untracked",
            "git stash push -u -- .safe-ai-skill",
        ],
    );
    project.expect("---/-", &["git stash push -u -- README.md", "git stash"]);
}

#[test]
fn a_global_include_leaves_it_to_the_projects_gitignore() {
    for head in [
        "[include]\n\tpath = {extra}\n",
        "[includeIf \"gitdir:{proj}/\"]\n\tpath = {extra}\n",
    ] {
        // Gitignored by the project; the global excludes file would take it back, but it
        // ranks below the project's `.gitignore`.
        let project = Project::new(true);
        project.global_include(head, "!.safe-ai-skill/\n!policy.yaml\n");
        project.expect("---/-", &["git stash -u", "git stash --include-untracked"]);
        project.expect("AAA/D", &["git stash -a"]);
    }
}

#[test]
fn a_policy_only_a_global_excludes_file_ignores_keeps_the_ask() {
    let project = Project::new(false);
    project.git(&["rm", "-q", "--cached", ".safe-ai-skill/policy.yaml"]);
    project.git(&["commit", "-q", "-m", "untrack"]);
    project.global_include("[include]\n\tpath = {extra}\n", ".safe-ai-skill/\n");
    project.expect("AAA/D", &["git stash -u", "git stash --include-untracked"]);
}
