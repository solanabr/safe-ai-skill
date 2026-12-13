//! A linked worktree of the repository the session is rooted in. An agent moved into
//! `<root>/.claude/worktrees/<name>` (`EnterWorktree`, `isolation: worktree`) runs its hooks
//! there while `CLAUDE_PROJECT_DIR` stays at the root. The worktree is the session's project: it
//! never runs below the tier of the session's checkout, and its env files are the project's,
//! judged by the same rows as the root's. A nested repository, a submodule or a worktree of
//! another repository stays another project.
//!
//! Commands are only ever fed to the hook as strings; the repositories are files written by
//! the test, as `git worktree add` lays them out.

mod common;

use std::path::{Path, PathBuf};

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

const ENV: &str = "NEXT_PUBLIC_RPC_URL=http://localhost:8899\nHELIUS_API_KEY=abc123\n";

/// Lay out a linked worktree of the repository whose git dir is `git_dir` at `work`, as `git
/// worktree add` does: `<git_dir>/worktrees/<name>` with `commondir` and `gitdir`, and a `.git`
/// file in the work tree naming it (`gitdir` as written, absolute or relative).
fn link_worktree(git_dir: &Path, work: &Path, name: &str, gitdir: &str) {
    let admin = git_dir.join("worktrees").join(name);
    std::fs::create_dir_all(&admin).unwrap();
    std::fs::write(admin.join("commondir"), "../..\n").unwrap();
    std::fs::write(
        admin.join("gitdir"),
        format!("{}\n", work.join(".git").display()),
    )
    .unwrap();
    std::fs::create_dir_all(work).unwrap();
    std::fs::write(work.join(".git"), format!("gitdir: {gitdir}\n")).unwrap();
}

struct World {
    home: TempDir,
    data: TempDir,
    root: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            data: TempDir::new(&format!("{tag}-data")),
            root: TempDir::new(&format!("{tag}-root")),
        };
        let git = w.root.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        let admin = git.join("worktrees/feat");
        link_worktree(&git, &w.feat(), "feat", &admin.to_string_lossy());
        w
    }

    /// The worktree Claude Code makes for an isolated agent.
    fn feat(&self) -> PathBuf {
        self.root.join(".claude/worktrees/feat")
    }

    /// The decision of hook `sub` on a `tool` call made in `cwd`, in a session rooted at
    /// `project`.
    fn pre(
        &self,
        tier: Tier,
        (cwd, project): (&Path, &Path),
        (sub, tool): (&str, &str),
        input: Value,
    ) -> String {
        decision_label(
            &Invocation::new(&[sub])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .tier(tier)
                .env("CLAUDE_PROJECT_DIR", &project.to_string_lossy())
                .stdin(
                    json!({
                        "hook_event_name": "PreToolUse",
                        "cwd": cwd,
                        "tool_name": tool,
                        "tool_input": input,
                    })
                    .to_string(),
                )
                .run(),
        )
    }

    /// A mainnet deploy from `cwd` at the default tier: an ask at Relaxed, a deny at High.
    fn deploy(&self, cwd: &Path, project: &Path) -> String {
        let input = json!({ "command": "solana program deploy x.so -u mainnet-beta" });
        self.pre(Tier::Relaxed, (cwd, project), ("gate-bash", "Bash"), input)
    }
}

impl World {
    /// The decisions of env reads made in `dir`, in a session rooted at `project`: Read `.env`
    /// and `.env.local`, then `cat`, `source` and `grep` of `.env`.
    fn env_reads(&self, tier: Tier, dir: &Path, project: &Path) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for name in [".env", ".env.local"] {
            std::fs::write(dir.join(name), ENV).unwrap();
            let file = dir.join(name);
            let input = json!({ "file_path": file });
            let got = self.pre(tier, (dir, project), ("gate-read", "Read"), input);
            out.push((format!("Read {} at {tier:?}", file.display()), got));
        }
        for command in ["cat .env", "source .env && npm run dev", "grep HELIUS .env"] {
            let input = json!({ "command": command });
            let got = self.pre(tier, (dir, project), ("gate-bash-secrets", "Bash"), input);
            out.push((format!("{command} in {} at {tier:?}", dir.display()), got));
        }
        out
    }
}

#[test]
fn a_worktrees_env_files_follow_the_rows_of_the_roots() {
    let w = World::new("wt-env");
    let (root, feat) = (w.root.path().to_path_buf(), w.feat());
    // `worktree.useRelativePaths`: the `.git` file names its git dir relatively.
    let rel = root.join(".claude/worktrees/rel");
    let git = root.join(".git");
    link_worktree(&git, &rel, "rel", "../../../.git/worktrees/rel");
    for tier in tiers() {
        // Project env reads are denied from Medium.
        let want = if tier >= Tier::Medium { "deny" } else { "" };
        // The root, its worktrees, and a session started in a worktree.
        for (dir, project) in [
            (&root, &root),
            (&feat, &root),
            (&rel, &root),
            (&feat, &feat),
        ] {
            for (what, got) in w.env_reads(tier, dir, project) {
                assert_eq!(got, want, "{what}");
            }
        }
    }
}

#[test]
fn another_projects_env_files_stay_denied_below_the_root() {
    let w = World::new("wt-other");
    let root = w.root.path().to_path_buf();
    // A nested repository, a submodule checkout and another repository's worktree.
    let nested = root.join("vendor/lib");
    std::fs::create_dir_all(nested.join(".git")).unwrap();
    let sub = root.join("libs/sub");
    std::fs::create_dir_all(root.join(".git/modules/sub")).unwrap();
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join(".git"), "gitdir: ../../.git/modules/sub\n").unwrap();
    let other = TempDir::new("wt-other-repo");
    let (other_git, foreign) = (other.join(".git"), root.join("ext/x"));
    let admin = other_git.join("worktrees/x");
    link_worktree(&other_git, &foreign, "x", &admin.to_string_lossy());
    for tier in tiers() {
        // Off turns the hooks off.
        let want = if tier == Tier::Off { "" } else { "deny" };
        for dir in [&nested, &sub, &foreign] {
            for (what, got) in w.env_reads(tier, dir, &root) {
                assert_eq!(got, want, "{what}");
            }
        }
    }
}

/// The tier a file sets for the session's checkout holds in its worktree, which lacks the file:
/// here the project's policy, left untracked.
#[test]
fn a_tier_file_of_the_session_checkout_holds_in_its_worktree() {
    let w = World::new("wt-file");
    let (root, feat) = (w.root.path().to_path_buf(), w.feat());
    std::fs::create_dir_all(root.join(".safe-ai-skill")).unwrap();
    std::fs::write(root.join(".safe-ai-skill/policy.yaml"), "tier: high\n").unwrap();
    assert_eq!(w.deploy(&root, &root), "deny", "the session's checkout");
    assert_eq!(w.deploy(&feat, &root), "deny", "its worktree");
    for (what, got) in w.env_reads(Tier::Relaxed, &feat, &root) {
        assert_eq!(got, "deny", "{what}, with the session's checkout at high");
    }
    // A session started in the worktree is rooted there. Its repository's main checkout has no
    // files of its own here (no index, as in a bare repository): the worktree's own tier applies.
    assert_eq!(w.deploy(&feat, &feat), "ask", "a session in the worktree");
    // Where the main checkout has files, its tier is the worktree's floor.
    std::fs::write(root.join(".git/index"), "").unwrap();
    assert_eq!(w.deploy(&feat, &feat), "deny", "a session in the worktree");
}

/// The user's own per-project choice, which needs a trusted data dir.
#[cfg(feature = "test-hooks")]
#[test]
fn a_project_tier_the_user_chose_holds_in_its_worktree() {
    use safe_ai_skill::tierstate::{apply, root_key, Change};
    let w = World::new("wt-user");
    let root = std::fs::canonicalize(w.root.path()).unwrap();
    assert_eq!(w.deploy(&w.feat(), &root), "ask", "before the choice");
    let dir = safe_ai_skill::datadir::DataDir {
        path: w.data.path().to_path_buf(),
        trusted: true,
    };
    let change = Change {
        project: Some(root_key(&root)),
        tier: Some(Tier::High),
        env_read: None,
        clear: false,
    };
    apply(&dir, &change, 0).unwrap();
    assert_eq!(w.deploy(&root, &root), "deny", "the session's checkout");
    assert_eq!(w.deploy(&w.feat(), &root), "deny", "its worktree");
}

/// A tier the user set lower for a project than for everything else holds in the project's
/// worktrees too: an isolated agent works on the same project. A nested repository and a worktree
/// of another repository are other projects, at the user's global tier.
#[cfg(feature = "test-hooks")]
#[test]
fn a_lower_tier_for_the_project_holds_in_its_worktrees() {
    use safe_ai_skill::tierstate::{apply, root_key, Change};
    let w = World::new("wt-lower");
    let root = std::fs::canonicalize(w.root.path()).unwrap();
    let beside = TempDir::new("wt-lower-beside");
    let git = root.join(".git");
    let admin = git.join("worktrees/beside");
    link_worktree(&git, beside.path(), "beside", &admin.to_string_lossy());
    let nested = root.join("vendor/lib");
    std::fs::create_dir_all(nested.join(".git")).unwrap();
    let dir = safe_ai_skill::datadir::DataDir {
        path: w.data.path().to_path_buf(),
        trusted: true,
    };
    let choose = |project: Option<&Path>, tier: Tier| {
        let change = Change {
            project: project.map(root_key),
            tier: Some(tier),
            env_read: None,
            clear: false,
        };
        apply(&dir, &change, 0).unwrap();
    };
    // A mainnet deploy from `cwd` at the tiers chosen here: an ask at Relaxed, a deny at High.
    let deploy = |cwd: &Path| {
        let run = Invocation::new(&["gate-bash"])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .env("CLAUDE_PROJECT_DIR", &root.to_string_lossy())
            .env("SAFE_AI_SKILL_TEST_TRUST_DATA_DIR", "1")
            .stdin(
                json!({
                    "hook_event_name": "PreToolUse",
                    "cwd": cwd,
                    "tool_name": "Bash",
                    "tool_input": { "command": "solana program deploy x.so -u mainnet-beta" },
                })
                .to_string(),
            )
            .run();
        decision_label(&run)
    };
    choose(None, Tier::High);
    choose(Some(&root), Tier::Relaxed);
    assert_eq!(deploy(&root), "ask", "the project");
    assert_eq!(deploy(&w.feat()), "ask", "its worktree");
    assert_eq!(deploy(beside.path()), "ask", "one beside it");
    assert_eq!(deploy(&nested), "deny", "a nested repository");
    // A choice of its own still raises the worktree.
    choose(Some(&std::fs::canonicalize(w.feat()).unwrap()), Tier::High);
    assert_eq!(deploy(&w.feat()), "deny", "a worktree set to high");
}
