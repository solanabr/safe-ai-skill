//! A session that starts in a linked worktree of a project (`claude --worktree`, an Orca workspace,
//! `git worktree add ../x` and a session started there) takes the main checkout's resolution as a
//! floor: its tier, its Solana switch and its policy's tightenings. The main checkout's
//! `.safe-ai-skill/policy.yaml` is often left out of git, so the worktree has no copy of it. The
//! worktree's own policy may only raise above the floor. A project without a policy, and Off with
//! no policy anywhere, behave as before.
//!
//! The repositories are made with git, as `git worktree add` and `claude --worktree` lay them out;
//! commands are only ever fed to the hooks as strings.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::{decision_label, Invocation, Run, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

const ADDR: &str = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
const PROGRAM: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

/// The policy solana-ai-kit writes into a project: a tier and the Solana switch.
const KIT_POLICY: &str = "tier: medium\nsolana: on\n";

/// A mainnet transfer, a mainnet deploy and an authority made final on mainnet.
fn commands() -> [String; 3] {
    [
        format!("solana transfer {ADDR} 1 --url mainnet-beta --allow-unfunded-recipient"),
        "anchor deploy --provider.cluster mainnet".to_string(),
        format!("solana program set-upgrade-authority {PROGRAM} --final -u mainnet-beta"),
    ]
}

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

/// What git prints for `args` in `dir`, with no config of the machine's.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn policy_of(dir: &Path) -> PathBuf {
    dir.join(".safe-ai-skill/policy.yaml")
}

/// A project with three linked worktrees: one where `claude --worktree` makes it, one beside the
/// project, and one in another temporary folder.
struct World {
    _base: TempDir,
    _away: TempDir,
    home: PathBuf,
    data: PathBuf,
    main: PathBuf,
    agent: PathBuf,
    sibling: PathBuf,
    away: PathBuf,
}

impl World {
    /// The project's main checkout holds `policy` in its `.safe-ai-skill/policy.yaml`, which git
    /// ignores, as in a solana-ai-kit project.
    fn new(tag: &str, policy: Option<&str>) -> World {
        let base = TempDir::outside_home(&format!("wtf-{tag}"));
        let away = TempDir::outside_home(&format!("wtf-{tag}-away"));
        let root = std::fs::canonicalize(base.path()).unwrap();
        let elsewhere = std::fs::canonicalize(away.path()).unwrap();
        let (home, data) = (root.join("home"), root.join("data"));
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let main = root.join("proj/main");
        std::fs::create_dir_all(&main).unwrap();
        git(&main, &["init", "-q"]);
        put(&main.join(".gitignore"), ".safe-ai-skill/\n.claude/\n");
        put(
            &main.join("Anchor.toml"),
            "[provider]\ncluster = \"localnet\"\nwallet = \"~/.config/solana/id.json\"\n",
        );
        git(&main, &["add", "-A"]);
        git(&main, &["commit", "-qm", "init"]);
        if let Some(text) = policy {
            put(&policy_of(&main), text);
        }
        let w = World {
            home,
            data,
            agent: main.join(".claude/worktrees/agent"),
            sibling: root.join("proj/wt"),
            away: elsewhere.join("x"),
            main,
            _base: base,
            _away: away,
        };
        for (path, branch) in [
            (&w.sibling, "feature"),
            (&w.agent, "agent"),
            (&w.away, "away"),
        ] {
            let at = path.to_string_lossy();
            git(&w.main, &["worktree", "add", "-q", &at, "-b", branch]);
        }
        w
    }

    /// Each linked worktree, by how it was made.
    fn worktrees(&self) -> [(&'static str, &Path); 3] {
        [
            ("claude --worktree", &self.agent),
            ("git worktree add ../wt", &self.sibling),
            ("a worktree in another folder", &self.away),
        ]
    }

    fn invocation<'a>(
        &'a self,
        args: &[&str],
        tier: Tier,
        project: Option<&Path>,
    ) -> Invocation<'a> {
        let mut inv = Invocation::new(args)
            .plugin_data(&self.data)
            .home(&self.home)
            .tier(tier)
            // Only the policy files turn the Solana switch on, as in a plain install.
            .solana(false);
        if let Some(project) = project {
            inv = inv.env("CLAUDE_PROJECT_DIR", &project.to_string_lossy());
        }
        inv
    }

    /// The decision of `gate` on Bash `command` run in `cwd`. Without `project` the session's
    /// project is the hook's `cwd`, as when `CLAUDE_PROJECT_DIR` is not set.
    fn hook(&self, gate: &str, tier: Tier, headless: bool, cwd: &Path, command: &str) -> String {
        self.hook_in(gate, tier, headless, (cwd, None), command, false)
    }

    fn hook_in(
        &self,
        gate: &str,
        tier: Tier,
        headless: bool,
        (cwd, project): (&Path, Option<&Path>),
        command: &str,
        solana_env: bool,
    ) -> String {
        let run = self
            .invocation(&[gate], tier, project)
            .solana(solana_env)
            .headless(headless)
            .stdin(
                json!({
                    "hook_event_name": "PreToolUse",
                    "cwd": cwd,
                    "tool_name": "Bash",
                    "tool_input": { "command": command },
                })
                .to_string(),
            )
            .run();
        decision_label(&run)
    }

    fn bash(&self, tier: Tier, headless: bool, cwd: &Path, command: &str) -> String {
        self.hook("gate-bash", tier, headless, cwd, command)
    }

    fn cli(&self, args: &[&str], tier: Tier, cwd: &Path) -> Run {
        let run = self.invocation(args, tier, None).cwd(cwd).run();
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        run
    }

    fn status(&self, tier: Tier, cwd: &Path) -> Value {
        self.cli(&["status"], tier, cwd).json()
    }
}

/// The three commands, from each worktree, at every tier and headless, with and without a
/// `CLAUDE_PROJECT_DIR` that names the worktree: the verdicts of the main checkout.
#[test]
fn a_worktree_without_a_policy_takes_the_main_checkouts() {
    let w = World::new("kit", Some(KIT_POLICY));
    for tier in tiers() {
        for headless in [false, true] {
            for command in commands() {
                let at_main = w.bash(tier, headless, &w.main, &command);
                let case = format!("{tier:?}, headless {headless}: {command}");
                assert!(
                    at_main == "deny" || at_main == "ask",
                    "{case}: the main checkout says {at_main:?}"
                );
                for (layout, wt) in w.worktrees() {
                    assert_eq!(
                        w.bash(tier, headless, wt, &command),
                        at_main,
                        "{case}: {layout}"
                    );
                    let started_there = (wt, Some(wt));
                    let got =
                        w.hook_in("gate-bash", tier, headless, started_there, &command, false);
                    assert_eq!(got, at_main, "{case}: {layout}, CLAUDE_PROJECT_DIR set");
                }
            }
        }
    }
}

/// The verdicts the floor gives, by name: medium where the user's tier is lower, else the user's.
#[test]
fn the_floor_is_the_main_checkouts_tier() {
    let w = World::new("named", Some(KIT_POLICY));
    let [transfer, deploy, authority] = commands();
    for (layout, wt) in w.worktrees() {
        assert_eq!(
            w.bash(Tier::Relaxed, false, wt, &transfer),
            "deny",
            "{layout}"
        );
        assert_eq!(w.bash(Tier::Relaxed, false, wt, &deploy), "ask", "{layout}");
        assert_eq!(
            w.bash(Tier::Relaxed, false, wt, &authority),
            "deny",
            "{layout}"
        );
        assert_eq!(w.bash(Tier::High, false, wt, &deploy), "deny", "{layout}");
        assert_eq!(
            w.bash(Tier::Relaxed, true, wt, &deploy),
            "deny",
            "{layout}, headless"
        );
    }
}

/// A worktree's own policy raises above the floor, and is held to it where it asks for less.
#[test]
fn a_worktrees_own_policy_may_only_raise_the_floor() {
    let w = World::new("own", Some(KIT_POLICY));
    let [_, deploy, _] = commands();
    // Stricter: the worktree's own tier wins.
    put(&policy_of(&w.sibling), "tier: high\n");
    assert_eq!(w.bash(Tier::Relaxed, false, &w.main, &deploy), "ask");
    assert_eq!(w.bash(Tier::Relaxed, false, &w.sibling, &deploy), "deny");
    let status = w.status(Tier::Relaxed, &w.sibling);
    assert_eq!(status["tier"], "high", "{status}");
    assert_eq!(status["solana"], "on", "{status}");
    // Looser: the floor wins, the Solana switch included.
    put(&policy_of(&w.sibling), "tier: relaxed\nsolana: off\n");
    for command in commands() {
        for tier in tiers() {
            assert_eq!(
                w.bash(tier, false, &w.sibling, &command),
                w.bash(tier, false, &w.main, &command),
                "{tier:?}: {command}"
            );
        }
    }
    let status = w.status(Tier::Relaxed, &w.sibling);
    assert_eq!(status["tier"], "medium", "{status}");
    assert_eq!(status["solana"], "on", "{status}");
}

/// The main checkout's policy tightenings hold in the worktree: `env_read: deny` and a lower cap.
#[test]
fn the_main_checkouts_tightenings_hold_in_a_worktree() {
    let w = World::new(
        "tight",
        Some("secrets:\n  env_read: deny\nspend:\n  per_tx_sol_max: 0.1\n"),
    );
    let half = format!("solana transfer {ADDR} 0.5 --url devnet --allow-unfunded-recipient");
    for dir in [w.main.clone(), w.sibling.clone(), w.agent.clone()] {
        put(&dir.join(".env"), "HELIUS_API_KEY=abc123\n");
        let read = w.hook("gate-bash-secrets", Tier::Relaxed, false, &dir, "cat .env");
        assert_eq!(read, "deny", "{}", dir.display());
        let send = w.hook_in("gate-bash", Tier::Relaxed, false, (&dir, None), &half, true);
        assert_eq!(
            send,
            "ask",
            "{}: over the main checkout's cap",
            dir.display()
        );
        let status = w.status(Tier::Relaxed, &dir);
        assert_eq!(status["env_read"], "deny", "{status}");
    }
}

/// A project without a policy: a worktree behaves as before, at the default tier with the switch
/// off.
#[test]
fn a_main_checkout_without_a_policy_changes_nothing() {
    let w = World::new("bare-policy", None);
    for (layout, wt) in w.worktrees() {
        for tier in tiers() {
            for command in commands() {
                assert_eq!(
                    w.bash(tier, false, wt, &command),
                    "",
                    "{layout}, {tier:?}: {command}"
                );
            }
        }
        let (status, at_main) = (
            w.status(Tier::Relaxed, wt),
            w.status(Tier::Relaxed, &w.main),
        );
        for field in ["tier", "tier_source", "env_read", "solana", "solana_source"] {
            assert_eq!(status[field], at_main[field], "{layout}: {field}");
        }
        assert_eq!(status["tier"], "relaxed", "{layout}: {status}");
        assert_eq!(status["solana"], "off", "{layout}: {status}");
        let doctor = w.cli(&["doctor"], Tier::Relaxed, wt).stdout;
        assert!(!doctor.contains("main checkout"), "{layout}: {doctor}");
    }
}

/// `status` and `doctor` in a worktree say the tier and the switch come from the main checkout.
#[test]
fn status_and_doctor_name_the_main_checkout() {
    let w = World::new("say", Some(KIT_POLICY));
    for (layout, wt) in w.worktrees() {
        let status = w.status(Tier::Relaxed, wt);
        assert_eq!(status["tier"], "medium", "{layout}: {status}");
        let named = |field: &str| {
            status[field]
                .as_str()
                .unwrap_or("")
                .contains("main checkout")
        };
        assert!(named("tier_source"), "{layout}: {status}");
        assert_eq!(status["solana"], "on", "{layout}: {status}");
        assert!(named("solana_source"), "{layout}: {status}");
        let doctor = w.cli(&["doctor"], Tier::Relaxed, wt).stdout;
        let main = w.main.to_string_lossy();
        assert!(
            doctor
                .lines()
                .any(|l| l.contains("main checkout") && l.contains(&*main)),
            "{layout}: {doctor}"
        );
    }
    // In the main checkout itself the sources are its own.
    let status = w.status(Tier::Relaxed, &w.main);
    assert_eq!(status["tier_source"], "repo .safe-ai-skill/policy.yaml");
    assert_eq!(status["solana_source"], "repo .safe-ai-skill/policy.yaml");
    let doctor = w.cli(&["doctor"], Tier::Relaxed, &w.main).stdout;
    assert!(!doctor.contains("main checkout"), "{doctor}");
}

/// Layouts that are not a plain linked worktree of a checkout keep today's behaviour: a worktree
/// of a bare repository, one whose main checkout is gone, and a submodule.
#[test]
fn unusual_layouts_keep_todays_behaviour() {
    let w = World::new("odd", Some(KIT_POLICY));
    let [_, deploy, _] = commands();
    let base = w.main.parent().unwrap().to_path_buf();

    // A bare repository called `.git` with a policy beside it, as some keep worktrees.
    let hub = base.join("hub");
    std::fs::create_dir_all(&hub).unwrap();
    git(&hub, &["init", "-q", "--bare", ".git"]);
    let seed = base.join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    git(&seed, &["init", "-q"]);
    put(&seed.join("x"), "x");
    git(&seed, &["add", "-A"]);
    git(&seed, &["commit", "-qm", "x"]);
    let hub_git = hub.join(".git").to_string_lossy().into_owned();
    git(&seed, &["push", "-q", &hub_git, "main"]);
    git(
        &hub.join(".git"),
        &["worktree", "add", "-q", "../w1", "main"],
    );
    put(&policy_of(&hub), KIT_POLICY);
    assert_eq!(
        w.bash(Tier::Relaxed, false, &hub.join("w1"), &deploy),
        "",
        "bare"
    );

    // A worktree whose main checkout was moved away.
    let lost = base.join("lost");
    std::fs::create_dir_all(&lost).unwrap();
    git(&lost, &["init", "-q"]);
    put(&lost.join("x"), "x");
    git(&lost, &["add", "-A"]);
    git(&lost, &["commit", "-qm", "x"]);
    git(&lost, &["worktree", "add", "-q", "../lost-wt", "-b", "f"]);
    put(&policy_of(&lost), KIT_POLICY);
    std::fs::rename(&lost, base.join("moved")).unwrap();
    let orphan = base.join("lost-wt");
    assert_eq!(
        w.bash(Tier::Relaxed, false, &orphan, &deploy),
        "",
        "missing"
    );

    // A submodule's `.git` file names its git dir under the superproject.
    let sub = w.main.join("libs/sub");
    std::fs::create_dir_all(w.main.join(".git/modules/sub")).unwrap();
    put(
        &w.main.join(".git/modules/sub/config"),
        "[core]\n\tworktree = ../../../libs/sub\n",
    );
    put(&sub.join(".git"), "gitdir: ../../.git/modules/sub\n");
    assert_eq!(w.bash(Tier::Relaxed, false, &sub, &deploy), "", "submodule");
}

/// Off, chosen by the user, with no policy anywhere: nothing has an opinion, in the main checkout
/// or a worktree. A policy's tier is a floor over Off in both.
#[cfg(feature = "test-hooks")]
#[test]
fn off_with_no_policy_anywhere_changes_nothing() {
    let w = World::new("off", None);
    for dir in [&w.main, &w.agent, &w.sibling, &w.away] {
        for headless in [false, true] {
            for command in commands() {
                let got = w.hook_in(
                    "gate-bash",
                    Tier::Off,
                    headless,
                    (dir, None),
                    &command,
                    true,
                );
                assert_eq!(got, "", "{}: {command}", dir.display());
            }
        }
        assert_eq!(w.status(Tier::Off, dir)["tier"], "off");
    }
    put(&policy_of(&w.main), KIT_POLICY);
    let [_, deploy, _] = commands();
    for dir in [&w.main, &w.sibling] {
        assert_eq!(
            w.bash(Tier::Off, false, dir, &deploy),
            "ask",
            "{}",
            dir.display()
        );
    }
}

/// The user's own tier for the main checkout (`tier.json` `projects[<main>]`) is a floor in its
/// worktrees; the user's global tier is not counted twice.
#[cfg(feature = "test-hooks")]
#[test]
fn the_users_tier_for_the_main_checkout_holds_in_its_worktrees() {
    use safe_ai_skill::tierstate::{apply, root_key, Change};
    let w = World::new("user", None);
    let [_, deploy, _] = commands();
    let dir = safe_ai_skill::datadir::DataDir {
        path: w.data.clone(),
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
    let run = |cwd: &Path| {
        let run = Invocation::new(&["gate-bash"])
            .plugin_data(&w.data)
            .home(&w.home)
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .stdin(
                json!({
                    "hook_event_name": "PreToolUse",
                    "cwd": cwd,
                    "tool_name": "Bash",
                    "tool_input": { "command": deploy },
                })
                .to_string(),
            )
            .run();
        decision_label(&run)
    };
    assert_eq!(run(&w.sibling), "ask", "before the choice");
    choose(Some(&w.main), Tier::High);
    for (layout, wt) in w.worktrees() {
        assert_eq!(run(wt), "deny", "{layout}");
    }
    // A worktree the user set apart keeps its own choice where it is higher.
    choose(None, Tier::Relaxed);
    choose(Some(&w.main), Tier::Relaxed);
    choose(Some(&w.sibling), Tier::High);
    assert_eq!(run(&w.sibling), "deny");
    assert_eq!(run(&w.agent), "ask");
    // The user's global tier is each worktree's own already, not a floor from the main checkout:
    // a worktree the user chose a lower tier for keeps it.
    let clear = Change {
        project: Some(root_key(&w.main)),
        tier: None,
        env_read: None,
        clear: true,
    };
    apply(&dir, &clear, 0).unwrap();
    choose(None, Tier::High);
    choose(Some(&w.sibling), Tier::Relaxed);
    assert_eq!(run(&w.sibling), "ask", "the worktree's own choice");
    assert_eq!(run(&w.agent), "deny", "the global tier");
}

/// The sandbox block a session start or `firewall apply` in the worktree writes (into the main
/// checkout's settings file, which every worktree shares) has the main policy's tier and the Solana
/// exceptions.
#[cfg(feature = "test-hooks")]
#[test]
fn the_worktrees_sandbox_block_follows_the_main_policy() {
    for how in ["session start", "firewall apply"] {
        let w = World::new("block", Some(KIT_POLICY));
        let bin = w.home.parent().unwrap().join("bin");
        // What the sandbox needs on Linux, and a test machine may not have.
        for program in ["bwrap", "socat"] {
            put(&bin.join(program), "");
        }
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let local = w.main.join(".claude/settings.local.json");
        let has = |list: &str, entry: &str| {
            let text = std::fs::read_to_string(&local).unwrap_or_default();
            safe_ai_skill::firewall::json::parse(&text)
                .ok()
                .and_then(|d| d.at(list).map(|v| v.strings().contains(&entry)))
                .unwrap_or(false)
        };
        let hooks = |args: &[&str], dir: &Path, payload: Option<Value>| {
            let mut inv = Invocation::new(args)
                .plugin_data(&w.data)
                .home(&w.home)
                .cwd(dir)
                .solana(false)
                .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
                .env("SAFE_AI_SKILL_TEST_PROCESS_TABLE_SELF", "1")
                .env("PATH", &path)
                .env("PWD", &dir.to_string_lossy());
            if let Some(mut payload) = payload {
                payload["cwd"] = json!(dir);
                payload["session_id"] = json!("one");
                inv = inv
                    .env("CLAUDE_PROJECT_DIR", &dir.to_string_lossy())
                    .env("CLAUDE_CODE_SESSION_ID", "one")
                    .env("CLAUDE_CODE_SESSION_ATTENDED", "1")
                    .env("CLAUDE_CODE_ENTRYPOINT", "cli")
                    .stdin(payload.to_string());
            }
            inv.run()
        };
        if how == "session start" {
            // A session started in a worktree writes the first block.
            let start = json!({"hook_event_name": "SessionStart", "source": "startup"});
            let run = hooks(&["verify", "session"], &w.sibling, Some(start));
            assert_eq!(run.code, Some(0), "{}", run.stderr);
        } else {
            let applied = hooks(&["firewall", "apply"], &w.agent, None).json();
            assert_eq!(applied["status"], "applied", "{applied}");
        }
        let check = hooks(&["firewall", "check"], &w.sibling, None).json();
        assert_eq!(check["enforced"], "medium", "{how}: {check}");
        common::assert_solana_part(&has, Tier::Medium, true, how);
    }
}
