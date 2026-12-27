//! `firewall apply` that saves one part and fails on the next says what it saved (H03).
//!
//! A named raise records the user's tier first, then writes the sandbox block into the settings
//! file. When that write fails (invalid JSON, not an object, a repeated key, a file over 1 MiB),
//! the raise stays and the command reports `status: "partial"`, the tier recorded and
//! `block_written: false`, and still exits 1; once the file is fixed the same command finishes
//! the job without a second tier change. A block written whose record cannot be saved is
//! reported as written. A confirmed lowering writes the block first: when its tier then cannot
//! be stored, the message names the block written. Without a tier change a failure stays the
//! plain error it was. A partial raise is audited as a full one is, and its message claims a
//! tier only where it takes effect (a trusted data dir). Library level in both builds; the CLI
//! in both builds too, and under `test-hooks`, which trusts a throwaway data dir.

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::firewall::{self, Command, Ctx, Outcome};
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::statefile::Loaded;
use safe_ai_skill::tierstate;
use serde_json::{json, Value};

struct Env {
    _root: TempDir,
    project: PathBuf,
    data: DataDir,
}

impl Env {
    fn new(tag: &str) -> Env {
        let root = TempDir::outside_home(&format!("fwp-{tag}"));
        // Spelled as the firewall spells it (no Windows verbatim prefix).
        let base = firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap());
        // A repository of its own: on Windows the folder lies in the checkout the tests are built in.
        let project = base.join("proj");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(project.join(".claude")).unwrap();
        let data = base.join("data");
        std::fs::create_dir_all(&data).unwrap();
        Env {
            _root: root,
            project,
            data: DataDir {
                path: data,
                trusted: true,
            },
        }
    }

    fn ctx(&self, now: u64) -> Ctx<'_> {
        Ctx {
            dir: &self.data,
            cwd: &self.project,
            effective: Tier::Relaxed,
            home: None,
            now,
            solana: false,
        }
    }

    fn settings(&self) -> PathBuf {
        self.project.join(".claude").join("settings.local.json")
    }

    fn apply(&self, tier: Option<Tier>, project: bool, now: u64) -> Outcome {
        let cmd = Command::Apply {
            tier,
            project,
            dry_run: false,
        };
        firewall::run(&cmd, &self.ctx(now))
    }

    /// The user's tier for all projects, and when it was set.
    fn global(&self) -> Option<(Tier, u64)> {
        match tierstate::load(&self.data) {
            Loaded::Valid(f) => f.global.map(|e| (e.tier, e.set_at)),
            _ => None,
        }
    }

    /// The user's tiers for single projects.
    fn projects(&self) -> Vec<Tier> {
        match tierstate::load(&self.data) {
            Loaded::Valid(f) => f.projects.values().map(|e| e.tier).collect(),
            _ => Vec::new(),
        }
    }
}

fn partial(what: &str, outcome: Outcome) -> Value {
    match outcome {
        Outcome::Drift(v) if v["status"] == "partial" => v,
        other => panic!("{what}: expected a partial apply, got {other:?}"),
    }
}

/// Settings files the block cannot be written into, each with what makes it so.
fn unwritable() -> Vec<(&'static str, String)> {
    vec![
        (
            "a trailing comma",
            "{\n  \"permissions\": {},\n}\n".to_string(),
        ),
        ("not an object", "[1, 2]\n".to_string()),
        (
            "a repeated key",
            "{\n  \"sandbox\": {\"enabled\": true},\n  \"sandbox\": {\"enabled\": true}\n}\n"
                .to_string(),
        ),
        (
            "over 1 MiB",
            format!("{{\"padding\": \"{}\"}}\n", "a".repeat(1 << 20)),
        ),
    ]
}

#[test]
fn a_raise_over_a_settings_file_it_cannot_write_reports_the_tier_it_recorded() {
    for (what, text) in unwritable() {
        let e = Env::new("raise");
        std::fs::write(e.settings(), &text).unwrap();
        let v = partial(what, e.apply(Some(Tier::High), false, 1_000));
        assert_eq!(v["command"], "firewall", "{what}: {v}");
        assert_eq!(v["action"], "apply", "{what}: {v}");
        assert_eq!(v["tier"], "high", "{what}: {v}");
        assert_eq!(v["tier_recorded"], "high", "{what}: {v}");
        assert_eq!(v["tier_scopes"], json!(["all projects"]), "{what}: {v}");
        assert_eq!(v["block_written"], false, "{what}: {v}");
        assert!(
            v["error"].as_str().is_some_and(|e| !e.is_empty()),
            "{what}: {v}"
        );
        let message = v["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("fix it and run safe-ai-skill firewall apply")
                && message.contains("high"),
            "{what}: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(e.settings()).unwrap(),
            text,
            "{what}: the file is left as it was"
        );
        assert_eq!(
            e.global(),
            Some((Tier::High, 1_000)),
            "{what}: the raise stays"
        );

        // Fixed, the same command finishes the job and changes no tier.
        std::fs::write(e.settings(), "{}\n").unwrap();
        let v = match e.apply(Some(Tier::High), false, 2_000) {
            Outcome::Ok(v) => v,
            other => panic!("{what}: expected the block applied, got {other:?}"),
        };
        assert_eq!(v["status"], "applied", "{what}: {v}");
        assert_eq!(
            e.global(),
            Some((Tier::High, 1_000)),
            "{what}: no second tier change"
        );
        assert_eq!(
            firewall::in_force(&e.data, &e.project, None),
            Some(Tier::High),
            "{what}"
        );
    }
}

#[test]
fn a_project_raise_names_the_projects_it_was_recorded_for() {
    let e = Env::new("project");
    std::fs::write(e.settings(), "[1]\n").unwrap();
    let v = partial("--project", e.apply(Some(Tier::High), true, 1_000));
    assert_eq!(v["tier_recorded"], "high", "{v}");
    // Spelled as the user spells it (no Windows verbatim prefix), in the list and in the sentence.
    let project = e.project.to_str().unwrap();
    assert_eq!(v["tier_scopes"], json!([project]), "{v}");
    let message = v["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&format!("for the project at {project},")),
        "{v}"
    );
    assert_eq!(e.global(), None, "nothing for all projects");
    assert_eq!(e.projects(), [Tier::High]);
}

#[test]
fn without_a_tier_change_a_settings_failure_stays_an_error() {
    let unnamed = Env::new("unnamed");
    std::fs::write(unnamed.settings(), "{ not json").unwrap();
    assert!(matches!(
        unnamed.apply(None, false, 1_000),
        Outcome::Error(_)
    ));
    assert_eq!(unnamed.global(), None);

    let same = Env::new("same");
    let change = tierstate::Change {
        project: None,
        tier: Some(Tier::High),
        env_read: None,
        clear: false,
    };
    tierstate::apply(&same.data, &change, 500).unwrap();
    std::fs::write(same.settings(), "{ not json").unwrap();
    assert!(matches!(
        same.apply(Some(Tier::High), false, 1_000),
        Outcome::Error(_)
    ));
    assert_eq!(same.global(), Some((Tier::High, 500)));

    let dry = Env::new("dry");
    std::fs::write(dry.settings(), "{ not json").unwrap();
    let cmd = Command::Apply {
        tier: Some(Tier::High),
        project: false,
        dry_run: true,
    };
    assert!(matches!(
        firewall::run(&cmd, &dry.ctx(1_000)),
        Outcome::Error(_)
    ));
    assert_eq!(dry.global(), None);

    #[cfg(unix)]
    {
        let link = Env::new("link");
        let real = link.project.join("real.json");
        std::fs::write(&real, "{}\n").unwrap();
        std::os::unix::fs::symlink(&real, link.settings()).unwrap();
        assert!(matches!(
            link.apply(Some(Tier::High), false, 1_000),
            Outcome::Error(_)
        ));
        assert_eq!(link.global(), None, "refused before anything is recorded");
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "{}\n");
    }
}

#[test]
fn a_block_written_whose_record_is_not_saved_is_reported_written() {
    let e = Env::new("record");
    // The record's state file cannot be replaced: a directory stands at its name.
    let key = e.settings().to_string_lossy().into_owned();
    std::fs::create_dir(e.data.path.join(firewall::record_file(&key))).unwrap();
    let v = partial("record", e.apply(Some(Tier::High), false, 1_000));
    assert_eq!(v["block_written"], true, "{v}");
    assert_eq!(v["tier_recorded"], "high", "{v}");
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("firewall record")),
        "{v}"
    );
    let message = v["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&e.settings().display().to_string()) && message.contains("record"),
        "{message}"
    );
    let text = std::fs::read_to_string(e.settings()).unwrap();
    assert!(
        text.contains("\"sandbox\""),
        "the block is in the file: {text}"
    );
}

#[test]
fn a_confirmed_lowering_whose_tier_is_not_stored_names_the_block_written() {
    let e = Env::new("confirmed");
    assert!(matches!(
        e.apply(Some(Tier::High), false, 1_000),
        Outcome::Ok(_)
    ));
    let payload = match e.apply(Some(Tier::Medium), false, 2_000) {
        Outcome::Park { payload, .. } => payload,
        other => panic!("a lowering waits for the code: {other:?}"),
    };
    // The tier store cannot take its lock: a directory stands at its name.
    let lock = e.data.path.join(tierstate::LOCK_FILE);
    let _ = std::fs::remove_file(&lock);
    std::fs::create_dir(&lock).unwrap();
    let err = firewall::apply_confirmed(&e.data, &payload, None, false, 3_000).unwrap_err();
    let file = e.settings().display().to_string();
    assert!(
        err.contains("medium") && err.contains(&file) && err.contains("not stored"),
        "{err}"
    );
    assert!(err.contains("again"), "{err}");
    assert_eq!(e.global(), Some((Tier::High, 1_000)), "the tier stays");
    assert_eq!(
        firewall::in_force(&e.data, &e.project, None),
        Some(Tier::Medium),
        "the block is down"
    );

    // With the lock back, the same request finishes.
    std::fs::remove_dir(&lock).unwrap();
    let said = firewall::apply_confirmed(&e.data, &payload, None, false, 4_000).unwrap();
    assert!(said.contains("medium"), "{said}");
    assert_eq!(e.global(), Some((Tier::Medium, 4_000)));
}

#[cfg(feature = "test-hooks")]
#[test]
fn the_cli_reports_a_partial_apply_and_the_raised_tier() {
    use common::Invocation;
    let root = TempDir::outside_home("fwp-cli");
    let base = firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap());
    let (project, data, home) = (base.join("proj"), base.join("data"), base.join("home"));
    for dir in [project.join(".claude"), data.clone(), home.clone()] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let settings = project.join(".claude").join("settings.local.json");
    let broken = "{\n  \"permissions\": {},\n}\n";
    std::fs::write(&settings, broken).unwrap();
    let run = |args: &[&str]| {
        Invocation::new(args)
            .cwd(&project)
            .home(&home)
            .plugin_data(&data)
            .solana(false)
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .run()
    };

    let r = run(&["firewall", "apply", "high"]);
    assert_eq!(r.code, Some(1), "{}{}", r.stdout, r.stderr);
    let v = r.json();
    assert_eq!(v["status"], "partial", "{v}");
    assert_eq!(v["tier_recorded"], "high", "{v}");
    assert_eq!(v["block_written"], false, "{v}");
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), broken);
    assert_eq!(run(&["tier"]).json()["tier"], "high");

    std::fs::write(&settings, "{}\n").unwrap();
    let r = run(&["firewall", "apply", "high"]);
    assert_eq!(r.code, Some(0), "{}{}", r.stdout, r.stderr);
    assert_eq!(r.json()["status"], "applied");
    assert_eq!(run(&["tier"]).json()["tier"], "high");
}

/// `(classification, decision, reason)` of each audit entry in the data dir `data`.
fn audited(data: &Path) -> Vec<(String, String, String)> {
    let log = std::fs::read_to_string(data.join("audit.jsonl")).unwrap_or_default();
    log.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|v| {
            let field = |name: &str| v[name].as_str().unwrap_or_default().to_string();
            (field("classification"), field("decision"), field("reason"))
        })
        .collect()
}

#[test]
fn a_partial_raise_is_audited_as_a_full_raise_is() {
    use common::Invocation;
    let cases = [
        ("full", "{}\n", "applied", 0),
        ("partial", "{\n  \"permissions\": {},\n}\n", "partial", 1),
    ];
    for (tag, settings, status, code) in cases {
        let root = TempDir::outside_home(&format!("fwp-audit-{tag}"));
        let base = firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap());
        let (project, data, home) = (base.join("proj"), base.join("data"), base.join("home"));
        for dir in [project.join(".claude"), data.clone(), home.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            project.join(".claude").join("settings.local.json"),
            settings,
        )
        .unwrap();
        let r = Invocation::new(&["firewall", "apply", "high"])
            .cwd(&project)
            .home(&home)
            .plugin_data(&data)
            .solana(false)
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .run();
        assert_eq!(r.code, Some(code), "{tag}: {}{}", r.stdout, r.stderr);
        assert_eq!(r.json()["status"], status, "{tag}");
        let tier_set: Vec<_> = audited(&data)
            .into_iter()
            .filter(|(classification, _, _)| classification == "tier_set")
            .collect();
        let want = (
            "tier_set".to_string(),
            "firewall".to_string(),
            "firewall high".to_string(),
        );
        assert_eq!(tier_set, [want], "{tag}");
    }
}

#[test]
fn a_partial_message_claims_a_tier_only_where_it_takes_effect() {
    for trusted in [true, false] {
        let mut e = Env::new(if trusted {
            "claim-trusted"
        } else {
            "claim-untrusted"
        });
        e.data.trusted = trusted;
        std::fs::write(e.settings(), "[1]\n").unwrap();
        let v = partial("claim", e.apply(Some(Tier::High), false, 1_000));
        assert_eq!(v["tier_recorded"], "high", "{v}");
        assert_eq!(v["data_dir_trusted"], trusted, "{v}");
        // What the hooks go by: an untrusted data dir's tier is ignored.
        let root = safe_ai_skill::policy::tier::project_root(&e.project);
        let holds = tierstate::user_choice(&e.data, &root)
            .tier
            .map(|(tier, _)| tier);
        assert_eq!(holds, trusted.then_some(Tier::High), "trusted: {trusted}");
        let message = v["message"].as_str().unwrap_or_default();
        assert_eq!(
            message.contains("your tier is now high"),
            trusted,
            "{message}"
        );
        if !trusted {
            assert!(message.contains("not in a trusted location"), "{message}");
        }
    }
}

/// With L3's index-write fault: a tier saved while the generation index could not be updated is
/// in force, so it counts as saved and its integrity warning reaches the user. A first write the
/// index never listed is still a failure.
#[cfg(feature = "test-hooks")]
mod index_lag {
    use super::*;
    use common::{Invocation, Run};

    const FAULT: &str = "SAFE_AI_SKILL_TEST_FAIL_INDEX_WRITE";

    /// A throwaway project, trusted data dir and home; `seeded` stores an indexed `tier.json`
    /// (relaxed) first.
    struct Cli {
        _root: TempDir,
        project: PathBuf,
        data: DataDir,
        home: PathBuf,
    }

    impl Cli {
        fn new(tag: &str, seeded: bool, settings: &str) -> Cli {
            let root = TempDir::outside_home(&format!("fwp-lag-{tag}"));
            let base = firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap());
            let (project, data, home) = (base.join("proj"), base.join("data"), base.join("home"));
            for dir in [project.join(".claude"), data.clone(), home.clone()] {
                std::fs::create_dir_all(dir).unwrap();
            }
            let settings_file = project.join(".claude").join("settings.local.json");
            std::fs::write(settings_file, settings).unwrap();
            let data = DataDir {
                path: data,
                trusted: true,
            };
            if seeded {
                let change = tierstate::Change {
                    project: None,
                    tier: Some(Tier::Relaxed),
                    env_read: None,
                    clear: false,
                };
                tierstate::apply(&data, &change, 1).unwrap();
            }
            Cli {
                _root: root,
                project,
                data,
                home,
            }
        }

        fn run(&self, args: &[&str], fault: bool) -> Run {
            let mut inv = Invocation::new(args)
                .cwd(&self.project)
                .home(&self.home)
                .plugin_data(&self.data.path)
                .solana(false)
                .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1");
            if fault {
                inv = inv.env(FAULT, "tier.json");
            }
            inv.run()
        }

        fn global(&self) -> Option<Tier> {
            match tierstate::load(&self.data) {
                Loaded::Valid(f) => f.global.map(|e| e.tier),
                _ => None,
            }
        }
    }

    fn warned(v: &Value) -> bool {
        v["warnings"].as_array().is_some_and(|list| {
            list.iter()
                .any(|w| w.as_str().is_some_and(|w| w.contains("integrity warning")))
        })
    }

    #[test]
    fn a_raise_saved_while_the_index_lags_is_applied_with_the_warning() {
        let cli = Cli::new("raise", true, "{}\n");
        let r = cli.run(&["firewall", "apply", "high"], true);
        assert_eq!(r.code, Some(0), "{}{}", r.stdout, r.stderr);
        let v = r.json();
        assert_eq!(v["status"], "applied", "{v}");
        assert!(warned(&v), "{v}");
        assert_eq!(cli.global(), Some(Tier::High));
        // The firewall record, stored in the same run, is not affected by the tier's fault.
        assert_eq!(
            firewall::in_force(&cli.data, &cli.project, None),
            Some(Tier::High)
        );
    }

    #[test]
    fn a_partial_raise_saved_while_the_index_lags_carries_the_warning() {
        let cli = Cli::new("partial", true, "{\n  \"permissions\": {},\n}\n");
        let r = cli.run(&["firewall", "apply", "high"], true);
        assert_eq!(r.code, Some(1), "{}{}", r.stdout, r.stderr);
        let v = r.json();
        assert_eq!(v["status"], "partial", "{v}");
        assert_eq!(v["tier_recorded"], "high", "{v}");
        assert_eq!(v["block_written"], false, "{v}");
        assert!(warned(&v), "{v}");
        assert_eq!(cli.global(), Some(Tier::High));
    }

    #[test]
    fn a_first_tier_write_the_index_never_listed_still_fails() {
        let cli = Cli::new("first", false, "{}\n");
        let r = cli.run(&["firewall", "apply", "high"], true);
        assert_eq!(r.code, Some(1), "{}{}", r.stdout, r.stderr);
        let v = r.json();
        assert_eq!(v["status"], "error", "{v}");
        assert!(
            v["error"]
                .as_str()
                .is_some_and(|e| e.contains("could not record the tier")),
            "{v}"
        );
        assert_eq!(cli.global(), None);
    }

    /// Where the child of [`a_confirmed_lowering_saved_while_the_index_lags_says_so`] finds the
    /// data dir and the parked lowering.
    const CHILD_DIR: &str = "SAS_FAULT_TEST_DIR";
    const CHILD_PAYLOAD: &str = "SAS_FAULT_TEST_PAYLOAD";

    #[test]
    fn a_confirmed_lowering_saved_while_the_index_lags_says_so() {
        // The fault is set only for a child running this one test: `cargo test` runs a binary's
        // tests as threads of one process, which share its environment.
        if let Some(path) = std::env::var_os(CHILD_DIR) {
            let dir = DataDir {
                path: path.into(),
                trusted: true,
            };
            let payload: Value =
                serde_json::from_str(&std::env::var(CHILD_PAYLOAD).unwrap()).unwrap();
            let said = firewall::apply_confirmed(&dir, &payload, None, false, 3_000);
            let said = said.unwrap_or_else(|e| panic!("reported as a failure: {e}"));
            assert!(
                said.contains("medium") && said.contains("integrity warning"),
                "{said}"
            );
            assert!(!said.contains("not stored"), "{said}");
            return;
        }
        let cli = Cli::new("confirmed", true, "{}\n");
        let ctx = |now| Ctx {
            dir: &cli.data,
            cwd: &cli.project,
            effective: Tier::Relaxed,
            home: None,
            now,
            solana: false,
        };
        let apply = |tier, now| {
            let cmd = Command::Apply {
                tier: Some(tier),
                project: false,
                dry_run: false,
            };
            firewall::run(&cmd, &ctx(now))
        };
        assert!(matches!(apply(Tier::High, 1_000), Outcome::Ok(_)));
        let payload = match apply(Tier::Medium, 2_000) {
            Outcome::Park { payload, .. } => payload,
            other => panic!("a lowering waits for the code: {other:?}"),
        };
        let name = "index_lag::a_confirmed_lowering_saved_while_the_index_lags_says_so";
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env_remove("CLAUDE_CODE_SESSION_ID")
            .env(CHILD_DIR, &cli.data.path)
            .env(CHILD_PAYLOAD, payload.to_string())
            .env(FAULT, "tier.json")
            .env("CLAUDE_PLUGIN_DATA", &cli.data.path)
            .env("XDG_DATA_HOME", cli.home.join(".local/share"))
            .env("CLAUDE_CONFIG_DIR", cli.home.join(".claude"))
            .env("HOME", &cli.home)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert_eq!(cli.global(), Some(Tier::Medium));
    }
}
