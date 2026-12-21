//! A start that nobody sees must leave the prior recap and the schema tip
//! for a visible start. A failed legacy migration must survive ordinary startup.
mod common;
use common::{Invocation, TempDir};
use safe_ai_skill::{
    audit::{self, AuditEntry},
    datadir::DataDir,
    report,
};
use serde_json::json;
#[cfg(feature = "test-hooks")]
use serde_json::Value;
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

struct World {
    data: TempDir,
    home: TempDir,
    project: TempDir,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl World {
    fn new() -> Self {
        let w = Self {
            data: TempDir::new("notice-data"),
            home: TempDir::new("notice-home"),
            project: TempDir::new("notice-project"),
        };
        fs::create_dir(w.project.join(".git")).unwrap();
        w
    }

    fn dir(&self) -> DataDir {
        DataDir {
            path: self.data.path().to_path_buf(),
            trusted: common::TEST_HOOKS,
        }
    }

    fn start(&self, id: &str, source: &str, child: bool) -> String {
        let mut payload = json!({"session_id":id,"source":source,"cwd":self.project.path(),"hook_event_name":"SessionStart"});
        if child {
            payload["agent_id"] = json!("child");
        }
        let run = Invocation::new(&["verify", "session"])
            .cwd(self.project.path())
            .plugin_data(self.data.path())
            .home(self.home.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
            .env("XDG_DATA_HOME", self.home.join("xdg").to_str().unwrap())
            .stdin(payload.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
        if run.stdout.trim().is_empty() {
            return String::new();
        }
        run.json()["systemMessage"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    fn prior_report(&self) {
        let entry = AuditEntry::new("old", "Bash", "transfer", "deny", "example", "test");
        audit::append(&entry, self.data.path()).unwrap();
        let raw = json!({"session_id":"old","cwd":self.project.path(),"reason":"exit"}).to_string();
        let report = report::session_end(&self.dir(), raw.as_bytes(), now()).unwrap();
        assert!(report.summary.contains("1 denied"), "{}", report.summary);
    }

    fn schema_marked(&self) -> bool {
        self.data.join("tips").read_dir().is_ok_and(|items| {
            items.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("env-schema-")
            })
        })
    }
}

fn unseen(source: &str, child: bool) {
    let w = World::new();
    w.prior_report();
    fs::write(w.project.join(".env"), "PUBLIC=example\n").unwrap();
    let recap = "last session in this project";
    let tip = "add a .env.schema";
    let hidden = w.start("hidden", source, child);
    assert!(!hidden.contains(recap) && !hidden.contains(tip), "{hidden}");
    assert!(!w.schema_marked());
    assert!(w.data.join("reports/hidden.start.json").is_file());
    let visible = w.start("visible", "startup", false);
    for text in [recap, tip] {
        assert_eq!(visible.matches(text).count(), 1, "{visible}");
    }
    assert!(w.schema_marked());
    let next = w.start("later", "startup", false);
    assert!(!next.contains(recap) && !next.contains(tip), "{next}");
}

#[test]
fn subagent_start_preserves_the_recap_and_tip() {
    unseen("compact", true);
}
#[test]
fn resume_preserves_the_recap_and_tip() {
    unseen("resume", false);
}
#[test]
fn fork_preserves_the_recap_and_tip() {
    unseen("fork", false);
}

#[cfg(feature = "test-hooks")]
mod migration {
    use super::*;
    use safe_ai_skill::{
        gate::Scope,
        grants::{Grant, Grants},
        policy::tier::Tier,
        spend::SpendLedger,
        statefile::{self, Loaded},
        tierstate,
    };

    fn retry(lock: &str, blocked: &str) {
        let w = World::new();
        let grant = Grant {
            id: "legacy".into(),
            scope: Scope::Transfer,
            programs: vec![],
            to: vec![],
            max_tx_sol: 1.,
            budget_sol: 5.,
            spent_sol: 2.,
            expires_at: now() + 3600,
            danger: false,
        };
        let files = [
            (
                "mode.json",
                json!({"profile":"paranoid","set_at":5}).to_string(),
            ),
            ("spend.json", json!({"day":1,"total_sol":2.}).to_string()),
            (
                "grants.json",
                serde_json::to_string(&Grants {
                    grants: vec![grant],
                })
                .unwrap(),
            ),
        ];
        for (file, contents) in &files {
            fs::write(w.data.join(file), contents).unwrap();
        }
        fs::create_dir(w.data.join(lock)).unwrap();
        let first = w.start("first", "startup", false);
        assert!(
            first.contains("not migrated") && first.contains("next session start"),
            "{lock}: {first}"
        );
        for (file, contents) in &files {
            if lock == "state.lock" || *file == blocked {
                assert!(first.contains(file), "{first}");
                assert_eq!(fs::read_to_string(w.data.join(file)).unwrap(), *contents);
            }
        }
        fs::remove_dir(w.data.join(lock)).unwrap();
        for id in ["retry", "later"] {
            let next = w.start(id, "startup", false);
            assert!(!next.contains("not migrated"), "{next}");
            let dir = w.dir();
            assert_eq!(
                tierstate::user_choice(&dir, w.project.path())
                    .tier
                    .map(|(tier, _)| tier),
                Some(Tier::High),
                "{next}"
            );
            assert!(
                matches!(statefile::load::<SpendLedger>(&dir,"spend.json"),Loaded::Valid(s) if s.is_exhausted()),
                "{next}"
            );
            let Loaded::Valid(pending) = statefile::load::<Value>(&dir, "pending.json") else {
                panic!("no pending record: {next}")
            };
            assert_eq!(pending["entries"].as_array().unwrap().len(), 1, "{next}");
        }
    }
    #[test]
    fn tier_lock_retries_after_full_startup() {
        retry("tier.lock", "mode.json");
    }
    #[test]
    fn pending_lock_retries_after_full_startup() {
        retry("pending.lock", "grants.json");
    }
    #[test]
    fn spend_lock_leaves_the_legacy_ledger_until_retry() {
        retry("spend.lock", "spend.json");
    }
    #[test]
    fn state_lock_keeps_all_legacy_inputs_until_retry() {
        retry("state.lock", "");
    }
}
