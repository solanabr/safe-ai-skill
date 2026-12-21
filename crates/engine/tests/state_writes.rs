//! The next authenticated read is the authority on whether a failed write took effect.

mod common;

use std::fs;

use common::TempDir;
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::gate::{GateMeta, Scope};
use safe_ai_skill::grants::{self, GrantRequest, Grants};
use safe_ai_skill::io::Decision;
use safe_ai_skill::migrate::MIGRATED_FILE;
use safe_ai_skill::policy::Policy;
use safe_ai_skill::spend::{self, SpendLedger, SPEND_FILE};
use safe_ai_skill::statefile::{self, Loaded, GEN_INDEX, KEY_FILE};
use safe_ai_skill::{relax, session};
use serde_json::{json, Value};

fn data(root: &TempDir) -> DataDir {
    DataDir {
        path: root.path().to_owned(),
        trusted: true,
    }
}

fn session_files(dir: &DataDir) -> Vec<std::ffi::OsString> {
    fs::read_dir(dir.path.join(session::SESSION_DIR))
        .into_iter()
        .flatten()
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

#[test]
fn first_write_must_have_both_locks_before_creating_the_key() {
    for lock in ["migration.lock", "state.lock"] {
        let root = TempDir::new("blocked-init");
        let dir = data(&root);
        fs::create_dir(root.join(lock)).unwrap();
        assert!(statefile::store(&dir, "test.json", &true).is_err());
        assert!(!root.join(KEY_FILE).exists() && !root.join(SPEND_FILE).exists());
        fs::remove_dir(root.join(lock)).unwrap();
        assert!(statefile::store_new(&dir, MIGRATED_FILE, &json!({"at": 5})).unwrap());
        assert_eq!(SpendLedger::load(root.path()).total_sol, 0.0);
    }
}

#[test]
fn a_failed_initial_intent_can_be_retried_without_reopening_a_keyed_directory() {
    let root = TempDir::new("first-intent");
    let dir = data(&root);
    let intent = json!({"at": 17, "retry": {"mode": "original"}});
    fs::create_dir(root.join(GEN_INDEX)).unwrap();
    assert!(statefile::store_new(&dir, MIGRATED_FILE, &intent).is_err());
    assert!(!root.join(KEY_FILE).exists());
    assert!(!root.join(MIGRATED_FILE).exists());
    assert!(!root.join(SPEND_FILE).exists());
    fs::remove_dir(root.join(GEN_INDEX)).unwrap();
    assert!(statefile::store_new(&dir, MIGRATED_FILE, &intent).unwrap());
    assert!(!statefile::store_new(&dir, MIGRATED_FILE, &json!({})).unwrap());
    assert_eq!(
        statefile::load::<Value>(&dir, MIGRATED_FILE),
        Loaded::Valid(intent)
    );
    let key = fs::read(root.join(KEY_FILE)).unwrap();
    fs::remove_file(root.join(MIGRATED_FILE)).unwrap();
    assert!(statefile::store_new(&dir, MIGRATED_FILE, &json!({"at": 18})).is_err());
    assert_eq!(fs::read(root.join(KEY_FILE)).unwrap(), key);
    assert!(!root.join(MIGRATED_FILE).exists());
}

#[test]
fn repair_and_commit_leave_pending_legacy_spend_for_migration() {
    let root = TempDir::new("pending-spend");
    let dir = data(&root);
    let original = br#"{"amount":1}"#;
    fs::write(root.join(SPEND_FILE), original).unwrap();
    let digest = safe_ai_skill::audit::sha256_hex(original);
    let intent = json!({"retry":{"spend":digest}});
    statefile::store_new(&dir, MIGRATED_FILE, &intent).unwrap();
    assert!(SpendLedger::load(root.path()).is_exhausted());
    assert_eq!(fs::read(root.join(SPEND_FILE)).unwrap(), original);
    assert!(spend::try_commit(root.path(), 0.25).is_err());
    assert_eq!(fs::read(root.join(SPEND_FILE)).unwrap(), original);
    spend::store_exhausted(root.path()).unwrap();
    assert!(
        matches!(statefile::load::<SpendLedger>(&dir,SPEND_FILE), Loaded::Valid(l) if l.is_exhausted())
    );
}

#[test]
fn a_session_lock_failure_never_creates_a_keypair() {
    let root = TempDir::new("blocked-session");
    let dir = data(&root);
    fs::create_dir(root.join("sessions.lock")).unwrap();
    assert!(session::init(1.0, &dir).is_err());
    assert!(session_files(&dir).is_empty());
}

#[test]
fn a_save_failure_removes_just_the_unlisted_session_key() {
    let root = TempDir::new("failed-session");
    let dir = data(&root);
    session::init(1.0, &dir).unwrap();
    let first = session_files(&dir);
    let before = session::status(&dir).unwrap();
    let lock = root.join("state.lock");
    if lock.exists() {
        fs::remove_file(&lock).unwrap();
    }
    fs::create_dir(lock).unwrap();
    let err = session::init(2.0, &dir).unwrap_err().to_string();
    assert_eq!(session_files(&dir), first);
    assert!(err.contains("removed") && err.contains(".json"), "{err}");
    assert_eq!(session::status(&dir).unwrap(), before);
}

#[test]
fn limit_includes_the_whole_serialized_envelope_and_preserves_previous_bytes() {
    let root = TempDir::new("state-size");
    let dir = data(&root);
    let name = "bounded.json";
    let file = root.join(name);
    let limit = 4 * 1024 * 1024;
    statefile::store(&dir, name, &"").unwrap();
    let overhead = fs::metadata(&file).unwrap().len() as usize;
    let mut text = "x".repeat(limit - overhead - 2);
    text.push('\n');
    statefile::store(&dir, name, &text).unwrap();
    let before = fs::read(&file).unwrap();
    let index = fs::read(root.join(GEN_INDEX)).unwrap();
    assert_eq!(before.len(), limit);
    let err = statefile::store(&dir, name, &format!("{text}!"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("4 MiB") && err.contains(name), "{err}");
    assert!(fs::read(&file).unwrap() == before);
    assert_eq!(fs::read(root.join(GEN_INDEX)).unwrap(), index);
    assert!(statefile::load::<String>(&dir, name) == Loaded::Valid(text));
}

#[test]
fn failed_daily_lock_still_counts_the_debit() {
    let root = TempDir::new("spend-lock");
    let path = root.path();
    SpendLedger::load(path);
    // A lock that is not a lock file: the debit is saved without it, and said so.
    fs::create_dir(root.join("spend.lock")).unwrap();
    let result = spend::try_commit(path, 0.5).unwrap();
    assert!(
        matches!(result, spend::Committed::Unlocked(_)),
        "{result:?}"
    );
    assert_eq!(SpendLedger::load(path).total_sol, 0.5);
    fs::remove_dir(root.join("spend.lock")).unwrap();
    assert_eq!(
        spend::try_commit(path, 0.5).unwrap(),
        spend::Committed::Locked
    );
    assert_eq!(SpendLedger::load(path).total_sol, 1.0);
}

/// Debits saved while the spend lock is unavailable still take turns, so parallel ones all count.
#[test]
fn debits_saved_without_the_spend_lock_take_turns() {
    let root = TempDir::new("spend-lock-parallel");
    let path = root.path().to_path_buf();
    SpendLedger::load(&path);
    fs::create_dir(root.join("spend.lock")).unwrap();
    let writers: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || spend::try_commit(&path, 0.1))
        })
        .collect();
    for writer in writers {
        let result = writer.join().unwrap().unwrap();
        assert!(
            matches!(result, spend::Committed::Unlocked(_)),
            "{result:?}"
        );
    }
    let total = SpendLedger::load(&path).total_sol;
    assert!(
        (total - 0.8).abs() < 1e-9,
        "eight debits of 0.1 SOL left {total}"
    );
}

/// The daily cap keeps binding while the spend lock is unavailable: every allowed transfer is
/// counted, so the cap stops the next one.
#[test]
fn the_daily_cap_binds_while_the_spend_lock_is_unavailable() {
    let root = TempDir::new("spend-cap-lock");
    let path = root.path();
    SpendLedger::load(path);
    fs::create_dir(root.join("spend.lock")).unwrap();
    let policy = Policy::default();
    let cap = policy.spend.daily_sol_max;
    let per = policy.spend.per_tx_sol_max.min(cap);
    let mut allowed = 0.0;
    for _ in 0..10 {
        let ledger = SpendLedger::load(path);
        let verdict = spend::verdict(
            per,
            &ledger,
            &policy,
            safe_ai_skill::context::Network::Devnet,
        );
        if matches!(verdict, safe_ai_skill::gate::Verdict::Allow(_)) {
            // The outcome is checked above; here only the count matters.
            let _ = spend::try_commit(path, per);
            allowed += per;
        }
    }
    assert!(
        allowed <= cap,
        "allowed {allowed} SOL past the daily cap of {cap}"
    );
    assert_eq!(SpendLedger::load(path).total_sol, allowed);
}

fn request() -> GrantRequest {
    GrantRequest {
        scope: Scope::Transfer,
        for_secs: 600,
        max_tx_sol: 1.0,
        budget_sol: 3.0,
        programs: vec![],
        to: vec![],
        danger: false,
    }
}

fn install_grant(dir: &DataDir) {
    let g = request().activate(1_000, "g1".into()).unwrap();
    let mut grants = Grants { grants: vec![g] };
    grants.grants[0].expires_at = u64::MAX;
    grants::save(dir, &grants).unwrap();
}

fn ask() -> Decision {
    Decision::Ask {
        reason: "confirm this transfer".into(),
    }
}

#[test]
fn a_planned_grant_does_not_charge_until_consumed_and_reports_only_real_draws() {
    let root = TempDir::new("grant-draw");
    let dir = data(&root);
    install_grant(&dir);
    let mut meta = GateMeta::new(Scope::Transfer, false);
    meta.amount_sol = Some(0.5);
    let policy = Policy::default();
    let (decision, planned) = relax::plan(ask(), &meta, &policy, &dir);
    assert_eq!(decision, Decision::Allow);
    assert_eq!(grants::live(&dir).grants[0].spent_sol, 0.0);
    drop(planned);
    let (_, planned) = relax::plan(ask(), &meta, &policy, &dir);
    let draw = planned.unwrap().debit().unwrap();
    assert_eq!(draw.audit_reason(), "grant g1 drew 0.5 SOL");
    assert_eq!(grants::live(&dir).grants[0].spent_sol, 0.5);
    let (_, natural) = relax::plan(Decision::Allow, &meta, &policy, &dir);
    assert!(natural.is_none());
}

#[test]
fn debit_rechecks_revocation_budget_and_reused_id_restrictions() {
    let root = TempDir::new("grant-revoke");
    let dir = data(&root);
    let mut meta = GateMeta::new(Scope::Transfer, false);
    meta.amount_sol = Some(0.5);
    let policy = Policy::default();
    for case in ["replaced", "spent", "revoked"] {
        install_grant(&dir);
        let (_, planned) = relax::plan(ask(), &meta, &policy, &dir);
        let mut current = grants::live(&dir);
        match case {
            "replaced" => current.grants[0].to.push("another destination".into()),
            "spent" => current.grants[0].spent_sol = 3.0,
            _ => current.grants.clear(),
        }
        grants::save(&dir, &current).unwrap();
        assert!(
            matches!(planned.unwrap().debit(), Err(d) if d == ask()),
            "{case}"
        );
        assert_eq!(grants::live(&dir), current);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn immutable_index_keeps_the_active_session_and_warns() {
    use std::process::Command;
    let root = TempDir::new("immutable-index");
    let dir = data(&root);
    session::init(1.0, &dir).unwrap();
    let index = root.join(GEN_INDEX);
    let flag = |mode| {
        Command::new("/usr/bin/chflags")
            .arg(mode)
            .arg(&index)
            .status()
            .unwrap()
            .success()
    };
    assert!(flag("uchg"));
    let result = std::panic::catch_unwind(|| session::init(2.0, &dir));
    assert!(flag("nouchg"));
    let summary = result.unwrap().unwrap();
    assert!(summary.contains("integrity warning"), "{summary}");
    assert!(session::status(&dir).unwrap().contains("cap 2 SOL"));
    assert_eq!(session_files(&dir).len(), 2);
}

#[cfg(feature = "test-hooks")]
mod faults {
    use super::*;
    use safe_ai_skill::confirm::{self, PendingKind};
    use safe_ai_skill::headless::SessionCheck;
    use safe_ai_skill::policy::tier::Tier;
    use safe_ai_skill::tierstate;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    // The injected environment belongs only to a child running this one test.
    fn fault(test: &str, name: &str, seed: impl Fn(&DataDir), run: impl Fn(&DataDir)) {
        if let Some(path) = std::env::var_os("SAS_FAULT_TEST_DIR") {
            run(&DataDir {
                path: path.into(),
                trusted: true,
            });
            return;
        }
        let root = TempDir::new("index-fault");
        let dir = data(&root);
        seed(&dir);
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("faults::{test}"), "--nocapture"])
            // Let the test session claim its own pending request, even inside Claude Code.
            .env_remove("CLAUDE_CODE_SESSION_ID")
            .env("SAS_FAULT_TEST_DIR", root.path())
            .env("SAFE_AI_SKILL_TEST_FAIL_INDEX_WRITE", name)
            .env("CLAUDE_PLUGIN_DATA", root.path())
            .env("XDG_DATA_HOME", root.join("xdg"))
            .env("CLAUDE_CONFIG_DIR", root.join("config"))
            .env("HOME", root.join("home"))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&child.stderr)
        );
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn confirm(dir: &DataDir, kind: PendingKind, payload: Value) -> String {
        confirm::create_pending(dir, kind, "test", payload).unwrap();
        let t = now();
        let pending = confirm::announce_pending_for(dir, t, "l3");
        assert_eq!(
            pending.len(),
            1,
            "expected one request for the test session"
        );
        let text = format!("safe-ai-skill confirm {}", pending[0].code.as_str());
        relax::confirm_prompt_in(dir, &text, t, Some("l3"), || SessionCheck::Interactive)
            .unwrap()
            .system_message
    }

    #[test]
    fn retries_the_index_once() {
        fault(
            "retries_the_index_once",
            "demo.json:once",
            |_| {},
            |dir| {
                statefile::store(dir, "demo.json", &23).unwrap();
                assert_eq!(statefile::load::<i32>(dir, "demo.json"), Loaded::Valid(23));
            },
        );
    }

    #[test]
    fn grant_confirmation_is_active_but_debit_stays_strict() {
        fault(
            "grant_confirmation_is_active_but_debit_stays_strict",
            "grants.json",
            |dir| {
                grants::save(dir, &Grants::default()).unwrap();
            },
            |dir| {
                let message = confirm(
                    dir,
                    PendingKind::Grant,
                    serde_json::to_value(request()).unwrap(),
                );
                assert!(
                    message.contains("you confirmed") && message.contains("integrity warning"),
                    "{message}"
                );
                let live = grants::live(dir);
                assert_eq!(live.grants.len(), 1);
                assert!(grants::debit(dir, &live.grants[0].id, 0.5).is_err());
                assert_eq!(grants::live(dir).grants[0].spent_sol, 0.5);
                let audit = fs::read_to_string(dir.path.join("audit.jsonl")).unwrap();
                assert!(audit.contains("confirmed") && audit.contains("integrity warning"));
            },
        );
    }

    #[test]
    fn failed_first_grant_confirmation_leaves_no_invisible_grant() {
        fault(
            "failed_first_grant_confirmation_leaves_no_invisible_grant",
            "grants.json",
            |_| {},
            |dir| {
                let message = confirm(
                    dir,
                    PendingKind::Grant,
                    serde_json::to_value(request()).unwrap(),
                );
                assert!(message.contains("confirmation failed"), "{message}");
                assert_eq!(grants::load(dir), Loaded::Missing);
                assert!(grants::debit(dir, "g1", 0.5).is_err());
            },
        );
    }

    fn change(tier: Tier) -> tierstate::Change {
        tierstate::Change {
            project: None,
            tier: Some(tier),
            env_read: None,
            clear: false,
        }
    }

    #[test]
    fn existing_tier_confirmation_warns_and_reports_the_activated_change() {
        fault(
            "existing_tier_confirmation_warns_and_reports_the_activated_change",
            "tier.json",
            |dir| {
                tierstate::apply(dir, &change(Tier::High), 5).unwrap();
            },
            |dir| {
                let message = confirm(
                    dir,
                    PendingKind::Tier,
                    tierstate::to_payload(&change(Tier::Medium)),
                );
                assert!(
                    message.contains("you confirmed") && message.contains("integrity warning"),
                    "{message}"
                );
                assert!(
                    matches!(tierstate::load(dir), Loaded::Valid(t) if t.global.as_ref().unwrap().tier == Tier::Medium)
                );
                let stored = tierstate::apply_with_status(dir, &change(Tier::High), 7).unwrap();
                assert!(stored.warning().unwrap().contains("integrity warning"));
                assert!(
                    matches!(tierstate::load(dir), Loaded::Valid(t) if t.global.as_ref().unwrap().tier == Tier::High)
                );
            },
        );
    }

    #[test]
    fn first_tier_confirmation_fails_without_a_stray_file() {
        fault(
            "first_tier_confirmation_fails_without_a_stray_file",
            "tier.json",
            |_| {},
            |dir| {
                let message = confirm(
                    dir,
                    PendingKind::Tier,
                    tierstate::to_payload(&change(Tier::High)),
                );
                assert!(message.contains("confirmation failed"), "{message}");
                assert!(matches!(tierstate::load(dir), Loaded::Missing));
            },
        );
    }

    #[test]
    fn existing_session_is_active_but_count_stays_strict() {
        fault(
            "existing_session_is_active_but_count_stays_strict",
            "sessions.json",
            |dir| {
                session::init(1.0, dir).unwrap();
            },
            |dir| {
                let summary = session::init(2.0, dir).unwrap();
                assert!(summary.contains("integrity warning"), "{summary}");
                let Loaded::Valid(s) =
                    statefile::load::<session::Sessions>(dir, session::SESSIONS_FILE)
                else {
                    panic!()
                };
                assert_eq!(s.sessions.len(), 2);
                let id = s.active.unwrap();
                let move_in = session::Move {
                    id: id.clone(),
                    flow: session::Flow::In,
                    lamports: 1,
                };
                assert!(matches!(
                    session::count(dir, Decision::Allow, &[move_in]),
                    Decision::Deny { .. }
                ));
                assert_eq!(session::load_meta(dir, &id).unwrap().funded_lamports, 1);
            },
        );
    }

    #[test]
    fn failed_first_session_removes_unindexed_record_and_key() {
        fault(
            "failed_first_session_removes_unindexed_record_and_key",
            "sessions.json",
            |_| {},
            |dir| {
                let reason = session::init(1.0, dir).unwrap_err().to_string();
                assert!(
                    reason.contains("removed") && reason.contains(".json"),
                    "{reason}"
                );
                assert!(session_files(dir).is_empty());
                assert!(matches!(
                    statefile::load::<session::Sessions>(dir, session::SESSIONS_FILE),
                    Loaded::Missing
                ));
            },
        );
    }

    #[test]
    fn escaped_and_ordinary_debits_report_lag() {
        fault(
            "escaped_and_ordinary_debits_report_lag",
            "spend.json",
            |dir| {
                SpendLedger::load(&dir.path);
            },
            |dir| {
                let policy = Policy::from_sources(safe_ai_skill::policy::DEFAULT_POLICY_YAML, None);
                assert!(spend::debit_escaped(&dir.path, 0.01, &policy).is_err());
                assert_eq!(SpendLedger::load(&dir.path).total_sol, 0.01);
                assert!(spend::try_commit(&dir.path, 0.01).is_err());
                assert_eq!(SpendLedger::load(&dir.path).total_sol, 0.02);
            },
        );
    }

    #[test]
    fn escaped_debit_cannot_create_an_unindexed_ledger() {
        fault(
            "escaped_debit_cannot_create_an_unindexed_ledger",
            "spend.json",
            |_| {},
            |dir| {
                let policy = Policy::from_sources(safe_ai_skill::policy::DEFAULT_POLICY_YAML, None);
                assert!(spend::debit_escaped(&dir.path, 0.01, &policy).is_err());
                assert!(matches!(
                    statefile::load::<SpendLedger>(dir, SPEND_FILE),
                    Loaded::Missing
                ));
            },
        );
    }
}
