//! Retry only the original 1.0 inputs. No request becomes a live grant on migration.
mod common;

use common::{TempDir, Tier};
use safe_ai_skill::{
    audit, confirm,
    datadir::DataDir,
    gate::Scope,
    grants::{self, Grant, Grants},
    migrate,
    mode::{ModeRecord, MODE_FILE},
    spend::{SpendLedger, SPEND_FILE},
    statefile::{self, Loaded},
    tierstate,
};
use serde_json::{json, Value};
use std::fs;

const NOW: u64 = 1_000_000;
const MODE: &str = r#"{"profile":"paranoid","set_at":5}"#;
const SPEND: &str = r#"{"day":1,"total_sol":2.0}"#;

fn world() -> (TempDir, DataDir) {
    let temp = TempDir::new("migrate-retry");
    let dir = DataDir {
        path: temp.path().to_owned(),
        trusted: true,
    };
    (temp, dir)
}

fn legacy_grants() -> Vec<u8> {
    let grant = |id: &str| Grant {
        id: id.into(),
        scope: Scope::Transfer,
        programs: vec![],
        to: vec![],
        max_tx_sol: 1.,
        budget_sol: 5.,
        spent_sol: 2.,
        expires_at: NOW + 3600,
        danger: false,
    };
    serde_json::to_vec(&Grants {
        grants: vec![grant("first"), grant("second")],
    })
    .unwrap()
}

fn start(dir: &DataDir) -> Vec<String> {
    let mut lines = migrate::run(dir, NOW);
    lines.extend(migrate::mode_to_tier(dir, NOW));
    lines
}

fn blocked(dir: &DataDir, lock: &str) -> Vec<String> {
    let path = dir.path.join(lock);
    fs::create_dir(&path).unwrap();
    let lines = start(dir);
    fs::remove_dir(path).unwrap();
    lines
}

fn warned(lines: &[String], name: &str) {
    let errors: Vec<_> = lines
        .iter()
        .filter(|s| {
            s.contains(name) && s.contains("not migrated") && s.contains("next session start")
        })
        .collect();
    assert_eq!(errors.len(), 1, "{lines:?}");
}

fn body(dir: &DataDir, name: &str) -> Value {
    let Loaded::Valid(value) = statefile::load::<Value>(dir, name) else {
        panic!("no authenticated {name}")
    };
    value
}

fn high(dir: &DataDir) -> bool {
    tierstate::user_choice(dir, &dir.path)
        .tier
        .is_some_and(|(tier, _)| tier == Tier::High)
}

#[test]
fn failed_tier_keeps_the_profile_across_an_ordinary_startup_write() {
    let (_temp, dir) = world();
    fs::write(dir.path.join(MODE_FILE), MODE).unwrap();
    let lines = blocked(&dir, "tier.lock");
    warned(&lines, MODE_FILE);
    assert!(!high(&dir));
    assert_eq!(fs::read(dir.path.join(MODE_FILE)).unwrap(), MODE.as_bytes());
    assert_eq!(
        body(&dir, migrate::MIGRATED_FILE)["retry"]["mode"],
        audit::sha256_hex(MODE.as_bytes())
    );
    statefile::store(&dir, "state.json", &json!({})).unwrap();
    assert!(start(&dir).iter().any(|l| l.contains("tier high")));
    assert!(high(&dir));
    assert_eq!(
        fs::read(dir.path.join("mode.json.v1-migrated")).unwrap(),
        MODE.as_bytes()
    );
    assert!(start(&dir).is_empty());
    assert!(fs::read_to_string(dir.path.join("audit.jsonl"))
        .unwrap()
        .contains("not migrated"));
}

#[test]
fn failed_pending_retries_only_the_two_original_grants() {
    let (_temp, dir) = world();
    let old = legacy_grants();
    fs::write(dir.path.join(grants::GRANTS_FILE), &old).unwrap();
    fs::write(dir.path.join(MODE_FILE), MODE).unwrap();
    let lines = blocked(&dir, "pending.lock");
    warned(&lines, grants::GRANTS_FILE);
    assert!(high(&dir));
    assert_eq!(fs::read(dir.path.join(grants::GRANTS_FILE)).unwrap(), old);
    assert!(!dir.path.join(confirm::PENDING_FILE).exists());
    fs::write(dir.path.join(MODE_FILE), MODE).unwrap();
    let retry = migrate::run(&dir, NOW + 1);
    assert_eq!(
        retry
            .iter()
            .filter(|s| s.contains("kept as pending"))
            .count(),
        2,
        "{retry:?}"
    );
    assert!(!retry.iter().any(|s| s.contains("tier high")));
    assert_eq!(
        body(&dir, confirm::PENDING_FILE)["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(grants::live(&dir).grants.is_empty());
    assert!(migrate::run(&dir, NOW + 2).is_empty());
}

#[test]
fn a_locked_spend_ledger_is_kept_then_saved_exhausted() {
    let (_temp, dir) = world();
    fs::write(dir.path.join(SPEND_FILE), SPEND).unwrap();
    let lines = blocked(&dir, "spend.lock");
    warned(&lines, SPEND_FILE);
    assert_eq!(
        fs::read(dir.path.join(SPEND_FILE)).unwrap(),
        SPEND.as_bytes()
    );
    assert_eq!(
        body(&dir, migrate::MIGRATED_FILE)["retry"]["spend"],
        audit::sha256_hex(SPEND.as_bytes())
    );
    assert!(start(&dir).iter().any(|l| l.contains("exhausted")));
    assert_eq!(
        fs::read(dir.path.join("spend.json.v1-migrated")).unwrap(),
        SPEND.as_bytes()
    );
    assert!(
        matches!(statefile::load::<SpendLedger>(&dir,SPEND_FILE),Loaded::Valid(l) if l.is_exhausted())
    );
    assert!(start(&dir).is_empty());
}

#[test]
fn the_first_state_lock_failure_leaves_every_input_for_the_next_start() {
    let (_temp, dir) = world();
    let grants = legacy_grants();
    let inputs = [
        (SPEND_FILE, SPEND.as_bytes()),
        (MODE_FILE, MODE.as_bytes()),
        (grants::GRANTS_FILE, grants.as_slice()),
    ];
    for (name, input) in inputs {
        fs::write(dir.path.join(name), input).unwrap();
    }
    let lines = blocked(&dir, "state.lock");
    for (name, input) in inputs {
        warned(&lines, name);
        assert_eq!(fs::read(dir.path.join(name)).unwrap(), input);
    }
    assert!(!dir.path.join(statefile::KEY_FILE).exists());
    start(&dir);
    assert!(high(&dir));
    assert!(SpendLedger::load(&dir.path).is_exhausted());
    assert_eq!(
        body(&dir, confirm::PENDING_FILE)["entries"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(start(&dir).is_empty());
}

#[test]
fn changed_missing_or_new_plaintext_cannot_join_a_retry() {
    for replacement in [Some(b"{}".as_slice()), None] {
        let (_temp, dir) = world();
        let path = dir.path.join(grants::GRANTS_FILE);
        let data = legacy_grants();
        fs::write(&path, &data).unwrap();
        warned(&blocked(&dir, "pending.lock"), grants::GRANTS_FILE);
        match replacement {
            Some(bytes) => fs::write(&path, bytes).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        assert!(migrate::run(&dir, NOW)
            .iter()
            .any(|s| s.contains("changed") || s.contains("missing")));
        fs::write(&path, &data).unwrap();
        assert!(migrate::run(&dir, NOW).is_empty());
        assert!(!dir.path.join(confirm::PENDING_FILE).exists());
        assert_eq!(fs::read(path).unwrap(), data);
    }
}

#[test]
fn interrupted_pending_checkpoint_never_issues_the_first_request_twice() {
    for present in [true, false] {
        let (_temp, dir) = world();
        let data = legacy_grants();
        let digest = audit::sha256_hex(&data);
        fs::write(dir.path.join(grants::GRANTS_FILE), data).unwrap();
        let marker =
            json!({"at":NOW,"retry":{"grants":digest,"next":0,"in_flight":{"before":null}}});
        statefile::store(&dir, migrate::MIGRATED_FILE, &marker).unwrap();
        let payload = json!({"legacy":{"source":digest,"index":0}});
        confirm::create_pending(&dir, confirm::PendingKind::Grant, "first", payload).unwrap();
        if !present {
            statefile::store(
                &dir,
                confirm::PENDING_FILE,
                &json!({"entries":[],"failures":0}),
            )
            .unwrap();
        }
        let lines = start(&dir);
        assert!(
            lines.iter().any(|s| s.contains("second kept as pending")),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|s| s.contains("first kept as pending")));
        if !present {
            assert!(lines.iter().any(|s| s.contains("could not verify")));
        }
        assert_eq!(
            body(&dir, confirm::PENDING_FILE)["entries"]
                .as_array()
                .unwrap()
                .len(),
            1 + usize::from(present)
        );
        assert!(start(&dir).is_empty());
    }
}

#[test]
fn an_existing_backup_is_never_overwritten() {
    let (_temp, dir) = world();
    let backup = dir.path.join("mode.json.v1-migrated");
    fs::write(&backup, "older").unwrap();
    fs::write(dir.path.join(MODE_FILE), MODE).unwrap();
    warned(&start(&dir), MODE_FILE);
    assert_eq!(fs::read_to_string(&backup).unwrap(), "older");
    assert_eq!(fs::read_to_string(dir.path.join(MODE_FILE)).unwrap(), MODE);
    fs::remove_file(&backup).unwrap();
    start(&dir);
    assert!(high(&dir));
    assert_eq!(fs::read_to_string(backup).unwrap(), MODE);
}

#[test]
fn a_development_mode_is_archived_only_after_the_tier_write() {
    let (_temp, dir) = world();
    let record = ModeRecord {
        profile: "paranoid".into(),
        set_at: 1,
    };
    statefile::store(&dir, MODE_FILE, &record).unwrap();
    warned(&blocked(&dir, "tier.lock"), MODE_FILE);
    assert!(matches!(
        statefile::load::<ModeRecord>(&dir, MODE_FILE),
        Loaded::Valid(_)
    ));
    assert!(!high(&dir));
    start(&dir);
    assert!(high(&dir));
    assert!(dir.path.join("mode.json.migrated").exists());
}

#[test]
fn a_modern_grant_file_only_resumes_an_already_started_conversion() {
    for next in [1, 0] {
        let (_temp, dir) = world();
        let legacy = legacy_grants();
        let marker = json!({"at":NOW,"retry":{"grants":audit::sha256_hex(&legacy),"next":next}});
        statefile::store(&dir, migrate::MIGRATED_FILE, &marker).unwrap();
        fs::write(dir.path.join("grants.json.v1-retry"), legacy).unwrap();
        grants::save(&dir, &Grants::default()).unwrap();
        let modern = fs::read(dir.path.join(grants::GRANTS_FILE)).unwrap();
        let lines = start(&dir);
        assert_eq!(
            lines
                .iter()
                .filter(|s| s.contains("kept as pending"))
                .count(),
            next,
            "{lines:?}"
        );
        assert_eq!(
            fs::read(dir.path.join(grants::GRANTS_FILE)).unwrap(),
            modern
        );
        assert_eq!(dir.path.join(confirm::PENDING_FILE).exists(), next == 1);
        assert!(start(&dir).is_empty());
    }
}

#[test]
fn another_first_writer_defers_repair_until_the_marker_is_published() {
    let (_temp, dir) = world();
    fs::write(dir.path.join(SPEND_FILE), SPEND).unwrap();
    fs::write(dir.path.join(statefile::KEY_FILE), [0; 32]).unwrap();
    fs::create_dir(dir.path.join("migration.lock")).unwrap();
    let startup = migrate::begin(&dir, NOW);
    warned(&startup.lines, migrate::MIGRATED_FILE);
    assert!(startup.defer_mode && startup.defer_spend);
    assert_eq!(
        fs::read(dir.path.join(SPEND_FILE)).unwrap(),
        SPEND.as_bytes()
    );
    assert!(!dir.path.join(migrate::MIGRATED_FILE).exists());
}
