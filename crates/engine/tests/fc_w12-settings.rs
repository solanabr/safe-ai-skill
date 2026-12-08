//! `safe-ai-skill firewall apply|show|check` — the settings manager, its drift check and
//! rule-set versioning. Library-level: apply/show/check on temp project dirs, idempotence, user
//! rules kept, lowering parked for confirmation, `sandbox.enabled` never written false.

mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::firewall::{
    self, asked::Asked, domain, json, rules, sync, Command, Ctx, Outcome,
};
use safe_ai_skill::policy::tier::Tier;
use safe_ai_skill::{sandbox, statefile};
use serde_json::Value;

struct Env {
    _root: TempDir,
    project: PathBuf,
    data: DataDir,
}

/// The project's policy file, which turns the Solana switch on.
const SWITCH_FILE: &str = ".safe-ai-skill/policy.yaml";

impl Env {
    /// A project whose policy file turns the Solana switch on, as [`Env::ctx`] says it is.
    fn new(tag: &str) -> Env {
        let e = Env::without_switch_file(tag);
        write(&e.project.join(SWITCH_FILE), "solana: on\n");
        e
    }

    /// A project where no file turns the Solana switch on: only the environment can.
    fn without_switch_file(tag: &str) -> Env {
        let root = TempDir::outside_home(&format!("w12-{tag}"));
        // Spelled as the firewall spells it (no Windows verbatim prefix).
        let project =
            firewall::target::simplified(std::fs::canonicalize(root.path()).unwrap()).join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let data_path = std::fs::canonicalize(root.path()).unwrap().join("data");
        std::fs::create_dir_all(&data_path).unwrap();
        Env {
            _root: root,
            project,
            data: DataDir {
                path: data_path,
                trusted: true,
            },
        }
    }

    fn ctx(&self, effective: Tier) -> Ctx<'_> {
        Ctx {
            dir: &self.data,
            cwd: &self.project,
            effective,
            home: None,
            now: 1_000,
            solana: true,
        }
    }

    fn settings(&self) -> PathBuf {
        self.project.join(".claude/settings.local.json")
    }

    /// The state file with this project's record.
    fn record_file(&self) -> String {
        let key = self.project.join(".claude").join("settings.local.json");
        firewall::record_file(&key.to_string_lossy())
    }

    fn text(&self) -> String {
        std::fs::read_to_string(self.settings()).unwrap_or_default()
    }

    fn doc(&self) -> json::Json {
        json::parse(&self.text()).unwrap()
    }

    fn apply(&self, tier: Option<Tier>, effective: Tier) -> Outcome {
        firewall::run(
            &Command::Apply {
                tier,
                project: false,
                dry_run: false,
            },
            &self.ctx(effective),
        )
    }
}

/// What the hooks do at the next session start in a project without the kit.
fn next_session(ctx: Ctx<'_>) -> sync::Outcome {
    sync::run(&sync::Input {
        asked: Asked {
            user: Some(ctx.effective),
            ..Asked::default()
        },
        ctx,
        option: sync::SandboxOption::Ask,
        event: sync::Event::Resumed,
        session: None,
        sandbox_os: true,
        missing: None,
        declared: sandbox::Declared::Unset,
        interactive: &|| true,
        loss: None,
    })
}

fn ok(o: Outcome) -> Value {
    match o {
        Outcome::Ok(v) => v,
        other => panic!("expected Ok, got {other:?}"),
    }
}

fn strings(doc: &json::Json, path: &str) -> Vec<String> {
    doc.at(path)
        .map(|v| v.strings().into_iter().map(str::to_string).collect())
        .unwrap_or_default()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn apply_relaxed_writes_sandbox_block() {
    let e = Env::new("relaxed");
    let v = ok(e.apply(None, Tier::Relaxed));
    assert_eq!(v["status"], "applied");
    assert_eq!(v["created"], true);
    let d = e.doc();
    assert_eq!(d.at("sandbox.enabled"), Some(&json::Json::Bool(true)));
    assert_eq!(
        d.at("sandbox.network.allowLocalBinding"),
        Some(&json::Json::Bool(true))
    );
    assert!(
        d.at("permissions").is_none(),
        "no permission rules at relaxed"
    );
    let deny_read = strings(&d, "sandbox.filesystem.denyRead");
    assert!(deny_read.contains(&"~/.ssh".to_string()));
    // Every host is open at Relaxed, so the logins and the default wallet are closed there as well.
    assert!(deny_read.contains(&"~/.npmrc".to_string()));
    assert!(!deny_read.contains(&"~/.claude/history.jsonl".to_string()));
    let wallet = deny_read
        .iter()
        .filter(|g| g.starts_with("~/.config/solana"));
    assert_eq!(wallet.collect::<Vec<_>>(), ["~/.config/solana/id.json"]);
    assert_eq!(
        strings(&d, "sandbox.network.allowedDomains")
            .first()
            .map(String::as_str),
        Some(rules::ALL_HOSTS)
    );
    assert!(strings(&d, "sandbox.network.deniedDomains").contains(&"webhook.site".to_string()));
    assert!(!strings(&d, "sandbox.network.deniedDomains").contains(&"api.telegram.org".into()));
    let mut excluded = rules::EXCLUDED_COMMANDS.to_vec();
    let daily = rules::excluded_at_relaxed();
    excluded.extend(daily.iter().map(String::as_str));
    let solana = domain::builtin();
    excluded.extend(solana.exclude_commands_at(Tier::Relaxed));
    excluded.extend(solana.exclude_at_relaxed.iter().map(String::as_str));
    assert_eq!(strings(&d, "sandbox.excludedCommands"), excluded);
    assert!(strings(&d, "sandbox.filesystem.allowWrite").contains(&"~/.rustup".to_string()));
    assert!(strings(&d, "sandbox.filesystem.denyWrite").contains(&"~/.zshrc".to_string()));
}

#[test]
fn medium_and_high_add_their_rules() {
    let e = Env::new("high");
    ok(e.apply(Some(Tier::Medium), Tier::Relaxed));
    let d = e.doc();
    // The `bash -c` deny is written at High only.
    assert!(strings(&d, "permissions.deny").is_empty());
    assert!(strings(&d, "sandbox.filesystem.denyRead").contains(&"~/.npmrc".to_string()));
    assert!(strings(&d, "sandbox.network.deniedDomains").contains(&"api.telegram.org".into()));
    assert!(d
        .at("permissions.blockReadsOutsideWorkingDirectories")
        .is_none());

    ok(e.apply(Some(Tier::High), Tier::Medium));
    let d = e.doc();
    assert_eq!(
        d.at("permissions.blockReadsOutsideWorkingDirectories"),
        Some(&json::Json::Bool(true))
    );
    assert!(strings(&d, "sandbox.filesystem.denyRead").contains(&"~/".to_string()));
    assert!(strings(&d, "sandbox.filesystem.allowRead").contains(&"~/.cargo/registry".into()));
    assert!(strings(&d, "sandbox.network.deniedDomains").contains(&"*.vercel.app".into()));
    // Naming a tier also records it as the user's tier, as `safe-ai-skill tier` does.
    let choice = safe_ai_skill::tierstate::user_choice(&e.data, &e.project);
    assert_eq!(choice.tier.map(|(t, _)| t), Some(Tier::High));
}

#[test]
fn second_apply_is_a_byte_identical_no_op() {
    let e = Env::new("idem");
    ok(e.apply(None, Tier::Medium));
    let first = e.text();
    let v = ok(e.apply(None, Tier::Medium));
    assert_eq!(v["status"], "unchanged");
    assert_eq!(e.text(), first);
    assert!(v["changes"].as_array().unwrap().is_empty());
}

#[test]
fn user_rules_keys_and_layout_survive() {
    let e = Env::new("user");
    let original = "{\n    \"model\": \"opus\",\n    \"permissions\": {\n        \"allow\": [\n            \"Bash(ls *)\"\n        ],\n        \"deny\": [\n            \"Read(./private/**)\"\n        ]\n    },\n    \"sandbox\": {\n        \"filesystem\": {\n            \"denyRead\": [\n                \"~/mine\"\n            ]\n        }\n    },\n    \"hooks\": {}\n}\n";
    write(&e.settings(), original);
    ok(e.apply(Some(Tier::High), Tier::Relaxed));
    let text = e.text();
    assert!(text.starts_with("{\n    \"model\": \"opus\""), "{text}");
    let d = e.doc();
    assert_eq!(strings(&d, "permissions.allow"), ["Bash(ls *)"]);
    let mut deny = vec!["Read(./private/**)", "Bash(bash -c *)"];
    deny.extend(safe_ai_skill::firewall::rules::HIGH_DENY_EDITS);
    assert_eq!(strings(&d, "permissions.deny"), deny);
    assert_eq!(strings(&d, "sandbox.filesystem.denyRead")[0], "~/mine");
    assert!(d.get("hooks").is_some());

    // Back down to Off (confirmed): the user's file comes back byte for byte.
    let parked = e.apply(Some(Tier::Off), Tier::High);
    let Outcome::Park { payload, .. } = parked else {
        panic!("lowering must park: {parked:?}")
    };
    firewall::apply_confirmed(&e.data, &payload, None, true, 2_000).unwrap();
    assert_eq!(e.text(), original);
}

#[test]
fn lowering_is_parked_and_writes_nothing() {
    let e = Env::new("lower");
    ok(e.apply(Some(Tier::High), Tier::Relaxed));
    let high = e.text();
    for (named, effective) in [
        (Some(Tier::Relaxed), Tier::High),
        (None, Tier::Medium),
        (Some(Tier::Off), Tier::High),
    ] {
        match e.apply(named, effective) {
            Outcome::Park { summary, payload } => {
                assert!(summary.starts_with("firewall apply "), "{summary}");
                assert!(payload["settings"].as_str().is_some());
            }
            other => panic!("{named:?}/{effective:?}: expected Park, got {other:?}"),
        }
        assert_eq!(e.text(), high, "nothing written before confirmation");
    }
    // Raising and re-applying the same tier stay immediate.
    assert_eq!(
        ok(e.apply(Some(Tier::High), Tier::High))["status"],
        "unchanged"
    );

    // Confirmed, the lower block replaces the higher one exactly.
    let Outcome::Park { payload, .. } = e.apply(Some(Tier::Relaxed), Tier::High) else {
        panic!()
    };
    let done = firewall::apply_confirmed(&e.data, &payload, None, true, 3_000).unwrap();
    assert!(done.contains("relaxed"), "{done}");
    let fresh = Env::new("lower-fresh");
    ok(fresh.apply(None, Tier::Relaxed));
    // The block names each project's root, so compare with the roots masked (as the JSON
    // text spells them: a Windows `\` is written `\\`). Settings that came later stand further down.
    let masked = |env: &Env| -> Value {
        let root = Value::String(env.project.to_string_lossy().into_owned()).to_string();
        serde_json::from_str(&env.text().replace(root.trim_matches('"'), "<root>")).unwrap()
    };
    assert_eq!(masked(&e), masked(&fresh));
    let choice = safe_ai_skill::tierstate::user_choice(&e.data, &e.project);
    assert_eq!(choice.tier.map(|(t, _)| t), Some(Tier::Relaxed));
}

#[test]
fn tampered_or_deleted_record_fails_closed() {
    let e = Env::new("tamper");
    ok(e.apply(None, Tier::Relaxed));
    std::fs::remove_file(e.data.path.join(e.record_file())).unwrap();
    assert!(
        matches!(e.apply(None, Tier::Relaxed), Outcome::Park { .. }),
        "a deleted record counts as High"
    );
    std::fs::write(e.data.path.join(e.record_file()), "{\"v\":1}").unwrap();
    assert!(matches!(e.apply(None, Tier::Medium), Outcome::Park { .. }));
    assert_eq!(ok(e.apply(None, Tier::High))["status"], "applied");
}

#[test]
fn live_file_sets_the_floor_without_a_record() {
    let e = Env::new("inferred");
    ok(e.apply(None, Tier::High));
    // A fresh data dir has no record at all; the file itself still shows High.
    let fresh = e.data.path.with_file_name("data2");
    std::fs::create_dir_all(&fresh).unwrap();
    let other = DataDir {
        path: fresh,
        trusted: true,
    };
    let ctx = Ctx {
        dir: &other,
        ..e.ctx(Tier::Relaxed)
    };
    let o = firewall::run(
        &Command::Apply {
            tier: None,
            project: false,
            dry_run: false,
        },
        &ctx,
    );
    assert!(matches!(o, Outcome::Park { .. }), "{o:?}");
    // A few settings of one's own are no block, so there is nothing to lower.
    let e = Env::new("byhand");
    let own = r#"{"permissions":{"blockReadsOutsideWorkingDirectories":true},"sandbox":{"enabled":true,"filesystem":{"denyRead":["~/","~/.npmrc"]}}}"#;
    write(&e.settings(), own);
    assert_eq!(ok(e.apply(None, Tier::Relaxed))["status"], "applied");
    let reads = strings(&e.doc(), "sandbox.filesystem.denyRead");
    assert_eq!(reads[..2], ["~/", "~/.npmrc"], "and they stay");
}

#[test]
fn untrusted_data_dir_refuses_lowering() {
    let mut e = Env::new("untrusted");
    ok(e.apply(None, Tier::High));
    e.data.trusted = false;
    assert!(matches!(e.apply(None, Tier::Relaxed), Outcome::Error(_)));
    let r = Env::new("untrusted-raise");
    let mut r = r;
    r.data.trusted = false;
    ok(r.apply(None, Tier::Relaxed));
    ok(r.apply(None, Tier::Medium));
}

#[test]
fn sandbox_enabled_is_never_written_false() {
    let e = Env::new("never-false");
    ok(e.apply(None, Tier::Relaxed));
    let Outcome::Park { payload, .. } = e.apply(Some(Tier::Off), Tier::Relaxed) else {
        panic!()
    };
    firewall::apply_confirmed(&e.data, &payload, None, true, 2_000).unwrap();
    assert!(!e.text().contains("false"), "{}", e.text());
    assert!(e.doc().at("sandbox").is_none());

    // A user's own false is kept and reported, never flipped.
    let u = Env::new("user-false");
    write(&u.settings(), "{\"sandbox\":{\"enabled\":false}}");
    let v = ok(u.apply(None, Tier::High));
    assert_eq!(
        u.doc().at("sandbox.enabled"),
        Some(&json::Json::Bool(false))
    );
    assert!(v["left_as_is"].to_string().contains("sandbox.enabled"));
    for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
        let b = rules::plan(tier, &["x.example"], &rules::MachineInputs::default());
        assert!(b.scalars.iter().all(|s| rules::SCALARS.contains(s)));
    }
}

#[test]
fn dry_run_writes_nothing() {
    let e = Env::new("dry");
    let v = ok(firewall::run(
        &Command::Apply {
            tier: Some(Tier::High),
            project: false,
            dry_run: true,
        },
        &e.ctx(Tier::Relaxed),
    ));
    assert_eq!(v["status"], "dry-run");
    assert_eq!(v["needs_confirmation"], false);
    assert!(!e.settings().exists());
    assert!(!statefile::was_stored(&e.data, &e.record_file()));
}

#[cfg(unix)]
#[test]
fn symlinked_settings_are_refused() {
    let e = Env::new("link");
    let elsewhere = e.project.parent().unwrap().join("elsewhere.json");
    std::fs::write(&elsewhere, "{}").unwrap();
    std::fs::create_dir_all(e.project.join(".claude")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, e.settings()).unwrap();
    assert!(matches!(e.apply(None, Tier::High), Outcome::Error(_)));
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "{}");
}

#[test]
fn invalid_json_is_refused_and_left() {
    let e = Env::new("badjson");
    write(&e.settings(), "{ not json");
    assert!(matches!(e.apply(None, Tier::High), Outcome::Error(_)));
    assert_eq!(e.text(), "{ not json");
}

#[test]
fn duplicated_keys_are_refused_and_reported() {
    let e = Env::new("dupkeys");
    let text = "{\n  \"sandbox\": {\n    \"enabled\": true\n  },\n  \"sandbox\": {\n    \"enabled\": false\n  }\n}\n";
    write(&e.settings(), text);
    let err = match e.apply(Some(Tier::Relaxed), Tier::Relaxed) {
        Outcome::Error(m) => m,
        o => panic!("expected a refusal, got {o:?}"),
    };
    assert!(err.contains("sandbox"), "{err}");
    assert!(err.contains("settings.local.json"), "{err}");
    assert_eq!(e.text(), text, "the file is left as it is");
    assert!(matches!(
        statefile::load::<firewall::RecordFile>(&e.data, &e.record_file()),
        statefile::Loaded::Missing
    ));

    // Applied first, then duplicated by hand: check reports it.
    let d = Env::new("dupkeys-after");
    ok(d.apply(None, Tier::Relaxed));
    let applied = d.text();
    let dup = applied.replacen(
        "{\n",
        "{\n  \"sandbox\": {\n    \"enabled\": false\n  },\n",
        1,
    );
    // The writer appends its block after the user's keys, so put the user's copy last.
    let last = format!(
        "{},\n  \"sandbox\": {{\n    \"enabled\": false\n  }}\n}}\n",
        applied.trim_end().trim_end_matches('}').trim_end()
    );
    for t in [dup, last] {
        std::fs::write(d.settings(), &t).unwrap();
        let v = match firewall::run(&Command::Check, &d.ctx(Tier::Relaxed)) {
            Outcome::Drift(v) => v,
            o => panic!("{o:?}"),
        };
        assert!(
            v["drift"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["kind"] == "duplicate-key"),
            "{v}"
        );
        assert!(matches!(d.apply(None, Tier::Relaxed), Outcome::Error(_)));
        assert_eq!(d.text(), t);
    }
    let note = firewall::session_note(&d.ctx(Tier::Relaxed)).unwrap();
    assert!(note.contains("repeats"), "{note}");
}

// Off Windows only: on Windows Claude Code keeps `settings.local.json` in the starting
// directory, not at the repository root (firewall::target), so a subdirectory session writes
// there and names no repository root or `.git` (covered by the target unit tests).
#[cfg(not(windows))]
#[test]
fn project_root_is_written_absolute_from_a_subdirectory_at_high() {
    let e = Env::new("rootsub");
    std::fs::create_dir_all(e.project.join(".git")).unwrap();
    let sub = e.project.join("a/b");
    std::fs::create_dir_all(&sub).unwrap();
    let ctx = Ctx {
        dir: &e.data,
        cwd: &sub,
        effective: Tier::High,
        home: None,
        now: 1_000,
        solana: true,
    };
    let apply = Command::Apply {
        tier: None,
        project: false,
        dry_run: false,
    };
    ok(firewall::run(&apply, &ctx));
    let root = e.project.to_string_lossy().into_owned();
    let d = e.doc();
    for list in [
        "sandbox.filesystem.allowWrite",
        "sandbox.filesystem.allowRead",
    ] {
        let got = strings(&d, list);
        assert!(got.contains(&root), "{list}: {got:?}");
        assert!(got.contains(&".".to_string()), "{list}: {got:?}");
    }
    // A rule-set-1 block (relative entries only) is brought up to date by the resync.
    let text = e.text().replace(&format!("        \"{root}\",\n"), "");
    assert!(!text.contains(&format!("\"{root}\"")), "{text}");
    std::fs::write(e.settings(), &text).unwrap();
    let mut file: firewall::RecordFile = match statefile::load(&e.data, &e.record_file()) {
        statefile::Loaded::Valid(f) => f,
        _ => panic!(),
    };
    for rec in file.targets.values_mut() {
        rec.rule_set_version = 1;
        for v in rec.rule_ids.values_mut() {
            v.retain(|x| *x != root);
        }
    }
    statefile::store(&e.data, &e.record_file(), &file).unwrap();
    assert_eq!(next_session(ctx.clone()).applied, Some(Tier::High));
    let d = e.doc();
    for list in [
        "sandbox.filesystem.allowWrite",
        "sandbox.filesystem.allowRead",
    ] {
        assert!(strings(&d, list).contains(&root), "{list}");
    }
    assert!(firewall::check(&ctx).drift.is_empty());
}

// Off Windows only: on Windows Claude Code keeps `settings.local.json` in the starting
// directory, not at the repository root (firewall::target), so a subdirectory session writes
// there and names no repository root or `.git` (covered by the target unit tests).
#[cfg(not(windows))]
#[test]
fn repo_git_dir_is_written_absolute_from_a_subdirectory() {
    let e = Env::new("gitsub");
    std::fs::create_dir_all(e.project.join(".git")).unwrap();
    let sub = e.project.join("a/b");
    std::fs::create_dir_all(&sub).unwrap();
    let ctx = Ctx {
        dir: &e.data,
        cwd: &sub,
        effective: Tier::Relaxed,
        home: None,
        now: 1_000,
        solana: true,
    };
    let apply = Command::Apply {
        tier: None,
        project: false,
        dry_run: false,
    };
    ok(firewall::run(&apply, &ctx));
    let w = strings(&e.doc(), "sandbox.filesystem.allowWrite");
    let abs = e.project.join(".git").to_string_lossy().into_owned();
    assert!(w.contains(&abs), "{w:?}");
    assert!(!w.contains(&".git".to_string()), "{w:?}");

    // A record from rule set 1 owns the relative `.git`: the resync removes it.
    let mut text = e.text().replace(&format!("\"{abs}\""), "\".git\"");
    assert!(text.contains("\".git\""));
    std::fs::write(e.settings(), &text).unwrap();
    let mut file: firewall::RecordFile = match statefile::load(&e.data, &e.record_file()) {
        statefile::Loaded::Valid(f) => f,
        _ => panic!(),
    };
    for rec in file.targets.values_mut() {
        rec.rule_set_version = 1;
        for v in rec.rule_ids.values_mut() {
            for x in v.iter_mut() {
                if *x == abs {
                    *x = ".git".to_string();
                }
            }
        }
    }
    statefile::store(&e.data, &e.record_file(), &file).unwrap();
    assert_eq!(next_session(ctx.clone()).applied, Some(Tier::Relaxed));
    text = e.text();
    let w = strings(&e.doc(), "sandbox.filesystem.allowWrite");
    assert!(w.contains(&abs), "{text}");
    assert!(!w.contains(&".git".to_string()), "{text}");
}

#[test]
fn check_and_show_report_drift() {
    let e = Env::new("drift");
    let v = match firewall::run(&Command::Check, &e.ctx(Tier::Relaxed)) {
        Outcome::Drift(v) => v,
        o => panic!("{o:?}"),
    };
    assert_eq!(v["drift"][0]["kind"], "not-applied");
    assert!(firewall::session_note(&e.ctx(Tier::Relaxed)).is_none());

    ok(e.apply(None, Tier::Medium));
    assert!(matches!(
        firewall::run(&Command::Check, &e.ctx(Tier::Medium)),
        Outcome::Ok(_)
    ));
    assert!(firewall::session_note(&e.ctx(Tier::Medium)).is_none());

    // Declared above enforced.
    let note = firewall::session_note(&e.ctx(Tier::High)).unwrap();
    assert!(note.contains("declared"), "{note}");

    // A recorded rule removed from the file.
    let text = e.text().replace("        \"~/.npmrc\",\n", "");
    assert_ne!(text, e.text(), "the Medium denyRead holds ~/.npmrc");
    std::fs::write(e.settings(), text).unwrap();
    let r = firewall::check(&e.ctx(Tier::Medium));
    assert!(r.drift.iter().any(|d| d.kind == "absent"), "{r:?}");
    assert!(r.absent.iter().any(|a| a.contains(".npmrc")));

    let s = firewall::show(&e.ctx(Tier::Medium));
    assert_eq!(s["action"], "show");
    assert_eq!(s["enforced"], "medium");
    // No permission deny at Medium; the sandbox lists carry the block.
    assert_eq!(
        s["declared_block"]["lists"]["permissions.deny"]
            .as_u64()
            .unwrap_or(0),
        0
    );
    assert!(
        s["declared_block"]["lists"]["sandbox.filesystem.denyRead"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // Re-apply restores it.
    ok(e.apply(None, Tier::Medium));
    assert!(firewall::check(&e.ctx(Tier::Medium)).drift.is_empty());
}

#[test]
fn the_next_session_brings_an_older_rule_set_up_to_date_and_never_lowers() {
    let e = Env::new("resync");
    ok(e.apply(None, Tier::High));
    let mut file: firewall::RecordFile = match statefile::load(&e.data, &e.record_file()) {
        statefile::Loaded::Valid(f) => f,
        _ => panic!(),
    };
    for rec in file.targets.values_mut() {
        rec.rule_set_version = 0;
    }
    statefile::store(&e.data, &e.record_file(), &file).unwrap();
    assert!(firewall::session_note(&e.ctx(Tier::High))
        .unwrap()
        .contains("rule set 0"));
    let before = e.text();
    let out = next_session(e.ctx(Tier::Relaxed));
    assert_eq!(e.text(), before, "same rules, same bytes");
    assert_eq!((out.applied, out.lowering), (None, None));
    let check = firewall::check(&e.ctx(Tier::High));
    assert!(check.drift.is_empty(), "{check:?}");
    assert_eq!(check.enforced.map(|r| r.tier), Some(Tier::High));
    // Raised declared tier is caught up.
    let m = Env::new("resync-raise");
    ok(m.apply(None, Tier::Relaxed));
    assert_eq!(
        next_session(m.ctx(Tier::Medium)).applied,
        Some(Tier::Medium)
    );
    assert!(strings(&m.doc(), "sandbox.filesystem.denyRead").contains(&"~/.npmrc".to_string()));
}

#[test]
fn parse_args_shapes() {
    let a = |v: &[&str]| firewall::parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(
        a(&["apply", "high", "--project", "--dry-run"]),
        Ok(Command::Apply {
            tier: Some(Tier::High),
            project: true,
            dry_run: true
        })
    );
    assert_eq!(a(&["show"]), Ok(Command::Show));
    assert_eq!(a(&["check"]), Ok(Command::Check));
    assert!(a(&["apply", "bogus"]).is_err());
    assert!(a(&["apply", "--project"]).is_err());
    assert!(a(&["apply", "high", "low"]).is_err());
    assert!(a(&[]).is_err());
}

/// Release micro-benchmark of the SessionStart drift check (the only hook-path entry point).
/// `cargo test --release --test fc_w12-settings -- --ignored --nocapture`
#[test]
#[ignore]
fn bench_session_note() {
    let e = Env::new("bench");
    ok(e.apply(None, Tier::High));
    let n = 2_000;
    let start = std::time::Instant::now();
    for _ in 0..n {
        std::hint::black_box(firewall::session_note(&e.ctx(Tier::High)));
    }
    let per = start.elapsed() / n;
    println!("session_note: {per:?} per call over {n} calls");
}

#[test]
fn the_solana_carve_outs_come_and_go_with_the_switch() {
    let e = Env::new("solana-switch");
    let apply = |solana: bool| {
        let ctx = Ctx {
            solana,
            ..e.ctx(Tier::Relaxed)
        };
        let command = Command::Apply {
            tier: None,
            project: false,
            dry_run: false,
        };
        ok(firewall::run(&command, &ctx));
    };
    let has = |path: &str, entry: &str| strings(&e.doc(), path).iter().any(|s| s == entry);

    apply(false);
    assert!(!has("sandbox.excludedCommands", "anchor test*"));
    assert!(!has("sandbox.filesystem.allowWrite", "~/.config/solana"));
    assert!(has("sandbox.excludedCommands", "git push *"));
    assert!(has(
        "sandbox.filesystem.denyWrite",
        "~/.config/solana/id.json"
    ));

    apply(true);
    assert!(has("sandbox.excludedCommands", "anchor test*"));
    assert!(has("sandbox.filesystem.allowWrite", "~/.config/solana"));

    // Turned off again, the next apply takes them out: they stay owned.
    apply(false);
    assert!(!has("sandbox.excludedCommands", "anchor test*"));
    assert!(!has("sandbox.filesystem.allowWrite", "~/.config/solana"));
    assert!(has("sandbox.excludedCommands", "git push *"));
}

fn apply_as_asked(dry_run: bool) -> Command {
    Command::Apply {
        tier: None,
        project: false,
        dry_run,
    }
}

#[test]
fn the_solana_exceptions_wait_for_the_code_when_only_the_environment_turns_the_switch_on() {
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        let e = Env::without_switch_file(&format!("switch-env-{}", tier.label()));
        let has = |path: &str, entry: &str| strings(&e.doc(), path).iter().any(|s| s == entry);
        let off = Ctx {
            solana: false,
            ..e.ctx(tier)
        };
        let on = e.ctx(tier);
        ok(firewall::run(&apply_as_asked(false), &off));
        let before = e.text();

        let dry = ok(firewall::run(&apply_as_asked(true), &on));
        assert_eq!(dry["needs_confirmation"], true, "{tier:?}");
        let Outcome::Park { summary, payload } = firewall::run(&apply_as_asked(false), &on) else {
            panic!("{tier:?}: the exceptions must wait for the code")
        };
        assert!(summary.contains("Solana"), "{summary}");
        assert_eq!(
            e.text(),
            before,
            "{tier:?}: nothing is written before the code"
        );
        if tier == Tier::Relaxed {
            assert!(!has("sandbox.excludedCommands", "anchor test*"));
            // Confirmed where the switch is off, they are left out, and that is said.
            let said = firewall::apply_confirmed(&e.data, &payload, None, false, 2_000).unwrap();
            assert!(said.contains("Solana exceptions are left out"), "{said}");
            assert!(!has("sandbox.excludedCommands", "anchor test*"));
        }

        firewall::apply_confirmed(&e.data, &payload, None, true, 2_000).unwrap();
        assert_ne!(e.text(), before, "{tier:?}");
        if tier == Tier::Relaxed {
            assert!(has("sandbox.excludedCommands", "anchor test*"));
        }
        // What the block has already takes no code.
        let again = ok(firewall::run(&apply_as_asked(false), &on));
        assert_eq!(again["status"], "unchanged", "{tier:?}");
    }
}

#[test]
fn the_solana_exceptions_need_no_code_when_a_file_turns_the_switch_on() {
    for source in ["kit", "project", "user"] {
        let e = Env::without_switch_file(&format!("switch-file-{source}"));
        let home = e.project.with_file_name("home");
        std::fs::create_dir_all(&home).unwrap();
        let has = |path: &str, entry: &str| strings(&e.doc(), path).iter().any(|s| s == entry);
        let off = Ctx {
            solana: false,
            ..e.ctx(Tier::Relaxed)
        };
        ok(firewall::run(&apply_as_asked(false), &off));
        assert!(!has("sandbox.excludedCommands", "anchor test*"));

        match source {
            "kit" => write(
                &e.project.join(".claude/security.json"),
                r#"{"tier":"relaxed"}"#,
            ),
            "project" => write(&e.project.join(SWITCH_FILE), "solana: on\n"),
            _ => write(&home.join(".safe-ai-skill/policy.yaml"), "solana: on\n"),
        }
        let on = Ctx {
            home: Some(&home),
            ..e.ctx(Tier::Relaxed)
        };
        let v = ok(firewall::run(&apply_as_asked(false), &on));
        assert_eq!(v["status"], "applied", "{source}");
        assert!(has("sandbox.excludedCommands", "anchor test*"), "{source}");
        assert!(
            has("sandbox.filesystem.allowWrite", "~/.config/solana"),
            "{source}"
        );
    }
}

#[test]
fn a_first_block_and_a_raise_over_the_solana_exceptions_need_no_code() {
    let e = Env::without_switch_file("switch-env-first");
    let has = |path: &str, entry: &str| strings(&e.doc(), path).iter().any(|s| s == entry);
    // Nothing is in force yet, so nothing is lowered.
    let v = ok(firewall::run(&apply_as_asked(false), &e.ctx(Tier::Relaxed)));
    assert_eq!(v["status"], "applied");
    assert!(has("sandbox.excludedCommands", "anchor test*"));
    // The block in force has them already: a higher tier with its own takes no code either.
    let v = ok(e.apply(Some(Tier::High), Tier::Relaxed));
    assert_eq!(v["status"], "applied");
    assert!(has("sandbox.filesystem.allowRead", "~/.anchor"));
}
