//! A scan its time budget cut: reported, finished later, and denied only from Medium; the
//! SessionStart notice says "blocked" exactly when the gates deny.

use super::*;
use crate::gate::Verdict;
use std::fs;
use std::time::{Duration, Instant};

fn tempdir(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!(
        "safe-ai-skill-budget-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    base.canonicalize().unwrap()
}

fn no_user_skills() -> PathBuf {
    std::env::temp_dir().join("safe-ai-skill-budget-no-user-skills")
}

fn policy(tier: Tier) -> crate::policy::Policy {
    let mut p = crate::policy::Policy::default();
    p.supply_chain.verify_skills_dirs = vec![".claude/skills".into()];
    p.runtime.tier = tier;
    p
}

/// A project with `.claude/skills/calm` and a trusted data dir.
fn fresh(tag: &str) -> (DataDir, PathBuf, PathBuf) {
    let project = tempdir(tag);
    let d = DataDir {
        path: tempdir(&format!("{tag}-data")),
        trusted: true,
    };
    let calm = project.join(".claude/skills/calm");
    fs::create_dir_all(&calm).unwrap();
    fs::write(calm.join("SKILL.md"), "---\nname: calm\n---\n# calm\n").unwrap();
    fs::write(calm.join("run.sh"), "echo a\n").unwrap();
    (d, project, calm)
}

/// The real scanner, plus an unreviewed HIGH finding in a pack holding a `HIGH` marker and a
/// combination rule in one holding `COMBO`.
fn scan(path: &Path, deadline: Option<Instant>) -> grading::PackReport {
    let mut report = grading::scan_pack_until(path, deadline);
    if path.join("HIGH").exists() {
        report.findings.push(grading::Finding {
            rule: "curl_pipe_sh",
            sev: grading::Severity::High,
            path: PathBuf::from("run.sh"),
            line: Some(1),
            ctx: grading::Ctx::Code,
        });
    }
    if path.join("COMBO").exists() {
        report.combos.push(grading::ComboHit {
            rule: "bang_network_secret",
            path: PathBuf::from("SKILL.md"),
            line: Some(1),
            parts: vec!["bang", "network"],
        });
    }
    report
}

fn sweep_at(d: &DataDir, project: &Path, tier: Tier, budget: Duration) -> SessionResult {
    sweep_within(d, project, &no_user_skills(), &policy(tier), scan, budget)
}

fn skill_at(d: &DataDir, project: &Path, name: &str, tier: Tier, budget: Duration) -> Verdict {
    enforce::skill_verdict_in(
        d,
        project,
        &no_user_skills(),
        &policy(tier),
        name,
        scan,
        enforce::Limits {
            budget,
            ..enforce::Limits::default()
        },
    )
}

fn read_input() -> serde_json::Value {
    serde_json::json!({"file_path": ".claude/skills/calm/SKILL.md"})
}

fn grep_input() -> serde_json::Value {
    serde_json::json!({"pattern": "x", "path": ".claude/skills"})
}

const CAT: &str = "cat .claude/skills/calm/SKILL.md";

/// What the Read, Grep and Bash gates do about `calm` at `tier`.
fn paths_at(d: &DataDir, project: &Path, tier: Tier) -> [Verdict; 3] {
    let act = |v: Verdict| tier_action(v, tier);
    [
        act(enforce::read_verdict_at(
            d,
            "Read",
            &read_input(),
            project,
            tier,
        )),
        act(enforce::read_verdict_at(
            d,
            "Grep",
            &grep_input(),
            project,
            tier,
        )),
        act(enforce::bash_verdict_at(d, CAT, project, tier)),
    ]
}

fn open() -> [Verdict; 3] {
    [Verdict::NoOpinion, Verdict::NoOpinion, Verdict::NoOpinion]
}

fn entry(d: &DataDir, dir: &Path) -> state::PackEntry {
    state::load(d).state.packs[&state::key_of(&dir.canonicalize().unwrap())].clone()
}

fn is_deny(v: &Verdict) -> bool {
    matches!(v, Verdict::Deny(_))
}

#[test]
fn a_time_cut_sweep_at_off_and_relaxed_reports_the_pack_and_denies_nothing() {
    for tier in [Tier::Off, Tier::Relaxed] {
        let (d, project, _) = fresh(&format!("cut-{tier:?}"));
        let r = sweep_at(&d, &project, tier, Duration::ZERO);
        let user = &r.system_message;
        assert!(
            user.contains(".claude/skills/calm") && user.contains("not fully scanned"),
            "{tier:?}: {user}"
        );
        assert!(user.contains("(0 blocked"), "{tier:?}: {user}");
        assert!(!user.contains("BLOCK"), "{tier:?}: {user}");
        assert!(
            !r.additional_context.contains("BLOCK skill"),
            "{tier:?}: {}",
            r.additional_context
        );
        assert_eq!(paths_at(&d, &project, tier), open(), "{tier:?}");
        // A caller that does not pass the tier keeps denying as from Medium.
        let tierless = enforce::read_verdict(&d, "Read", &read_input(), &project);
        assert!(is_deny(&tierless), "{tier:?}: {tierless:?}");
        assert!(is_deny(&enforce::bash_verdict(&d, CAT, &project)));
        assert_eq!(
            tier_action(skill_at(&d, &project, "calm", tier, Duration::ZERO), tier),
            Verdict::NoOpinion,
            "{tier:?}"
        );
    }
}

/// The permission gate judges a call again, and has to say the same as the gates before it.
#[test]
fn the_permission_gate_denies_a_time_cut_pack_only_from_medium() {
    use crate::gates::permreq::{classify, Class};
    for tier in [Tier::Off, Tier::Relaxed, Tier::Medium, Tier::High] {
        let (d, project, _) = fresh(&format!("cut-permission-{tier:?}"));
        sweep_at(&d, &project, tier, Duration::ZERO);
        let cat = serde_json::json!({ "command": CAT });
        for (tool, input) in [
            ("Read", read_input()),
            ("Grep", grep_input()),
            ("Bash", cat),
        ] {
            let class = classify(tool, Some(&input), &project, &policy(tier), &d);
            let denied = matches!(class, Class::HardGuard { denied: true, .. });
            assert_eq!(denied, tier >= Tier::Medium, "{tier:?} {tool}: {class:?}");
            if !denied {
                assert_eq!(class, Class::Ordinary, "{tier:?} {tool}");
            }
        }
    }
}

#[test]
fn from_medium_a_time_cut_sweep_denies_and_the_notice_says_blocked() {
    for tier in [Tier::Medium, Tier::High] {
        let (d, project, _) = fresh(&format!("cut-{tier:?}"));
        let r = sweep_at(&d, &project, tier, Duration::ZERO);
        assert!(r.system_message.contains("(1 blocked"), "{tier:?}: {r:?}");
        assert!(
            r.system_message.contains("BLOCK skill .claude/skills/calm"),
            "{tier:?}: {}",
            r.system_message
        );
        assert!(
            r.additional_context.contains("BLOCK skill `calm`"),
            "{tier:?}: {}",
            r.additional_context
        );
        for v in paths_at(&d, &project, tier) {
            assert!(is_deny(&v), "{tier:?}: {v:?}");
        }
    }
}

#[test]
fn a_deferred_scan_finishes_on_the_next_use_or_the_next_session() {
    let (d, project, calm) = fresh("finish");
    let other = project.join(".claude/skills/other");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("SKILL.md"), "# other\n").unwrap();
    sweep_at(&d, &project, Tier::Relaxed, Duration::ZERO);
    // The Skill gate scans the pack it is asked for, within its own budget.
    assert_eq!(
        skill_at(&d, &project, "calm", Tier::Relaxed, Duration::from_secs(5)),
        Verdict::NoOpinion
    );
    let e = entry(&d, &calm);
    assert_eq!(e.state, state::PackStatus::Clean, "{e:?}");
    assert!(!e.last_scanned_hash.is_empty());
    // The next session start scans the rest.
    let r = sweep_at(&d, &project, Tier::Relaxed, Duration::from_secs(20));
    assert!(!r.system_message.contains("not fully scanned"), "{r:?}");
    assert_eq!(entry(&d, &other).state, state::PackStatus::Clean);
}

#[test]
fn a_skill_gate_time_cut_gives_no_opinion_at_relaxed_and_denies_from_medium() {
    let (d, project, _) = fresh("gate-cut");
    sweep_at(&d, &project, Tier::Relaxed, Duration::from_secs(20));
    for (tier, deny) in [
        (Tier::Off, false),
        (Tier::Relaxed, false),
        (Tier::Medium, true),
        (Tier::High, true),
    ] {
        let v = tier_action(skill_at(&d, &project, "calm", tier, Duration::ZERO), tier);
        assert_eq!(is_deny(&v), deny, "{tier:?}: {v:?}");
    }
}

#[test]
fn a_pack_past_the_name_walk_cap_still_denies_at_relaxed_and_says_blocked() {
    let (d, project, _) = fresh("size-cap");
    let many = project.join(".claude/skills/many");
    for i in 0..60 {
        let s = many.join(format!("s{i}"));
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join("SKILL.md"), format!("---\nname: n{i}\n---\n")).unwrap();
    }
    state::NAME_CAP.with(|c| c.set(20));
    let r = sweep_at(&d, &project, Tier::Relaxed, Duration::from_secs(20));
    state::NAME_CAP.with(|c| c.set(state::MAX_NAME_WALK_ENTRIES));
    assert!(
        r.system_message.contains("BLOCK skill .claude/skills/many")
            && r.system_message.contains("(1 blocked")
            && r.system_message.contains("too many entries"),
        "{}",
        r.system_message
    );
    let read = tier_action(
        enforce::read_verdict_at(
            &d,
            "Read",
            &serde_json::json!({"file_path": ".claude/skills/many/s1/SKILL.md"}),
            &project,
            Tier::Relaxed,
        ),
        Tier::Relaxed,
    );
    assert!(is_deny(&read), "{read:?}");
    // The Skill gate's own walk past its cap denies at Relaxed too.
    let gate = enforce::skill_verdict_in(
        &d,
        &project,
        &no_user_skills(),
        &policy(Tier::Relaxed),
        "many",
        scan,
        enforce::Limits {
            name_cap: 20,
            ..enforce::Limits::default()
        },
    );
    assert!(
        is_deny(&tier_action(gate.clone(), Tier::Relaxed)),
        "{gate:?}"
    );
}

#[test]
fn at_relaxed_a_time_cut_never_clears_a_blocked_pack() {
    let (d, project, calm) = fresh("blocked-cut");
    fs::write(calm.join("COMBO"), "").unwrap();
    sweep_at(&d, &project, Tier::Relaxed, Duration::from_secs(20));
    assert_eq!(entry(&d, &calm).state, state::PackStatus::Blocked);
    for v in paths_at(&d, &project, Tier::Relaxed) {
        assert!(is_deny(&v), "{v:?}");
    }
    // The gate's check of the pack is cut at once: its stored record still denies.
    let v = skill_at(&d, &project, "calm", Tier::Relaxed, Duration::ZERO);
    assert!(is_deny(&tier_action(v.clone(), Tier::Relaxed)), "{v:?}");
    // A changed pack the gate cannot check in time is judged by its record too.
    fs::write(calm.join("run.sh"), "echo b\n").unwrap();
    let v = skill_at(&d, &project, "calm", Tier::Relaxed, Duration::ZERO);
    assert!(is_deny(&tier_action(v.clone(), Tier::Relaxed)), "{v:?}");
    // A time cut in the next sweep keeps it blocked.
    let r = sweep_at(&d, &project, Tier::Relaxed, Duration::ZERO);
    assert!(
        r.system_message.contains("BLOCK skill .claude/skills/calm"),
        "{}",
        r.system_message
    );
    for v in paths_at(&d, &project, Tier::Relaxed) {
        assert!(is_deny(&v), "{v:?}");
    }
}

/// A scan cut before it found anything.
fn cut(_path: &Path, _deadline: Option<Instant>) -> grading::PackReport {
    grading::PackReport {
        findings: vec![grading::Finding {
            rule: SCAN_BUDGET_RULE,
            sev: grading::Severity::High,
            path: PathBuf::new(),
            line: None,
            ctx: grading::Ctx::Meta,
        }],
        ..grading::PackReport::default()
    }
}

#[test]
fn at_off_and_relaxed_a_changed_pack_waits_for_its_scan_too() {
    const LONG: Duration = Duration::from_secs(20);
    for tier in [Tier::Off, Tier::Relaxed] {
        let (d, project, calm) = fresh(&format!("changed-{tier:?}"));
        sweep_at(&d, &project, tier, LONG);
        let pinned = entry(&d, &calm).tree_hash;
        fs::write(calm.join("run.sh"), "echo b\n").unwrap();
        let r = sweep_within(&d, &project, &no_user_skills(), &policy(tier), cut, LONG);
        let user = &r.system_message;
        assert!(r.blocked.is_empty(), "{tier:?}: {user}");
        assert!(
            user.contains("not fully scanned") && !user.contains("BLOCK"),
            "{tier:?}: {user}"
        );
        let e = entry(&d, &calm);
        assert_eq!(
            (e.state, &e.tree_hash),
            (PackStatus::Unreviewed, &pinned),
            "{tier:?}: nothing is pinned unscanned"
        );
        assert_eq!(paths_at(&d, &project, tier), open(), "{tier:?}");
        for v in paths_at(&d, &project, Tier::Medium) {
            assert!(is_deny(&v), "{tier:?}: {v:?}");
        }
        // Its next use finishes the scan and pins it.
        let v = skill_at(&d, &project, "calm", tier, LONG);
        assert_eq!(tier_action(v, tier), Verdict::NoOpinion, "{tier:?}");
        let e = entry(&d, &calm);
        assert_eq!(e.state, PackStatus::Clean, "{tier:?}");
        assert_ne!(e.tree_hash, pinned, "{tier:?}");
    }
}

#[test]
fn a_changed_pack_whose_scan_was_cut_keeps_every_other_block() {
    const LONG: Duration = Duration::from_secs(20);
    let cut_sweep = |d: &DataDir, project: &Path, p: &crate::policy::Policy| {
        sweep_within(d, project, &no_user_skills(), p, cut, LONG).blocked
    };
    let blocked = vec![".claude/skills/calm".to_string()];
    // A combination rule blocked it before.
    let (d, project, calm) = fresh("changed-combo");
    fs::write(calm.join("COMBO"), "").unwrap();
    sweep_at(&d, &project, Tier::Relaxed, LONG);
    fs::write(calm.join("run.sh"), "echo b\n").unwrap();
    assert_eq!(cut_sweep(&d, &project, &policy(Tier::Relaxed)), blocked);
    for v in paths_at(&d, &project, Tier::Relaxed) {
        assert!(is_deny(&v), "{v:?}");
    }
    // The project's packs.lock pins other content.
    let (d, project, calm) = fresh("changed-lock");
    sweep_at(&d, &project, Tier::Relaxed, LONG);
    fs::create_dir_all(project.join(".safe-ai-skill")).unwrap();
    let lock = serde_json::json!({"packs": [
        {"path": ".claude/skills/calm", "tree_hash": state::tree_hash(&calm)},
    ]});
    fs::write(project.join(state::PACKS_LOCK), lock.to_string()).unwrap();
    fs::write(calm.join("run.sh"), "echo b\n").unwrap();
    assert_eq!(cut_sweep(&d, &project, &policy(Tier::Relaxed)), blocked);
    assert_eq!(entry(&d, &calm).reason, Some(Reason::LockMismatch));
    // The project keeps drift blocking, or the tier does.
    for (tag, tier, drift) in [
        ("policy", Tier::Relaxed, "block"),
        ("medium", Tier::Medium, "repin"),
    ] {
        let (d, project, calm) = fresh(&format!("changed-{tag}"));
        sweep_at(&d, &project, tier, LONG);
        fs::write(calm.join("run.sh"), "echo b\n").unwrap();
        let mut p = policy(tier);
        p.supply_chain.drift = drift.into();
        assert_eq!(cut_sweep(&d, &project, &p), blocked, "{tag}");
        assert_eq!(entry(&d, &calm).reason, Some(Reason::Drift), "{tag}");
    }
}

#[test]
fn the_skill_gate_gives_the_pack_it_checks_its_whole_time() {
    static LEFT: std::sync::Mutex<Vec<Duration>> = std::sync::Mutex::new(Vec::new());
    fn timed(path: &Path, deadline: Option<Instant>) -> grading::PackReport {
        let left = deadline.unwrap().saturating_duration_since(Instant::now());
        LEFT.lock().unwrap().push(left);
        scan(path, deadline)
    }
    let long = rules::PACK_BUDGET * 10;
    let (d, project, calm) = fresh("whole-time");
    let p = policy(Tier::Relaxed);
    // In a sweep one pack leaves time for the others.
    sweep_within(&d, &project, &no_user_skills(), &p, timed, long);
    assert!(LEFT.lock().unwrap().pop().unwrap() <= rules::PACK_BUDGET);
    fs::write(calm.join("run.sh"), "echo b\n").unwrap();
    let limits = enforce::Limits {
        budget: long,
        ..enforce::Limits::default()
    };
    let user = no_user_skills();
    enforce::skill_verdict_in(&d, &project, &user, &p, "calm", timed, limits);
    assert!(LEFT.lock().unwrap().pop().unwrap() > rules::PACK_BUDGET);
}

#[test]
fn a_time_cut_is_judged_by_the_tier_of_the_call_not_of_the_sweep() {
    // Cut by a Relaxed session's sweep: a Medium session's gates still deny it.
    let (d, project, _) = fresh("cross-relaxed");
    sweep_at(&d, &project, Tier::Relaxed, Duration::ZERO);
    for v in paths_at(&d, &project, Tier::Medium) {
        assert!(is_deny(&v), "{v:?}");
    }
    let v = skill_at(&d, &project, "calm", Tier::Medium, Duration::ZERO);
    assert!(is_deny(&tier_action(v.clone(), Tier::Medium)), "{v:?}");
    // Cut by a Medium session's sweep: a Relaxed session's gates wait for the scan.
    let (d, project, _) = fresh("cross-medium");
    sweep_at(&d, &project, Tier::Medium, Duration::ZERO);
    assert_eq!(paths_at(&d, &project, Tier::Relaxed), open());
    let v = skill_at(&d, &project, "calm", Tier::Relaxed, Duration::ZERO);
    assert_eq!(tier_action(v, Tier::Relaxed), Verdict::NoOpinion);
}

#[test]
fn at_high_a_pack_with_an_unreviewed_high_finding_is_reported_blocked() {
    let (d, project, calm) = fresh("high-label");
    fs::write(calm.join("HIGH"), "").unwrap();
    let r = sweep_at(&d, &project, Tier::High, Duration::from_secs(20));
    assert!(
        r.system_message.contains("BLOCK skill .claude/skills/calm")
            && r.system_message.contains("(1 blocked"),
        "{}",
        r.system_message
    );
    let (d, project, calm) = fresh("high-label-relaxed");
    fs::write(calm.join("HIGH"), "").unwrap();
    let r = sweep_at(&d, &project, Tier::Relaxed, Duration::from_secs(20));
    assert!(
        r.system_message.contains("WARN skill .claude/skills/calm")
            && r.system_message.contains("(0 blocked"),
        "{}",
        r.system_message
    );
}
