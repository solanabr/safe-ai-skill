//! Scanner state written by several sessions at once: dependency pins two sweeps finish in either
//! order, through the public API, and two `verify session` runs that overlap, through the binary
//! (a `test-hooks` build slows the first one down, pack by pack).

mod common;

use common::TempDir;
use safe_ai_skill::datadir::DataDir;
use safe_ai_skill::statefile::{self, Loaded};
use safe_ai_skill::verify::{deppin, grading, state, SessionResult};
use std::path::{Path, PathBuf};

/// `<project>/.claude/skills/<name>` with a dependency file, by its canonical path.
fn pack(project: &Path, name: &str) -> PathBuf {
    let dir = project.join(".claude").join("skills").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("SKILL.md"),
        format!("---\nname: {name}\n---\n# {name}\n"),
    )
    .unwrap();
    std::fs::write(dir.join("package.json"), format!("{{\"name\":\"{name}\"}}")).unwrap();
    dir.canonicalize().unwrap()
}

fn mcp_json(project: &Path, server: &str) {
    std::fs::write(
        project.join(".mcp.json"),
        format!(
            r#"{{"mcpServers":{{"{server}":{{"command":"npx","args":["-y","{server}@1.0.0"]}}}}}}"#
        ),
    )
    .unwrap();
}

/// The state entry of a pack scanned and pinned at `hash`.
fn entry(hash: &str) -> state::PackEntry {
    state::PackEntry {
        kind: state::PackKind::Skill,
        tree_hash: hash.to_string(),
        head: None,
        first_seen: 1,
        last_scanned_hash: hash.to_string(),
        grade: grading::Grade::Clean,
        state: state::PackStatus::Clean,
        findings: Vec::new(),
        more_findings: 0,
        flagged_rules: Vec::new(),
        reason: None,
        names: Vec::new(),
        names_incomplete: false,
        escaping: Vec::new(),
        approved: false,
        fingerprint: String::new(),
        hashed_sweep: 0,
        quarantined_to: None,
        note: None,
        pinned_head: None,
        repinned: None,
        cut_by_time: false,
    }
}

fn stored_pins(dir: &DataDir) -> deppin::DepPins {
    match statefile::load::<deppin::DepPins>(dir, deppin::DEPS_FILE) {
        Loaded::Valid(pins) => pins,
        other => panic!("deps.json: {other:?}"),
    }
}

/// Two sweeps read `deps.json` before either stores it: whichever finishes last keeps the pins
/// and `.mcp.json` launches the other stored.
#[test]
fn dependency_pins_two_sweeps_finish_in_either_order_are_all_kept() {
    for second_first in [true, false] {
        let data = TempDir::new("scs-pins-data");
        let dir = DataDir {
            path: data.path().to_path_buf(),
            trusted: true,
        };
        let (one, two) = (TempDir::new("scs-pins-one"), TempDir::new("scs-pins-two"));
        let (x, y) = (pack(one.path(), "xx"), pack(two.path(), "yy"));
        mcp_json(one.path(), "alpha");
        mcp_json(two.path(), "beta");
        let mut first = deppin::Pins::load(&dir);
        let mut second = deppin::Pins::load(&dir);
        first.observe(&x, &mut entry("hx"), None);
        second.observe(&y, &mut entry("hy"), None);
        let mut result = SessionResult::default();
        if second_first {
            second.finish(&dir, two.path(), &mut result);
            first.finish(&dir, one.path(), &mut result);
        } else {
            first.finish(&dir, one.path(), &mut result);
            second.finish(&dir, two.path(), &mut result);
        }
        let pins = stored_pins(&dir);
        for pack in [&x, &y] {
            let key = state::key_of(pack);
            assert!(pins.packs.contains_key(&key), "{second_first}: {key}");
        }
        for project in [&one, &two] {
            let mcp = project
                .path()
                .canonicalize()
                .unwrap()
                .join(".mcp.json")
                .to_string_lossy()
                .into_owned();
            assert!(pins.mcp.contains_key(&mcp), "{second_first}: {mcp}");
        }
    }
}

/// Two session starts at once, in two projects sharing the plugin data dir: the slow sweep is
/// seen storing its first pack, the quick one runs to the end while the slow one still has work,
/// and every pack of both is in the state the slow one leaves.
#[cfg(feature = "test-hooks")]
#[test]
fn two_session_starts_at_once_keep_both_projects() {
    use common::Invocation;
    use std::time::{Duration, Instant};

    let data = TempDir::new("scs-e2e-data");
    let home = TempDir::new("scs-e2e-home");
    let (big, small) = (TempDir::new("scs-e2e-big"), TempDir::new("scs-e2e-small"));
    let keys =
        |packs: &[PathBuf]| -> Vec<String> { packs.iter().map(|p| state::key_of(p)).collect() };
    let big_keys = keys(
        &(0..8)
            .map(|n| pack(big.path(), &format!("big{n}")))
            .collect::<Vec<_>>(),
    );
    let small_keys = keys(
        &(0..3)
            .map(|n| pack(small.path(), &format!("small{n}")))
            .collect::<Vec<_>>(),
    );
    let dir = DataDir {
        path: data.path().to_path_buf(),
        trusted: false,
    };
    let stored = || state::load(&dir).state;
    let session = |project: &Path, delay_ms: &str| {
        let payload = serde_json::json!({
            "hook_event_name": "SessionStart",
            "source": "startup",
            "cwd": project.to_str().unwrap(),
        });
        let run = Invocation::new(&["verify", "session"])
            .plugin_data(data.path())
            .home(home.path())
            .env("SAFE_AI_SKILL_TEST_SWEEP_PACK_DELAY_MS", delay_ms)
            .stdin(payload.to_string())
            .run();
        assert_eq!(run.code, Some(0), "{}", run.stderr);
    };
    std::thread::scope(|s| {
        let slow = s.spawn(|| session(big.path(), "1500"));
        let until = Instant::now() + Duration::from_secs(120);
        while !stored().packs.keys().any(|k| big_keys.contains(k)) {
            assert!(Instant::now() < until, "the slow sweep stored nothing");
            std::thread::sleep(Duration::from_millis(20));
        }
        session(small.path(), "0");
        let st = stored();
        assert!(
            big_keys.iter().any(|k| !st.packs.contains_key(k)),
            "the slow sweep was already done"
        );
        slow.join().unwrap();
    });
    let st = stored();
    for key in big_keys.iter().chain(&small_keys) {
        assert!(st.packs.contains_key(key), "{key}");
    }
}
