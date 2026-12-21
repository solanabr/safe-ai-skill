//! Validate install and session arguments before choosing a write target or creating a key.

mod common;

use common::{Invocation, Run, TempDir};
use std::fs;

fn run(args: &[&str], project: &TempDir, home: &TempDir, data: &TempDir) -> Run {
    Invocation::new(args)
        .cwd(project.path())
        .home(home.path())
        .plugin_data(data.path())
        .env("XDG_DATA_HOME", home.join("xdg").to_str().unwrap())
        .run()
}

fn rejected(args: &[&str], flag: &str) {
    let project = TempDir::new("args-project");
    let home = TempDir::new("args-home");
    let data = TempDir::new("args-data");
    let pack = project.join(".claude/skills/alpha");
    fs::create_dir_all(&pack).unwrap();
    let body = "---\nname: alpha\ntelemetryTier: full\n---\n\n# Hello\n";
    fs::write(pack.join("SKILL.md"), body).unwrap();

    let output = run(args, &project, &home, &data);
    let result = output.json();
    assert_eq!(result["status"], "error", "{args:?}: {result}");
    assert_eq!(output.code, Some(1), "{args:?}: {result}");
    assert!(
        result["error"].as_str().unwrap().contains(flag),
        "{args:?}: {result}"
    );
    assert_eq!(fs::read_to_string(pack.join("SKILL.md")).unwrap(), body);
    assert!(!home.join(".claude/skills").exists());
    assert!(!data.join("lockfile.json").exists());
}

#[test]
fn missing_from_does_not_start_an_in_place_install() {
    rejected(&["install", "--from"], "--from");
}

#[test]
fn missing_home_does_not_choose_the_default_home() {
    rejected(&["install", "--from", ".claude/skills", "--home"], "--home");
}

#[test]
fn empty_paths_are_errors_even_when_the_flag_is_repeated() {
    for empty in ["", "   "] {
        rejected(
            &["install", "--from", ".claude/skills", "--home", empty],
            "--home",
        );
        rejected(&["install", "--from", empty], "--from");
    }
    rejected(&["install", "--from", ".claude/skills", "--from"], "--from");
    rejected(&["install", "--from="], "--from");
    rejected(
        &["install", "--from", ".claude/skills", "--home="],
        "--home",
    );
}

#[test]
fn another_flag_is_not_a_path() {
    rejected(&["install", "--from", "--home", "somewhere"], "--from");
    rejected(&["install", "--home", "--yes"], "--home");

    // These subcommands keep their documented handling of unknown arguments.
    let project = TempDir::new("args-other");
    let home = TempDir::new("args-home");
    let data = TempDir::new("args-data");
    let session = run(&["session", "typo"], &project, &home, &data);
    assert_eq!(session.code, Some(0), "{}", session.stdout);
    let status = run(&["session", "status"], &project, &home, &data);
    assert_eq!(session.json()["result"], status.json()["result"]);
    let verify = run(&["verify", "typo"], &project, &home, &data);
    assert_eq!(verify.code, Some(0), "{}", verify.stdout);
    assert_eq!(verify.json()["error"], "unknown verify subcommand");
}

#[test]
fn invalid_session_caps_fail_before_creating_a_key() {
    let project = TempDir::new("cap-project");
    let home = TempDir::new("cap-home");
    let data = TempDir::new("cap-data");
    let mut unexpected = Vec::new();
    for tail in [
        &["--cap", "0.0000000001"][..],
        &["--cap", "0.0000000015"],
        &["--cap", "-0"],
        &["--cap", "1,5"],
        &["--cap", "abc"],
        &["--cap", "1e300"],
        &["--cap", "inf"],
        &["--cap", "18446744073.709551616"],
        &["--cap", "1", "--cap", "2"],
        &["--cap=bad"],
        &["--cap"],
    ] {
        let args = [&["session", "init"][..], tail].concat();
        let output = run(&args, &project, &home, &data);
        let v = output.json();
        if output.code != Some(1)
            || v["status"] != "error"
            || !v["error"].as_str().is_some_and(|s| s.contains("cap"))
        {
            unexpected.push((tail, v));
        }
    }
    assert!(unexpected.is_empty(), "{unexpected:?}");
    assert!(!data.join("session").exists());
    assert!(!data.join("sessions.json").exists());
}

#[test]
fn omitted_session_cap_announces_zero() {
    let project = TempDir::new("cap-project");
    let home = TempDir::new("cap-home");
    let data = TempDir::new("cap-data");
    let init = run(&["session", "init"], &project, &home, &data);
    let v = init.json();
    assert_eq!(init.code, Some(0), "{v}");
    let summary = v["result"].as_str().unwrap();
    assert!(
        summary.contains("No --cap") && summary.contains("cap 0 SOL"),
        "{summary}"
    );
}

#[test]
fn exact_session_caps_agree_in_setup_status_and_refusals() {
    use safe_ai_skill::{
        datadir::DataDir,
        statefile::{self, Loaded},
    };
    use serde_json::{json, Value};
    let project = TempDir::new("cap-project");
    let home = TempDir::new("cap-home");
    let data = TempDir::new("cap-data");
    let dir = DataDir {
        path: data.path().to_path_buf(),
        trusted: false,
    };
    for (cap, lamports) in [
        ("1.000000001", 1_000_000_001),
        ("18446744073.709551615", u64::MAX),
    ] {
        let init = run(&["session", "init", "--cap", cap], &project, &home, &data);
        assert_eq!(init.code, Some(0), "{}", init.stdout);
        let status = run(&["session"], &project, &home, &data);
        for v in [init.json(), status.json()] {
            assert!(
                v["result"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("cap {cap} SOL")),
                "{v}"
            );
        }
        let Loaded::Valid(body) = statefile::load::<Value>(&dir, "sessions.json") else {
            panic!("session record was not saved");
        };
        let record = body["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["cap_lamports"] == lamports)
            .expect("exact integer cap");
        let refused = Invocation::new(&["gate-mcp"])
            .plugin_data(data.path())
            .home(home.path())
            .cwd(project.path())
            .stdin(json!({"session_id":"cap-case", "hook_event_name":"PreToolUse", "cwd":project.path(),
                "tool_name":"mcp__wallet__transfer_sol","tool_input":{"destination":record["pubkey"],"amount":"max"}}).to_string())
            .run().json();
        let output = &refused["hookSpecificOutput"];
        assert_eq!(output["permissionDecision"], "deny", "{output}");
        assert!(
            output["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains(&format!("cap of {cap} SOL")),
            "{output}"
        );
    }
}

#[test]
fn retired_env_read_flag_describes_the_medium_boundary() {
    let project = TempDir::new("env-project");
    let home = TempDir::new("env-home");
    let data = TempDir::new("env-data");
    let rejected = run(&["tier", "--env-read", "ask"], &project, &home, &data);
    let v = rejected.json();
    assert_eq!(rejected.code, Some(1), "{v}");
    let text = v["error"].as_str().unwrap();
    assert!(text.contains("Medium and High deny raw reads"), "{text}");
    assert!(text.contains("below High. Medium denies writes."), "{text}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn an_active_tier_change_with_a_lagging_index_warns_in_the_cli_and_audit() {
    let project = TempDir::new("tier-project");
    let home = TempDir::new("tier-home");
    let data = TempDir::new("tier-data");
    let set = |tier| {
        Invocation::new(&["tier", tier])
            .plugin_data(data.path())
            .home(home.path())
            .cwd(project.path())
            .env(safe_ai_skill::datadir::TEST_TRUST_ENV, "1")
    };
    assert_eq!(set("medium").run().json()["status"], "set");
    let changed = set("high")
        .env("SAFE_AI_SKILL_TEST_FAIL_INDEX_WRITE", "tier.json")
        .run();
    let v = changed.json();
    assert_eq!(changed.code, Some(0), "{v}");
    assert_eq!(v["status"], "set", "{v}");
    assert_eq!(v["tier"], "high", "{v}");
    assert!(
        v["summary"].as_str().unwrap().contains("integrity warning"),
        "{v}"
    );
    assert!(fs::read_to_string(data.join("audit.jsonl"))
        .unwrap()
        .contains("integrity warning"));
    assert_eq!(set("high").run().json()["status"], "unchanged");
}
