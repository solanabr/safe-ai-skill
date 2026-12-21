//! An incomplete install command must never fall through to a different write target.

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
