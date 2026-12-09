//! A pattern that matches a key file keeps its deny, and the reason names the files it matches, so
//! the user sees why `git diff -- '*.json'` was refused in a folder that holds `dev-keypair.json`.

mod common;

use common::{BashWorld, Invocation, Tier};

/// The reason of the stricter Bash hook's deny on `command`, at the default tier.
fn reason(w: &BashWorld, command: &str) -> String {
    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "cwd": w.proj.path(),
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    ["gate-bash-secrets", "gate-bash"]
        .iter()
        .map(|gate| {
            Invocation::new(&[gate])
                .home(w.home.path())
                .stdin(input.to_string())
                .run()
                .stdout
        })
        .find(|out| out.contains("\"deny\""))
        .unwrap_or_default()
}

fn world(tag: &str, files: &[&str]) -> BashWorld {
    let w = BashWorld::new(tag);
    let keypair = format!("{:?}\n", (1..=64).collect::<Vec<u8>>());
    for name in files {
        let text = match name.ends_with("-keypair.json") {
            true => keypair.as_str(),
            false => "{}\n",
        };
        std::fs::write(w.proj.join(name), text).unwrap();
    }
    w
}

#[test]
fn the_reason_names_the_key_files_a_pattern_matches() {
    let w = world("kgr-one", &["dev-keypair.json", "a.json", "package.json"]);
    for command in [
        "git diff -- '*.json'",
        "npx prettier --write '*.json'",
        "npx prettier --write *.json",
        "git add *.json",
        "jq . *.json",
    ] {
        for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
            assert_eq!(w.verdict(tier, command), "deny", "{tier:?} {command}");
        }
        let why = reason(&w, command);
        assert!(why.contains("dev-keypair.json"), "{command}: {why}");
        assert!(!why.contains("package.json"), "{command}: {why}");
    }
}

#[test]
fn every_key_file_it_matches_is_named() {
    let w = world(
        "kgr-two",
        &[
            "a-keypair.json",
            "b-keypair.json",
            "c-keypair.json",
            "d-keypair.json",
            "x.json",
        ],
    );
    let why = reason(&w, "git diff -- '*.json'");
    for name in ["a-keypair.json", "b-keypair.json", "c-keypair.json"] {
        assert!(why.contains(name), "{name}: {why}");
    }
    assert!(why.contains("4 protected files"), "{why}");
}

#[test]
fn a_pattern_with_no_key_file_behind_it_is_left_alone() {
    let w = world("kgr-none", &["a.json", "package.json"]);
    for tier in [Tier::Relaxed, Tier::Medium, Tier::High] {
        for command in ["git diff -- '*.json'", "jq . *.json", "git add *.json"] {
            assert_eq!(w.verdict(tier, command), "", "{tier:?} {command}");
        }
    }
}
