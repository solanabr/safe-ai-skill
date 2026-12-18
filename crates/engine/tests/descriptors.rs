//! A hook short of file descriptors stops as a crashed one does: exit 71, nothing on stdout, a
//! line on stderr. A file it could not open never reads as one that is not there, and the shim
//! (or the client) answers as for a crash. A command a person types runs as before. Unix only:
//! the limit is `ulimit -n`, set by a wrapper that then runs the engine in its place.
#![cfg(unix)]

mod common;

use common::{Invocation, TempDir};
use std::path::{Path, PathBuf};

/// A script that runs the engine under `ulimit -n $FD_LIMIT`.
fn limited(dir: &TempDir) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("limited.sh");
    let body = format!(
        "#!/bin/sh\nulimit -n \"$FD_LIMIT\" || exit 99\nexec '{}' \"$@\"\n",
        common::bin()
    );
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A Read of the home's SSH key, denied at every tier.
fn key_read(home: &Path) -> String {
    serde_json::json!({
        "session_id": "it-descriptors",
        "cwd": home.to_str().unwrap(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": { "file_path": home.join(".ssh/id_ed25519").to_str().unwrap() }
    })
    .to_string()
}

/// Run `args` under the wrapper at `limit`, with a throwaway home and data dir.
fn run_at(limit: &str, args: &[&str]) -> common::Run {
    let dir = TempDir::new("fds-wrapper");
    let home = TempDir::new("fds-home");
    let data = TempDir::new("fds-data");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "not a real key\n").unwrap();
    let wrapper = limited(&dir);
    Invocation::new(args)
        .program(&wrapper)
        .env("FD_LIMIT", limit)
        .home(home.path())
        .plugin_data(data.path())
        .stdin(key_read(home.path()))
        .run()
}

/// Two spare descriptors (`ulimit -n 5`) are fewer than a hook needs: every hook a client runs
/// stops before it reads anything, and says why.
#[test]
fn hooks_short_of_descriptors_stop_as_crashed_ones() {
    for args in [
        &["gate-read"][..],
        &["gate-bash"],
        &["gate-bash-secrets"],
        &["gate-permission"],
        &["gate-prompt-expansion", "expansion"],
        &["redact"],
        &["prompt-guard"],
        &["session-end"],
        &["verify", "session"],
        &["adapt", "codex", "gate-bash"],
        &["adapt", "opencode", "gate-read"],
    ] {
        let run = run_at("5", args);
        assert_eq!(run.code, Some(71), "{args:?}: {}", run.stderr);
        assert_eq!(run.stdout, "", "{args:?}");
        assert!(
            run.stderr.contains("out of file descriptors"),
            "{args:?}: {}",
            run.stderr
        );
    }
}

/// Three spare (`ulimit -n 6`) are enough: the gate answers.
#[test]
fn with_descriptors_to_spare_the_gate_answers() {
    let run = run_at("6", &["gate-read"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(
        common::permission_decision(&run.json()).as_deref(),
        Some("deny"),
        "{}",
        run.stdout
    );
}

/// A command a person types is not a hook: it runs short of descriptors as before.
#[test]
fn a_command_runs_short_of_descriptors_as_before() {
    let run = run_at("5", &["--version"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stdout.starts_with("safe-ai-skill "), "{}", run.stdout);
}
