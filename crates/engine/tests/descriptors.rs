//! A hook short of file descriptors stops as a crashed one does: exit 71, nothing on stdout, a
//! line on stderr. A file it could not open never reads as one that is not there, and the shim
//! (or the client) answers as for a crash. Where the effective tier is Off, settled one file at a
//! time, it gives no opinion instead. A command a person types runs as before. Unix only: the
//! limit is `ulimit -n`, set by a wrapper that then runs the engine in its place.
#![cfg(unix)]

mod common;

use common::{Invocation, TempDir};
use safe_ai_skill::policy::tier::Tier;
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

/// Run `args` under the wrapper at `limit`, with a throwaway home (the payload's cwd and the
/// process's) and data dir, set up by `setup`.
fn run_with(
    limit: &str,
    args: &[&str],
    setup: impl for<'a> FnOnce(Invocation<'a>) -> Invocation<'a>,
) -> common::Run {
    let dir = TempDir::new("fds-wrapper");
    let home = TempDir::new("fds-home");
    let data = TempDir::new("fds-data");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "not a real key\n").unwrap();
    let wrapper = limited(&dir);
    setup(
        Invocation::new(args)
            .program(&wrapper)
            .env("FD_LIMIT", limit)
            .home(home.path())
            .cwd(home.path())
            .plugin_data(data.path())
            .stdin(key_read(home.path())),
    )
    .run()
}

/// [`run_with`] as it comes.
fn run_at(limit: &str, args: &[&str]) -> common::Run {
    run_with(limit, args, |invocation| invocation)
}

/// Every hook a client runs.
const HOOKS: [&[&str]; 11] = [
    &["gate-read"],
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
];

/// Asserts that `run` stopped as a crashed hook does.
fn assert_stopped(run: &common::Run, what: &str) {
    assert_eq!(run.code, Some(71), "{what}: {}", run.stderr);
    assert_eq!(run.stdout, "", "{what}");
    assert!(
        run.stderr.contains("out of file descriptors"),
        "{what}: {}",
        run.stderr
    );
}

/// One or two spare descriptors (`ulimit -n 4`, `5`) are fewer than a hook needs: at the default
/// tier every hook a client runs stops, and says why.
#[test]
fn hooks_short_of_descriptors_stop_as_crashed_ones() {
    for limit in ["4", "5"] {
        for args in HOOKS {
            assert_stopped(&run_at(limit, args), &format!("{limit} {args:?}"));
        }
    }
}

/// At Off a hook short of descriptors gives no opinion: nothing on stdout and exit 0, with one
/// spare descriptor or two.
#[test]
fn at_off_hooks_short_of_descriptors_give_no_opinion() {
    if !common::TEST_HOOKS {
        return;
    }
    for limit in ["4", "5"] {
        for args in HOOKS {
            let run = run_with(limit, args, |i| i.tier(Tier::Off));
            assert_eq!(run.code, Some(0), "{limit} {args:?}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{limit} {args:?}");
            assert!(
                !run.stderr.contains("out of file descriptors"),
                "{limit} {args:?}: {}",
                run.stderr
            );
        }
    }
}

/// Short of descriptors, Off raised by the project policy's `tier` or by `SAFE_AI_SKILL_TIER` is
/// not Off: the hook stops as a crashed one does.
#[test]
fn short_of_descriptors_a_raised_off_still_stops() {
    if !common::TEST_HOOKS {
        return;
    }
    for limit in ["4", "5"] {
        let run = run_with(limit, &["gate-read"], |i| {
            i.tier(Tier::Off).project_policy("tier: relaxed\n")
        });
        assert_stopped(&run, &format!("{limit} project policy"));
        let run = run_with(limit, &["gate-read"], |i| {
            i.tier(Tier::Off).env("SAFE_AI_SKILL_TIER", "high")
        });
        assert_stopped(&run, &format!("{limit} SAFE_AI_SKILL_TIER"));
    }
}

/// Short of descriptors at Off, a project policy that could not be opened for want of one leaves
/// the tier unsettled, whatever the policy says: the hook stops as a crashed one does.
#[test]
fn short_of_descriptors_an_unopened_policy_leaves_off_unsettled() {
    if !common::TEST_HOOKS {
        return;
    }
    let run = run_with("5", &["gate-read"], |i| {
        i.tier(Tier::Off)
            .project_policy("tier: high\n")
            .env("SAFE_AI_SKILL_TEST_EMFILE", "policy.yaml")
    });
    assert_stopped(&run, "unopened policy");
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
