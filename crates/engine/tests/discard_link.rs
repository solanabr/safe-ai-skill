//! A discard over a tracked folder that became a link (`mv src real && ln -s real src`): git reads
//! the files below the link as deleted, and a discard puts a folder where the link was, so the
//! git guard asks at Relaxed. Off stays fully off: the hooks return before any gate runs there,
//! so nothing answers.
//!
//! Driven through the binary as the hooks run it, with the tier stored as the user's choice in a
//! trusted data dir (`test-hooks`).
#![cfg(all(unix, feature = "test-hooks"))]

mod common;

use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use common::{decision_label, Invocation, TempDir, Tier};
use serde_json::json;

/// Run git in `dir` with the empty home `home` and no system config.
fn git(dir: &Path, home: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

/// `path` holding `text`, modified in the past, so that no index entry is racily clean.
fn write_old(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("a parent")).unwrap();
    std::fs::write(path, text).unwrap();
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(100))
        .unwrap();
}

#[test]
fn a_discard_over_a_folder_behind_a_link_asks_at_relaxed_and_says_nothing_at_off() {
    let root = TempDir::outside_home("discard-link");
    let base = std::fs::canonicalize(root.path()).unwrap();
    let (home, data, proj) = (base.join("home"), base.join("data"), base.join("proj"));
    for dir in [&home, &data, &proj] {
        std::fs::create_dir_all(dir).unwrap();
    }
    git(&proj, &home, &["init", "-q", "-b", "main"]);
    write_old(&proj.join("src/lib.rs"), "pub fn x() {}\n");
    write_old(&proj.join("README.md"), "# r\n");
    git(&proj, &home, &["add", "-A"]);
    git(&proj, &home, &["commit", "-q", "-m", "x"]);
    let verdict = |tier: Tier, command: &str| {
        let payload = json!({"hook_event_name": "PreToolUse", "session_id": "s", "cwd": proj,
                             "tool_name": "Bash", "tool_input": {"command": command}});
        let run = Invocation::new(&["gate-bash-secrets"])
            .plugin_data(&data)
            .home(&home)
            .cwd(&proj)
            .tier(tier)
            .stdin(payload.to_string())
            .run();
        decision_label(&run)
    };
    let discards = ["git checkout -- .", "git reset --hard"];
    // A clean tree loses nothing: no opinion at either tier.
    for command in discards {
        for tier in [Tier::Relaxed, Tier::Off] {
            assert_eq!(
                verdict(tier, command),
                "",
                "{command} at {tier:?}, clean tree"
            );
        }
    }
    // The same files, reached through a link: an ask at Relaxed, nothing at Off.
    std::fs::rename(proj.join("src"), proj.join("real")).unwrap();
    std::os::unix::fs::symlink("real", proj.join("src")).unwrap();
    for command in discards {
        assert_eq!(
            verdict(Tier::Relaxed, command),
            "ask",
            "{command} at relaxed"
        );
        assert_eq!(verdict(Tier::Off, command), "", "{command} at off");
    }
}
