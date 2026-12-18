//! A `git stash` in a project with a `.safe-ai-skill/policy.yaml`, run while the hook's own
//! environment points git at another repository (`GIT_DIR`): what it does to the policy is not read
//! from the project's repository, so it asks. A `GIT_` variable that moves git nowhere changes
//! nothing.
//!
//! Commands are only ever fed to the hook as strings.

mod common;

use std::process::Command;

use common::{decision_label, Invocation, TempDir, Tier};

/// A git repository with a committed policy, in a home of its own.
fn project(home: &TempDir, proj: &TempDir) {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .current_dir(proj.path())
            .env("HOME", home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("run git");
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    std::fs::create_dir_all(proj.join(".safe-ai-skill")).unwrap();
    std::fs::write(
        proj.join(".safe-ai-skill/policy.yaml"),
        "network:\n  mainnet: deny\n",
    )
    .unwrap();
    std::fs::write(proj.join("README.md"), "# r\n").unwrap();
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);
}

#[test]
fn a_stash_with_git_pointed_elsewhere_by_the_hook_environment_asks() {
    let (home, proj, data) = (
        TempDir::new("stash-env-home"),
        TempDir::new("stash-env-proj"),
        TempDir::new("stash-env-data"),
    );
    project(&home, &proj);
    let other = proj.join("../elsewhere/.git").display().to_string();
    let judge = |command: &str, env: Option<(&str, &str)>| {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "cwd": proj.path(),
            "tool_name": "Bash",
            "tool_input": { "command": command },
        });
        let mut call = Invocation::new(&["gate-bash-secrets"])
            .plugin_data(data.path())
            .home(home.path())
            .tier(Tier::Relaxed)
            .stdin(input.to_string());
        if let Some((key, value)) = env {
            call = call.env(key, value);
        }
        decision_label(&call.run())
    };
    // The project's own repository: the policy stays as it is.
    for command in [
        "git stash",
        "GIT_AUTHOR_NAME=x git stash",
        "GIT_TRACE=1 git stash push -m wip",
    ] {
        assert_eq!(judge(command, None), "", "{command}");
        assert_eq!(
            judge(command, Some(("GIT_AUTHOR_NAME", "x"))),
            "",
            "{command}"
        );
    }
    // Another one, named on the line or in the hook's environment.
    assert_eq!(judge(&format!("GIT_DIR={other} git stash"), None), "ask");
    for (key, value) in [
        ("GIT_DIR", other.as_str()),
        ("GIT_WORK_TREE", "/tmp"),
        ("GIT_INDEX_FILE", "/tmp/index"),
    ] {
        assert_eq!(judge("git stash", Some((key, value))), "ask", "{key}");
    }
}
