//! What `doctor`, `status` and a session start say about Grok Build.
//!
//! `doctor` adds a Grok Build part when there is a Grok folder (`$GROK_HOME`, else `~/.grok`):
//! whether safe-ai-skill is enabled for Grok (by `~/.claude/settings.json`, which Grok imports, or
//! `[plugins]` in Grok's `config.toml`) and what Grok does not cover; `status` has the same under
//! `grok`. A session start Grok sends says in one line what is not covered there.

mod common;

use common::{Invocation, Run, TempDir};
use serde_json::{json, Value};

const SCOPE: &str = "safe-ai-skill (Grok Build):";

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        }
    }

    fn with_grok(self, config: &str, claude_settings: Option<Value>) -> World {
        std::fs::create_dir_all(self.home.join(".grok")).unwrap();
        std::fs::write(self.home.join(".grok/config.toml"), config).unwrap();
        if let Some(settings) = claude_settings {
            std::fs::create_dir_all(self.home.join(".claude")).unwrap();
            std::fs::write(
                self.home.join(".claude/settings.json"),
                settings.to_string(),
            )
            .unwrap();
        }
        self
    }

    fn run(&self, args: &[&str], stdin: Option<String>) -> Run {
        let mut inv = Invocation::new(args)
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path());
        if let Some(body) = stdin {
            inv = inv.stdin(body);
        }
        let run = inv.run();
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        run
    }

    fn doctor(&self) -> String {
        self.run(&["doctor"], None).stdout
    }

    fn status_grok(&self) -> Value {
        self.run(&["status"], None).json()["grok"].clone()
    }
}

fn enabled() -> Option<Value> {
    Some(json!({ "enabledPlugins": { "safe-ai-skill@stbr": true } }))
}

#[test]
fn doctor_and_status_say_nothing_of_grok_without_a_grok_folder() {
    let w = World::new("grok-none");
    assert!(!w.doctor().contains("Grok Build"));
    assert_eq!(w.status_grok(), Value::Null);
}

#[test]
fn a_user_scope_install_reaches_grok() {
    let w = World::new("grok-user").with_grok("model = \"grok-4.5\"\n", enabled());
    let doctor = w.doctor();
    assert!(doctor.contains("Grok Build ("), "{doctor}");
    assert!(
        doctor.contains("enabled in ~/.claude/settings.json"),
        "{doctor}"
    );
    assert!(doctor.contains("/import-claude"), "{doctor}");
    assert!(doctor.contains("Not covered under Grok"), "{doctor}");
    assert!(doctor.contains("PermissionRequest"), "{doctor}");
    let status = w.status_grok();
    assert_eq!(status["loads_safe_ai_skill"], true, "{status}");
    assert_eq!(status["enabled_in_claude_settings"], true);
    assert!(status["not_covered"]
        .as_array()
        .is_some_and(|a| !a.is_empty()));
}

#[test]
fn grok_config_decides_over_claude_settings() {
    let off = "[plugins]\ndisabled = [\"safe-ai-skill\"]\n";
    let w = World::new("grok-off").with_grok(off, enabled());
    assert!(w.doctor().contains("Grok runs none of its hooks"));
    assert_eq!(w.status_grok()["loads_safe_ai_skill"], false);

    let on = "[plugins]\nenabled = [\"safe-ai-skill\"]\n";
    let w = World::new("grok-on").with_grok(on, None);
    assert!(w.doctor().contains("`[plugins] enabled`"));
    assert_eq!(w.status_grok()["loads_safe_ai_skill"], true);

    let w = World::new("grok-unset").with_grok("", None);
    assert!(w.doctor().contains("not enabled for Grok"));
    assert_eq!(w.status_grok()["loads_safe_ai_skill"], false);

    let both = json!({ "enabledPlugins": {
        "safe-ai-skill@stbr": true, "safe-ai-skill@safe-ai-skill": false } });
    let w = World::new("grok-false").with_grok("", Some(both));
    assert_eq!(w.status_grok()["loads_safe_ai_skill"], false);
}

/// `doctor` names the Grok version that last ran (Grok writes it to `.metadata_version`; else
/// the file `bin/grok` links to names it) and says what a Grok before 1.0.106 does with a hook
/// that fails: it runs the call (no `failClosed`). Grok 1.0.25, the one on this machine when
/// this was written, is such a Grok.
#[test]
fn doctor_names_the_grok_version_and_says_when_hooks_fail_open() {
    let old = "is older than 1.0.106";
    for (written, linked, want, open) in [
        (
            Some("1.0.25\n"),
            None,
            "Grok 1.0.25 is older than 1.0.106",
            true,
        ),
        (Some("1.0.106"), None, "Grok 1.0.106.", false),
        (Some("2.0.15"), None, "Grok 2.0.15.", false),
        (
            None,
            Some("grok-1.0.62-macos-aarch64"),
            "Grok 1.0.62 is older",
            true,
        ),
        (
            None,
            Some("agent-host-2.0.18-macos-aarch64"),
            "Grok 2.0.18.",
            false,
        ),
        (Some("garbage"), None, "version could not be read", false),
        (None, None, "version could not be read", false),
    ] {
        let w = World::new("grok-version").with_grok("", enabled());
        if let Some(text) = written {
            std::fs::write(w.home.join(".grok/.metadata_version"), text).unwrap();
        }
        #[cfg(unix)]
        if let Some(name) = linked {
            std::fs::create_dir_all(w.home.join(".grok/bin")).unwrap();
            std::os::unix::fs::symlink(
                format!("../downloads/{name}"),
                w.home.join(".grok/bin/grok"),
            )
            .unwrap();
        }
        if linked.is_some() && !cfg!(unix) {
            continue;
        }
        let doctor = w.doctor();
        assert!(doctor.contains(want), "{written:?} {linked:?}: {doctor}");
        assert_eq!(doctor.contains(old), open, "{doctor}");
        if open {
            assert!(doctor.contains("may let its call run"), "{doctor}");
            assert!(doctor.contains("grok update"), "{doctor}");
        }
    }
}

#[test]
fn a_grok_session_start_says_what_grok_does_not_cover() {
    let w = World::new("grok-scope");
    let grok = json!({ "hookEventName": "session_start", "hook_event_name": "SessionStart",
                       "sessionId": "s", "cwd": w.proj.path(), "source": "new" });
    let out = w.run(&["verify", "session"], Some(grok.to_string())).json();
    for field in [
        &out["systemMessage"],
        &out["hookSpecificOutput"]["additionalContext"],
    ] {
        let text = field.as_str().unwrap_or_default();
        assert!(text.contains(SCOPE), "{out}");
        assert!(text.contains("PermissionRequest"), "{out}");
    }
    let claude = json!({ "hook_event_name": "SessionStart", "session_id": "s",
                         "cwd": w.proj.path(), "source": "startup" });
    let run = w.run(&["verify", "session"], Some(claude.to_string()));
    assert!(!run.stdout.contains(SCOPE), "{}", run.stdout);
}

/// Claude Code's sandbox does not wrap Grok's commands: a failed Grok shell call gets no note
/// that the sandbox caused it, where the same Claude Code call does.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn a_failed_grok_shell_call_is_not_blamed_on_claude_codes_sandbox() {
    use common::{SandboxMode, Tier};
    let w = World::new("grok-sandbox");
    std::fs::create_dir_all(w.proj.join(".git")).unwrap();
    std::fs::create_dir_all(w.proj.join(".claude")).unwrap();
    std::fs::write(
        w.proj.join(".claude/settings.json"),
        r#"{"sandbox":{"enabled":true}}"#,
    )
    .unwrap();
    let command = json!({ "command": "npm test; docker ps 2>&1 | head -3" });
    let error = "Exit code 1\nCannot connect to the Docker daemon at unix:///var/run/docker.sock.";
    let claude = json!({
        "session_id": "s", "cwd": w.proj.path(), "hook_event_name": "PostToolUseFailure",
        "tool_name": "Bash", "tool_input": command, "tool_use_id": "t", "error": error,
    });
    let grok = json!({
        "hookEventName": "post_tool_use_failure", "hook_event_name": "PostToolUseFailure",
        "sessionId": "s", "cwd": w.proj.path(), "toolName": "run_terminal_command",
        "toolInput": command, "toolUseId": "t", "error": error,
    });
    let run = |body: &Value| {
        let no_tools = TempDir::new("grok-sandbox-path");
        Invocation::new(&["failure-notice"])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .env("PATH", no_tools.path().to_str().unwrap())
            .env("CLAUDE_PROJECT_DIR", w.proj.path().to_str().unwrap())
            .tier(Tier::Relaxed)
            .sandbox(SandboxMode::On)
            .stdin(body.to_string())
            .run()
            .stdout
    };
    assert!(run(&claude).contains("Sandbox blocked"), "{}", run(&claude));
    assert!(!run(&grok).contains("Sandbox blocked"), "{}", run(&grok));
}
