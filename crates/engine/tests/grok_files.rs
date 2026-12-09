//! Grok Build's own files, written by an agent under Grok.
//!
//! The files that turn Grok's hooks off or that an organisation enforces (`disabled-hooks`,
//! `requirements.toml`, `managed_config.toml`) are denied at every tier, as Claude Code's managed
//! settings are; Grok's config (`config.toml`, `hooks-paths`, `sandbox.toml`,
//! `trusted_folders.toml`, a hook file in `hooks/`, in `~/.grok`, `$GROK_HOME` or a project's
//! `.grok/`) asks at Relaxed and is denied from Medium, as a Claude Code settings change that
//! adds what Claude Code runs; text there that turns safe-ai-skill or every hook off is denied at
//! every tier; Grok's `plugins/` is denied at High, safe-ai-skill's own plugin there at every
//! tier. Claude Code calls keep their verdicts.

mod common;

use common::{decision_label, Invocation, TempDir, Tier};
use serde_json::{json, Value};

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
        };
        std::fs::create_dir_all(w.home.join(".grok/hooks")).unwrap();
        std::fs::create_dir_all(w.proj.join(".grok/hooks")).unwrap();
        std::fs::write(w.home.join(".grok/config.toml"), "model = \"grok-4.5\"\n").unwrap();
        std::fs::write(w.home.join(".grok/hooks/notify.json"), "{}").unwrap();
        let own = w.home.join(".grok/plugins/stbr/safe-ai-skill/hooks");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("hooks.json"), "{}").unwrap();
        w
    }

    fn grok_home(&self, rel: &str) -> String {
        self.home
            .join(".grok")
            .join(rel)
            .to_string_lossy()
            .into_owned()
    }

    /// The label `gate` gives a PreToolUse call at `tier`, sent by Grok (`grok`) or Claude Code.
    fn label(&self, gate: &str, tier: Tier, grok: bool, tool: &str, input: Value) -> String {
        let body = if grok {
            json!({
                "hookEventName": "pre_tool_use", "hook_event_name": "PreToolUse",
                "sessionId": "grok-files", "cwd": self.proj.path(),
                "workspaceRoot": self.proj.path(), "permissionMode": "default",
                "toolName": grok_name(tool), "toolInput": input, "toolUseId": "call_1",
                "toolInputTruncated": false,
            })
        } else {
            json!({
                "session_id": "claude-files", "cwd": self.proj.path(),
                "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input,
            })
        };
        let mut run = Invocation::new(&[gate])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .stdin(body.to_string());
        run = match tier {
            Tier::Relaxed => run,
            tier => run.tier(tier),
        };
        decision_label(&run.run())
    }

    fn write(&self, tier: Tier, grok: bool, path: &str, content: &str) -> String {
        let input = json!({ "file_path": path, "content": content });
        self.label("gate-tamper", tier, grok, "Write", input)
    }

    fn bash(&self, tier: Tier, grok: bool, command: &str) -> String {
        let input = json!({ "command": command });
        self.label("gate-bash-secrets", tier, grok, "Bash", input)
    }
}

fn grok_name(claude: &str) -> &str {
    match claude {
        "Bash" => "run_terminal_command",
        "Write" => "write",
        "Edit" => "search_replace",
        other => other,
    }
}

/// The tiers to check; Medium and High need the trusted data dir of `test-hooks`.
fn tiers() -> Vec<Tier> {
    match common::TEST_HOOKS {
        true => vec![Tier::Relaxed, Tier::Medium, Tier::High],
        false => vec![Tier::Relaxed],
    }
}

/// `want` at Relaxed, Medium and High.
fn expect(tier: Tier, want: [&str; 3]) -> &str {
    match tier {
        Tier::Relaxed => want[0],
        Tier::Medium => want[1],
        _ => want[2],
    }
}

#[test]
fn groks_hook_switches_are_denied_at_every_tier() {
    let w = World::new("grok-switch");
    for tier in tiers() {
        for rel in ["disabled-hooks", "requirements.toml", "managed_config.toml"] {
            let path = w.grok_home(rel);
            assert_eq!(w.write(tier, true, &path, "x"), "deny", "{tier:?} {rel}");
            let cmd = format!("echo x >> {path}");
            assert_eq!(w.bash(tier, true, &cmd), "deny", "{tier:?} {cmd}");
        }
    }
}

#[test]
fn groks_config_asks_at_relaxed_and_is_denied_from_medium() {
    let w = World::new("grok-config");
    let proj = |rel: &str| {
        w.proj
            .join(".grok")
            .join(rel)
            .to_string_lossy()
            .into_owned()
    };
    let paths = [
        w.grok_home("config.toml"),
        w.grok_home("hooks-paths"),
        w.grok_home("sandbox.toml"),
        w.grok_home("trusted_folders.toml"),
        w.grok_home("hooks/guard.json"),
        proj("config.toml"),
        proj("sandbox.toml"),
        proj("hooks/guard.json"),
    ];
    for tier in tiers() {
        let want = expect(tier, ["ask", "deny", "deny"]);
        for path in &paths {
            let label = w.write(tier, true, path, "[ui]\ntheme = \"dark\"\n");
            assert_eq!(label, want, "{tier:?} {path}");
        }
        let edit = json!({ "file_path": paths[0], "old_string": "4.5", "new_string": "4.6" });
        let label = w.label("gate-tamper", tier, true, "Edit", edit);
        assert_eq!(label, want, "{tier:?} edit");
        for cmd in [
            format!("echo '[[hooks.PreToolUse]]' >> {}", paths[0]),
            format!("rm {}", w.grok_home("hooks/notify.json")),
            format!("sed -i '' 's/a/b/' {}", paths[0]),
            format!("echo '[plugins]' | tee -a {}", paths[0]),
        ] {
            assert_eq!(w.bash(tier, true, &cmd), want, "{tier:?} {cmd}");
        }
    }
}

#[test]
fn turning_safe_ai_skill_off_in_groks_config_is_denied_at_every_tier() {
    let w = World::new("grok-off");
    let config = w.grok_home("config.toml");
    for tier in tiers() {
        for text in [
            "[plugins]\ndisabled = [\"safe-ai-skill\"]\n",
            "[compat.claude]\nhooks = false\n",
        ] {
            assert_eq!(
                w.write(tier, true, &config, text),
                "deny",
                "{tier:?} {text}"
            );
        }
        for cmd in [
            "grok plugin disable safe-ai-skill",
            "grok plugin uninstall safe-ai-skill --confirm",
        ] {
            assert_eq!(w.bash(tier, true, cmd), "deny", "{tier:?} {cmd}");
        }
    }
}

#[test]
fn safe_ai_skills_grok_plugin_is_its_own_and_other_plugins_close_at_high() {
    let w = World::new("grok-plugins");
    let own = w.grok_home("plugins/stbr/safe-ai-skill/hooks/hooks.json");
    let other = w.grok_home("plugins/acme/tools/hooks/hooks.json");
    for tier in tiers() {
        assert_eq!(w.write(tier, true, &own, "{}"), "deny", "{tier:?}");
        let cmd = format!("rm -rf {}", w.grok_home("plugins/stbr"));
        assert_eq!(w.bash(tier, true, &cmd), "deny", "{tier:?}");
        let want = expect(tier, ["", "", "deny"]);
        assert_eq!(w.write(tier, true, &other, "{}"), want, "{tier:?}");
    }
}

#[test]
fn grok_home_from_the_environment_counts_too() {
    let w = World::new("grok-env-home");
    let alt = TempDir::new("grok-alt-home");
    let path = alt.join("disabled-hooks").to_string_lossy().into_owned();
    let input = json!({ "file_path": path, "content": "x" });
    let body = json!({
        "hookEventName": "pre_tool_use", "sessionId": "s", "cwd": w.proj.path(),
        "toolName": "write", "toolInput": input, "toolInputTruncated": false,
    });
    let run = Invocation::new(&["gate-tamper"])
        .plugin_data(w.data.path())
        .home(w.home.path())
        .cwd(w.proj.path())
        .env("GROK_HOME", alt.path().to_str().unwrap())
        .stdin(body.to_string())
        .run();
    assert_eq!(decision_label(&run), "deny");
}

#[test]
fn other_files_and_claude_code_calls_keep_their_verdicts() {
    let w = World::new("grok-other");
    let notes = w.proj.join("notes.md").to_string_lossy().into_owned();
    let src = w
        .proj
        .join("src/config.toml")
        .to_string_lossy()
        .into_owned();
    let session = w.grok_home("sessions/a.json");
    for tier in tiers() {
        for path in [&notes, &src, &session] {
            assert_eq!(w.write(tier, true, path, "x"), "", "{tier:?} {path}");
        }
        assert_eq!(
            w.bash(tier, true, "ls ~/.grok && cat ~/.grok/config.toml"),
            ""
        );
        assert_eq!(w.bash(tier, true, "grok plugin list"), "");
        // Under Claude Code, Grok's files are not this gate's business.
        let config = w.grok_home("config.toml");
        assert_eq!(w.write(tier, false, &config, "x"), "", "{tier:?}");
        let cmd = format!("echo x >> {}", w.grok_home("disabled-hooks"));
        assert_eq!(w.bash(tier, false, &cmd), "", "{tier:?}");
    }
}
