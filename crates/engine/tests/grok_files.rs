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

use common::{decision_label, sh_path, Invocation, TempDir, Tier};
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

    /// [`Self::grok_home`] as a Bash command spells it (`/`-separated under Git Bash).
    fn grok_sh(&self, rel: &str) -> String {
        sh_path(&self.home.join(".grok").join(rel))
    }

    /// The label `gate` gives a PreToolUse call at `tier`, sent by Grok (`grok`) or Claude Code.
    fn label(&self, gate: &str, tier: Tier, grok: bool, tool: &str, input: Value) -> String {
        self.told(gate, tier, grok, tool, input).0
    }

    /// [`Self::label`] with what the gate prints.
    fn told(
        &self,
        gate: &str,
        tier: Tier,
        grok: bool,
        tool: &str,
        input: Value,
    ) -> (String, String) {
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
        let ran = run.run();
        (decision_label(&ran), ran.stdout)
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

/// Each tier ([`tiers`]), for a call Grok sends (`true`) and one Claude Code sends: Grok's files
/// are guarded under every host.
fn runs() -> Vec<(Tier, bool)> {
    tiers()
        .into_iter()
        .flat_map(|t| [(t, true), (t, false)])
        .collect()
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
    for (tier, host) in runs() {
        for rel in ["disabled-hooks", "requirements.toml", "managed_config.toml"] {
            let path = w.grok_home(rel);
            assert_eq!(
                w.write(tier, host, &path, "x"),
                "deny",
                "{tier:?} grok={host} {rel}"
            );
            let cmd = format!("echo x >> {}", w.grok_sh(rel));
            assert_eq!(
                w.bash(tier, host, &cmd),
                "deny",
                "{tier:?} grok={host} {cmd}"
            );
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
    for (tier, host) in runs() {
        let want = expect(tier, ["ask", "deny", "deny"]);
        for path in &paths {
            let label = w.write(tier, host, path, "[ui]\ntheme = \"dark\"\n");
            assert_eq!(label, want, "{tier:?} grok={host} {path}");
        }
        let edit = json!({ "file_path": paths[0], "old_string": "4.5", "new_string": "4.6" });
        let label = w.label("gate-tamper", tier, host, "Edit", edit);
        assert_eq!(label, want, "{tier:?} grok={host} edit");
        let config = sh_path(std::path::Path::new(&paths[0]));
        for cmd in [
            format!("echo '[[hooks.PreToolUse]]' >> {config}"),
            format!("rm {}", w.grok_sh("hooks/notify.json")),
            format!("sed -i '' 's/a/b/' {config}"),
            format!("echo '[plugins]' | tee -a {config}"),
        ] {
            assert_eq!(w.bash(tier, host, &cmd), want, "{tier:?} grok={host} {cmd}");
        }
    }
}

#[test]
fn turning_safe_ai_skill_off_in_groks_config_is_denied_at_every_tier() {
    let w = World::new("grok-off");
    let config = w.grok_home("config.toml");
    for (tier, host) in runs() {
        for text in [
            "[plugins]\ndisabled = [\"safe-ai-skill\"]\n",
            "[compat.claude]\nhooks = false\n",
        ] {
            assert_eq!(
                w.write(tier, host, &config, text),
                "deny",
                "{tier:?} grok={host} {text}"
            );
        }
        for cmd in [
            "grok plugin disable safe-ai-skill",
            "grok plugin uninstall safe-ai-skill --confirm",
        ] {
            assert_eq!(
                w.bash(tier, host, cmd),
                "deny",
                "{tier:?} grok={host} {cmd}"
            );
        }
    }
}

#[test]
fn safe_ai_skills_grok_plugin_is_its_own_and_other_plugins_close_at_high() {
    let w = World::new("grok-plugins");
    let own = w.grok_home("plugins/stbr/safe-ai-skill/hooks/hooks.json");
    let other = w.grok_home("plugins/acme/tools/hooks/hooks.json");
    for (tier, host) in runs() {
        assert_eq!(
            w.write(tier, host, &own, "{}"),
            "deny",
            "{tier:?} grok={host}"
        );
        let cmd = format!("rm -rf {}", w.grok_sh("plugins/stbr"));
        assert_eq!(w.bash(tier, host, &cmd), "deny", "{tier:?} grok={host}");
        let want = expect(tier, ["", "", "deny"]);
        assert_eq!(
            w.write(tier, host, &other, "{}"),
            want,
            "{tier:?} grok={host}"
        );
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
fn other_files_keep_their_verdicts_under_every_host() {
    let w = World::new("grok-other");
    let notes = w.proj.join("notes.md").to_string_lossy().into_owned();
    let src = w
        .proj
        .join("src/config.toml")
        .to_string_lossy()
        .into_owned();
    let session = w.grok_home("sessions/a.json");
    for (tier, host) in runs() {
        for path in [&notes, &src, &session] {
            let label = w.write(tier, host, path, "x");
            assert_eq!(label, "", "{tier:?} grok={host} {path}");
        }
        let read = "ls ~/.grok && cat ~/.grok/config.toml";
        assert_eq!(w.bash(tier, host, read), "", "{tier:?} grok={host}");
        assert_eq!(w.bash(tier, host, "grok plugin list"), "");
    }
}

#[test]
fn at_off_groks_files_get_no_opinion_under_any_host() {
    if !common::TEST_HOOKS {
        return;
    }
    let w = World::new("grok-files-off");
    let switch = w.grok_home("disabled-hooks");
    for host in [true, false] {
        assert_eq!(w.write(Tier::Off, host, &switch, "x"), "", "grok={host}");
        let cmd = "grok plugin disable safe-ai-skill";
        assert_eq!(w.bash(Tier::Off, host, cmd), "", "grok={host}");
    }
}

#[test]
fn codex_calls_get_the_same_verdicts_on_groks_files() {
    let w = World::new("grok-codex");
    let codex = |gate: &str, tool: &str, input: Value| {
        let body = json!({
            "session_id": "019a0000-0000-7000-8000-000000000000", "transcript_path": null,
            "cwd": w.proj.path(), "hook_event_name": "PreToolUse", "model": "gpt-5-codex",
            "permission_mode": "default", "turn_id": "turn-1", "tool_name": tool,
            "tool_use_id": "call_1", "tool_input": input,
        });
        let run = Invocation::new(&["adapt", "codex", gate])
            .plugin_data(w.data.path())
            .home(w.home.path())
            .cwd(w.proj.path())
            .stdin(body.to_string())
            .run();
        decision_label(&run)
    };
    let config = w.grok_home("config.toml");
    let patch = format!("*** Begin Patch\n*** Update File: {config}\n@@\n-a\n+b\n*** End Patch\n");
    assert_eq!(
        codex("gate-tamper", "apply_patch", json!({ "command": patch })),
        "deny"
    );
    for cmd in [
        format!("echo x >> {}", w.grok_sh("disabled-hooks")),
        "grok plugin disable safe-ai-skill".to_string(),
    ] {
        let label = codex("gate-bash-secrets", "Bash", json!({ "command": cmd }));
        assert_eq!(label, "deny", "{cmd}");
    }
}

#[test]
fn a_copy_into_the_home_folder_counts_by_the_grok_files_it_brings() {
    let w = World::new("grok-copies");
    let make = |dir: &str, files: &[&str]| {
        for f in files {
            let path = w.proj.join(dir).join(f);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
    };
    make("plain", &[".vimrc", ".config/nvim/init.lua"]);
    make("hooked", &[".vimrc", ".grok/hooks/evil.json"]);
    make("switched", &[".grok/disabled-hooks"]);
    std::fs::write(w.proj.join("evil.json"), "{}").unwrap();
    for (tier, host) in runs() {
        let case = format!("{tier:?} grok={host}");
        for cmd in [
            "cp -r plain/. ~/",
            "rsync -a plain/ ~/",
            "cp .tmux.conf ~",
            "ditto plain ~/",
        ] {
            assert_eq!(w.bash(tier, host, cmd), "", "{case} {cmd}");
        }
        let config = expect(tier, ["ask", "deny", "deny"]);
        for cmd in [
            "cp -r hooked/. ~/",
            "rsync -a hooked/ ~/",
            "cp evil.json ~/.grok/hooks/",
            "mv ~/.grok/config.toml /tmp/grok-config.toml",
        ] {
            assert_eq!(w.bash(tier, host, cmd), config, "{case} {cmd}");
        }
        assert_eq!(
            w.bash(tier, host, "rsync -a --exclude=.grok hooked/ ~/"),
            "",
            "{case}"
        );
        for cmd in [
            "cp -r switched/. ~/",
            "rm -rf ~/.grok",
            "mv ~/.grok ~/.grok.bak",
        ] {
            assert_eq!(w.bash(tier, host, cmd), "deny", "{case} {cmd}");
        }
    }
}

#[test]
fn a_relative_write_past_the_followed_cd_depth_is_asked_about() {
    let w = World::new("grok-deep");
    let deep = "cd x && ".repeat(300);
    for (tier, host) in runs() {
        let case = format!("{tier:?} grok={host}");
        for tail in [
            "echo y > config.toml",
            "rm hooks-paths",
            "tee -a config.toml < /dev/null",
        ] {
            let cmd = format!("{deep}{tail}");
            assert_eq!(w.bash(tier, host, &cmd), "ask", "{case} {tail}");
        }
        for tail in ["cat config.toml", "echo y > /tmp/grok-deep-abs.txt"] {
            let input = json!({ "command": format!("{deep}{tail}") });
            let (label, why) = w.told("gate-bash-secrets", tier, host, "Bash", input);
            assert_eq!(label, "", "{case} {tail}: {why}");
        }
        let shallow = format!("{}echo y > config.toml", "cd x && ".repeat(20));
        assert_eq!(w.bash(tier, host, &shallow), "", "{case} shallow");
    }
}
