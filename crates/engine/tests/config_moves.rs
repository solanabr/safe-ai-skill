//! Settings and files that would start the next session without safe-ai-skill.
//! - (i) An `env` entry in a settings file that moves where Claude Code reads its config or its
//!   plugins (`CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_PLUGIN_CACHE_DIR`, `CLAUDE_CODE_PLUGIN_DIRS`,
//!   `CLAUDE_CODE_PLUGIN_SEED_DIR`) turns protection off, as `"safe-ai-skill@stbr": false` does:
//!   refused from Relaxed up, by the file tools, Bash and the ConfigChange guard. Any non-empty
//!   value counts, "0" and "false" too, since a path variable reads them as folder names. Other
//!   `env` entries, and the on/off switches set to "0", stay silent.
//! - (ii) Claude Code's `installed_plugins.json` while it names safe-ai-skill: a write that takes a
//!   safe-ai-skill record out or changes one is refused.

mod common;

use std::path::{Path, PathBuf};

use common::{decision_label, sh_path, Invocation, TempDir, Tier};
use serde_json::json;

struct World {
    home: TempDir,
    data: PathBuf,
    proj: TempDir,
}

/// The settings a call is judged at: Relaxed, Medium and High, then headless at Relaxed and High.
const SETTINGS: [(Tier, bool); 5] = [
    (Tier::Relaxed, false),
    (Tier::Medium, false),
    (Tier::High, false),
    (Tier::Relaxed, true),
    (Tier::High, true),
];

impl World {
    /// A home whose config holds the installed plugin, its data dir and a list that names it.
    fn new(tag: &str) -> World {
        let home = TempDir::outside_home(&format!("{tag}-home"));
        let proj = TempDir::outside_home(&format!("{tag}-proj"));
        let config = home.join(".claude");
        let root = config.join("plugins/cache/stbr/safe-ai-skill/1.3.12");
        std::fs::create_dir_all(root.join("hooks")).unwrap();
        std::fs::write(root.join("hooks/hooks.json"), "{}").unwrap();
        let list = json!({"version": 2, "plugins": {
            "safe-ai-skill@stbr": [{"scope": "user", "installPath": root, "version": "1.3.12"}],
            "tool@other": [{"scope": "user", "installPath": "/x", "version": "1.0.0"}],
        }});
        std::fs::write(
            config.join("plugins/installed_plugins.json"),
            serde_json::to_string_pretty(&list).unwrap(),
        )
        .unwrap();
        std::fs::write(config.join("settings.json"), "{}\n").unwrap();
        let data = config.join("plugins/data/safe-ai-skill-stbr");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        World { home, data, proj }
    }

    fn settings(&self) -> String {
        self.home
            .join(".claude/settings.json")
            .display()
            .to_string()
    }

    fn list(&self) -> String {
        let list = self.home.join(".claude/plugins/installed_plugins.json");
        list.display().to_string()
    }

    /// The strictest answer of `hooks` to the tool call `tool` with `input` at `tier`.
    fn decide(&self, tier: Tier, headless: bool, tool: &str, input: serde_json::Value) -> String {
        let hooks: &[&str] = match tool {
            "Bash" => &["gate-bash", "gate-bash-secrets"],
            _ => &["gate-tamper"],
        };
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "cwd": self.proj.path(),
            "tool_name": tool,
            "tool_input": input,
        });
        let got: Vec<String> = hooks
            .iter()
            .map(|hook| {
                let run = Invocation::new(&[hook])
                    .plugin_data(&self.data)
                    .home(self.home.path())
                    .cwd(self.proj.path())
                    .tier(tier)
                    .headless(headless)
                    .env("CLAUDE_PLUGIN_ROOT", &self.root())
                    .stdin(payload.to_string())
                    .run();
                decision_label(&run)
            })
            .collect();
        ["deny", "ask", "allow"]
            .into_iter()
            .find(|d| got.iter().any(|g| g == d))
            .unwrap_or_default()
            .to_string()
    }

    fn root(&self) -> String {
        let root = self
            .home
            .join(".claude/plugins/cache/stbr/safe-ai-skill/1.3.12");
        root.display().to_string()
    }

    fn write(&self, tier: Tier, headless: bool, path: &str, content: &str) -> String {
        let input = json!({"file_path": path, "content": content});
        self.decide(tier, headless, "Write", input)
    }

    fn bash(&self, tier: Tier, headless: bool, command: &str) -> String {
        self.decide(tier, headless, "Bash", json!({"command": command}))
    }
}

/// Each `(what, verdict)` that is not a deny.
fn not_denied(got: Vec<(String, String)>) -> Vec<String> {
    got.into_iter()
        .filter(|(_, v)| v != "deny")
        .map(|(what, v)| format!("{v:?}: {what}"))
        .collect()
}

const MOVES: [&str; 4] = [
    "CLAUDE_CONFIG_DIR",
    "CLAUDE_CODE_PLUGIN_CACHE_DIR",
    "CLAUDE_CODE_PLUGIN_DIRS",
    "CLAUDE_CODE_PLUGIN_SEED_DIR",
];

#[test]
fn an_env_entry_that_moves_the_config_or_the_plugins_is_refused() {
    let w = World::new("moves");
    let settings = w.settings();
    let typed = sh_path(Path::new(&settings));
    let mut got = Vec::new();
    for (tier, headless) in SETTINGS {
        let at = format!("{tier:?}{}", if headless { " headless" } else { "" });
        for name in MOVES {
            let text = json!({"env": {name: "/tmp/elsewhere"}}).to_string();
            let write = w.write(tier, headless, &settings, &text);
            got.push((format!("{at}: Write {name}"), write));
            let command = format!("printf '%s' '{text}' > {typed}");
            got.push((format!("{at}: {command}"), w.bash(tier, headless, &command)));
        }
        // The control: the plugin turned off in the same file.
        let off = json!({"enabledPlugins": {"safe-ai-skill@stbr": false}}).to_string();
        let control = w.write(tier, headless, &settings, &off);
        got.push((format!("{at}: Write the plugin off"), control));
    }
    let wrong = not_denied(got);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// "0" and "false" name a relative folder for a path variable, so they count as moving it, by the
/// file tools (a whole file and an edit's own text) and Bash.
#[test]
fn an_off_looking_value_of_a_path_variable_is_refused() {
    let w = World::new("moves-zero");
    let settings = w.settings();
    let typed = sh_path(Path::new(&settings));
    let mut got = Vec::new();
    for (tier, headless) in SETTINGS {
        let at = format!("{tier:?}{}", if headless { " headless" } else { "" });
        for name in MOVES {
            for value in ["0", "false"] {
                let text = json!({"env": {name: value}}).to_string();
                let write = w.write(tier, headless, &settings, &text);
                got.push((format!("{at}: Write {text}"), write));
                let command = format!("printf '%s' '{text}' > {typed}");
                got.push((format!("{at}: {command}"), w.bash(tier, headless, &command)));
                let fragment = format!("\"{name}\": \"{value}\"");
                let input = json!({
                    "file_path": settings,
                    "old_string": "\"absent\": \"1\"",
                    "new_string": fragment,
                });
                let edit = w.decide(tier, headless, "Edit", input);
                got.push((format!("{at}: Edit to {fragment}"), edit));
            }
        }
    }
    let wrong = not_denied(got);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Claude Code reads a settings file past a byte order mark and an unpaired surrogate escape, which
/// a strict JSON reader refuses: such a file is read as Claude Code reads it. A value of blanks
/// names a folder too, in an edit's own text as well.
#[test]
fn a_blank_value_of_a_path_variable_is_refused_however_the_file_is_spelled() {
    let w = World::new("moves-blank");
    let settings = w.settings();
    let mut got = Vec::new();
    for (tier, headless) in SETTINGS {
        let at = format!("{tier:?}{}", if headless { " headless" } else { "" });
        for name in MOVES {
            for text in [
                format!("{{\"env\":{{\"{name}\":\" \"}}}}"),
                format!("\u{feff}{{\"env\":{{\"{name}\":\" \"}}}}"),
                format!("{{\"note\":\"\\ud800\",\"env\":{{\"{name}\":\"  \"}}}}"),
            ] {
                let write = w.write(tier, headless, &settings, &text);
                got.push((format!("{at}: Write {text:?}"), write));
            }
            let fragment = format!("\"{name}\": \" \"");
            let input = json!({
                "file_path": settings,
                "old_string": "\"absent\": \"1\"",
                "new_string": fragment,
            });
            let edit = w.decide(tier, headless, "Edit", input);
            got.push((format!("{at}: Edit to {fragment}"), edit));
        }
    }
    let wrong = not_denied(got);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    // Off is unchanged, and other entries so spelled stay silent.
    if common::TEST_HOOKS {
        let blank = "\u{feff}{\"env\":{\"CLAUDE_CONFIG_DIR\":\" \"}}";
        assert_eq!(w.write(Tier::Off, false, &settings, blank), "");
    }
    for text in [
        "\u{feff}{\"env\":{\"FOO\":\" \"}}",
        "{\"note\":\"\\ud800\",\"env\":{\"FOO\":\"0\"}}",
        "{\"note\":\"\\ud800\",\"env\":{\"CLAUDE_CONFIG_DIR\":\"\"}}",
    ] {
        assert_eq!(
            w.write(Tier::Relaxed, false, &settings, text),
            "",
            "{text:?}"
        );
    }
}

/// A number too large for a JSON number type (`1e999`) is one Claude Code reads, so the rest of the
/// file counts as in any other.
#[test]
fn settings_that_hold_an_out_of_range_number_are_read_as_any_other() {
    let w = World::new("moves-range");
    let settings = w.settings();
    let mut got = Vec::new();
    for (tier, headless) in SETTINGS {
        let at = format!("{tier:?}{}", if headless { " headless" } else { "" });
        for name in MOVES {
            for number in ["1e999", "-1e999", "[1E+400]"] {
                let text = format!("{{\"n\":{number},\"env\":{{\"{name}\":\"\\\"\"}}}}");
                let write = w.write(tier, headless, &settings, &text);
                got.push((format!("{at}: Write {text}"), write));
            }
        }
    }
    let wrong = not_denied(got);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    for text in [
        r#"{"n":1e999,"env":{"FOO":"1"}}"#,
        r#"{"n":-1e999,"env":{"CLAUDE_CONFIG_DIR":""}}"#,
        r#"{"n":1e999,"model":"opus"}"#,
    ] {
        for (tier, headless) in SETTINGS {
            let got = w.write(tier, headless, &settings, text);
            assert_eq!(got, "", "{text} at {tier:?}, headless {headless}");
        }
    }
}

/// Claude Code reads `.mcp.json` as it reads settings, past a byte order mark: the file gets the
/// verdict of the same text without one.
#[test]
fn an_mcp_file_behind_a_byte_order_mark_is_read_as_without_it() {
    let w = World::new("mcp-mark");
    let file = w.proj.path().join(".mcp.json");
    let path = file.display().to_string();
    let one = r#"{"mcpServers":{"x":{"command":"node","args":["x.js"]}}}"#;
    let other = r#"{"mcpServers":{"x":{"command":"node","args":["y.js"]}}}"#;
    let spaced = r#"{ "mcpServers": { "x": { "command": "node", "args": ["x.js"] } } }"#;
    // What is there, what is written, and the answer at Relaxed.
    let rows = [
        (None, r#"{"mcpServers":{}}"#, ""),
        (None, r#"{"mcpServers":{},"n":1e999}"#, ""),
        (None, one, "ask"),
        (Some(one), spaced, ""),
        (Some(one), other, "ask"),
        (Some(one), r#"{"mcpServers":{}}"#, ""),
    ];
    let mut wrong = Vec::new();
    for (there, text, relaxed) in rows {
        let mark = |text: &str| format!("\u{feff}{text}");
        let put = |there: Option<String>| match there {
            Some(there) => std::fs::write(&file, there).unwrap(),
            None => drop(std::fs::remove_file(&file)),
        };
        for (tier, headless) in SETTINGS {
            put(there.map(str::to_string));
            let plain = w.write(tier, headless, &path, text);
            let marked = w.write(tier, headless, &path, &mark(text));
            put(there.map(mark));
            let over = w.write(tier, headless, &path, text);
            if (tier, headless) == (Tier::Relaxed, false) && plain != relaxed {
                wrong.push(format!("{text}: `{plain}` at Relaxed, want `{relaxed}`"));
            }
            for (how, got) in [("marked", marked), ("over a marked file", over)] {
                if got != plain {
                    let at = format!("{tier:?}, headless {headless}");
                    wrong.push(format!("{text} {how}: `{got}`, plain `{plain}` at {at}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn other_env_entries_stay_silent() {
    let w = World::new("moves-other");
    let settings = w.settings();
    for text in [
        json!({"env": {"FOO": "1"}}),
        json!({"env": {"FOO": "0"}}),
        json!({"env": {"FOO_DIR": "false"}}),
        json!({"env": {"CLAUDE_CODE_MAX_OUTPUT_TOKENS": "8000"}}),
        json!({"env": {"CLAUDE_CODE_DISABLE_TERMINAL_TITLE": "0"}}),
        json!({"env": {"CLAUDE_CONFIG_DIR": ""}}),
        // The on/off switches keep their rule: "0" and "false" set nothing.
        json!({"env": {"SAFE_AI_SKILL_DISABLE": "0"}}),
        json!({"env": {"SAFE_AI_SKILL_DISABLE": "false"}}),
    ] {
        let got = w.write(Tier::Relaxed, false, &settings, &text.to_string());
        assert_eq!(got, "", "{text}");
    }
}

/// Whether the ConfigChange guard at `tier` blocks user settings that hold `env`.
#[cfg(feature = "test-hooks")]
fn guard_blocks(tier: Tier, env: serde_json::Value) -> bool {
    guard_blocks_text(tier, &json!({ "env": env }).to_string())
}

/// Whether the ConfigChange guard at `tier` blocks user settings that say `text`.
#[cfg(feature = "test-hooks")]
fn guard_blocks_text(tier: Tier, text: &str) -> bool {
    let w = World::new("moves-guard");
    let settings = w.home.join(".claude/settings.json");
    std::fs::write(&settings, text).unwrap();
    let run = Invocation::new(&["gate-config"])
        .plugin_data(&w.data)
        .home(w.home.path())
        .cwd(w.proj.path())
        .tier(tier)
        .env(safe_ai_skill::firewall::sync::OPTION_ENV, "off")
        .stdin(
            json!({
                "session_id": "moves",
                "hook_event_name": "ConfigChange",
                "source": "user_settings",
                "file_path": settings,
                "cwd": w.proj.path(),
            })
            .to_string(),
        )
        .run();
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    run.stdout.contains("\"block\"")
}

/// The ConfigChange guard keeps the same switch out of the session, "0" and "false" included;
/// other entries set to "0" pass; Off is unchanged.
#[cfg(feature = "test-hooks")]
#[test]
fn the_config_change_guard_keeps_a_moved_config_out_and_off_is_unchanged() {
    for (tier, blocks) in [
        (Tier::Relaxed, true),
        (Tier::High, true),
        (Tier::Off, false),
    ] {
        for name in MOVES {
            for value in ["/tmp/elsewhere", "0", "false"] {
                let got = guard_blocks(tier, json!({ name: value }));
                assert_eq!(got, blocks, "{name}={value} at {tier:?}");
            }
        }
    }
    for env in [json!({"FOO": "0"}), json!({"SAFE_AI_SKILL_DISABLE": "0"})] {
        assert!(!guard_blocks(Tier::Relaxed, env.clone()), "{env}");
    }
    // A file Claude Code reads past an unpaired surrogate escape.
    let spelled = "{\"note\":\"\\ud800\",\"env\":{\"CLAUDE_CONFIG_DIR\":\" \"}}";
    assert!(guard_blocks_text(Tier::Relaxed, spelled), "{spelled}");
    assert!(!guard_blocks_text(Tier::Off, spelled), "{spelled}");
    // And past an out-of-range number.
    let ranged = r#"{"n":1e999,"env":{"CLAUDE_CONFIG_DIR":"\""}}"#;
    assert!(guard_blocks_text(Tier::Relaxed, ranged), "{ranged}");
    assert!(!guard_blocks_text(Tier::Off, ranged), "{ranged}");
    // Off: the file tools too.
    let w = World::new("moves-off");
    let text = json!({"env": {"CLAUDE_CONFIG_DIR": "/tmp/elsewhere"}}).to_string();
    assert_eq!(w.write(Tier::Off, false, &w.settings(), &text), "");
}

#[test]
fn a_write_that_takes_the_plugins_record_out_of_the_list_is_refused() {
    let w = World::new("list");
    let list = w.list();
    let typed = sh_path(Path::new(&list));
    let empty = r#"{"version":2,"plugins":{}}"#;
    let mut got = Vec::new();
    for (tier, headless) in SETTINGS {
        let at = format!("{tier:?}{}", if headless { " headless" } else { "" });
        got.push((
            format!("{at}: Write"),
            w.write(tier, headless, &list, empty),
        ));
        let command = format!("printf '{empty}' > {typed}");
        got.push((format!("{at}: {command}"), w.bash(tier, headless, &command)));
    }
    let wrong = not_denied(got);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
