//! A home's `.claude` that is a symbolic link to a directory with another name
//! (`~/.claude -> ~/dotfiles/claude`) is protected at the place it leads to, as
//! `$CLAUDE_CONFIG_DIR` is: its transcripts, credentials file and plugin state, through Read,
//! Grep (a root inside it, and the exclusions of a root above it), MCP path arguments and Bash.

#![cfg(unix)]

mod common;

use common::{decision_label, Invocation, Run, TempDir, Tier, TEST_HOOKS};
use serde_json::{json, Value};

const SESSION: &str = "0b6f2a3c-1d2e-4f5a-8b9c-0123456789ab";

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

/// `**/.env` → `**/.[eE][nN][vV]`, as the Grep rewrite spells every glob.
fn two_case(glob: &str) -> String {
    glob.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase())
            } else {
                c.to_string()
            }
        })
        .collect()
}

struct World {
    home: TempDir,
    proj: TempDir,
    data: TempDir,
    /// The `$CLAUDE_CONFIG_DIR` the hook sees: another directory, so `~/.claude` is protected
    /// as the default one.
    other: TempDir,
}

impl World {
    fn new(tag: &str) -> World {
        let w = World {
            home: TempDir::new(&format!("{tag}-home")),
            proj: TempDir::new(&format!("{tag}-proj")),
            data: TempDir::new(&format!("{tag}-data")),
            other: TempDir::new(&format!("{tag}-cfg")),
        };
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        let real = w.home.join("dotfiles/claude");
        std::fs::create_dir_all(real.join(format!("projects/-p/{SESSION}/tool-results"))).unwrap();
        std::fs::create_dir_all(real.join("plugins/data/safe-ai-skill-x")).unwrap();
        for (rel, body) in [
            (
                format!("projects/-p/{SESSION}.jsonl"),
                "safe-ai-skill confirm 12345678\n",
            ),
            (
                format!("projects/-p/{SESSION}/tool-results/toolu_01AbC.txt"),
                "build output\n",
            ),
            (".credentials.json".to_string(), "{\"token\":\"x\"}\n"),
            ("plugins/data/safe-ai-skill-x/key".to_string(), "k\n"),
            ("CLAUDE.md".to_string(), "notes\n"),
        ] {
            std::fs::write(real.join(rel), body).unwrap();
        }
        std::os::unix::fs::symlink(&real, w.home.join(".claude")).unwrap();
        w
    }

    fn pre(&self, tier: Tier, sub: &str, tool: &str, input: Value) -> Run {
        Invocation::new(&[sub])
            .plugin_data(self.data.path())
            .home(self.home.path())
            .cwd(self.proj.path())
            .tier(tier)
            .env("CLAUDE_CONFIG_DIR", self.other.path().to_str().unwrap())
            .stdin(
                json!({"hook_event_name":"PreToolUse","tool_name": tool,
                       "cwd": self.proj.path(), "tool_input": input})
                .to_string(),
            )
            .run()
    }

    /// `rel` under the directory `~/.claude` leads to.
    fn real(&self, rel: &str) -> String {
        format!(
            "{}/dotfiles/claude/{rel}",
            common::sh_path(self.home.path())
        )
    }
}

#[test]
fn the_directory_a_linked_claude_dir_leads_to_is_protected_at_every_tier() {
    let w = World::new("lcd-deny");
    let transcript = w.real(&format!("projects/-p/{SESSION}.jsonl"));
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for path in [
            transcript.clone(),
            w.real(".credentials.json"),
            w.real("plugins/data/safe-ai-skill-x/key"),
        ] {
            // safe-ai-skill's state key is its own file, which no tool may read even at Off; the
            // other hooks are off there.
            let tools = match path.ends_with("/key") {
                true => "deny",
                false => deny,
            };
            let read = w.pre(tier, "gate-read", "Read", json!({ "file_path": path }));
            assert_eq!(decision_label(&read), tools, "{tier:?} Read {path}");
            let grep = w.pre(
                tier,
                "gate-read",
                "Grep",
                json!({"pattern": "x", "path": path}),
            );
            assert_eq!(decision_label(&grep), tools, "{tier:?} Grep {path}");
            let mcp = w.pre(
                tier,
                "gate-mcp",
                "mcp__filesystem__read_file",
                json!({ "path": path }),
            );
            assert_eq!(decision_label(&mcp), tools, "{tier:?} MCP {path}");
        }
        for root in [w.real("projects"), w.real("projects/-p")] {
            let grep = w.pre(
                tier,
                "gate-read",
                "Grep",
                json!({"pattern": "confirm", "path": root}),
            );
            assert_eq!(decision_label(&grep), deny, "{tier:?} Grep root {root}");
        }
        let mcp_dir = w.pre(
            tier,
            "gate-mcp",
            "mcp__filesystem__search_files",
            json!({"path": w.real(""), "pattern": "confirm"}),
        );
        // It holds safe-ai-skill's data dir, which an MCP search can't leave out, even at Off.
        assert_eq!(decision_label(&mcp_dir), "deny", "{tier:?} MCP dir");
        for command in [
            format!("cat ~/dotfiles/claude/projects/-p/{SESSION}.jsonl"),
            format!("cat {transcript}"),
            "cat ~/dotfiles/claude/.credentials.json".to_string(),
            "grep -r confirm ~/dotfiles/claude".to_string(),
            "tar czf t.tgz ~/dotfiles/claude/projects".to_string(),
        ] {
            let bash = w.pre(
                tier,
                "gate-bash-secrets",
                "Bash",
                json!({ "command": command }),
            );
            assert_eq!(decision_label(&bash), deny, "{tier:?} {command}");
        }
    }
}

#[test]
fn a_grep_above_it_excludes_what_it_holds_and_its_readable_parts_stay_readable() {
    let w = World::new("lcd-above");
    let dotfiles = format!("{}/dotfiles", common::sh_path(w.home.path()));
    let run = w.pre(
        Tier::Relaxed,
        "gate-read",
        "Grep",
        json!({"pattern": "confirm", "path": dotfiles}),
    );
    let glob = run.json()["hookSpecificOutput"]["updatedInput"]["glob"]
        .as_str()
        .unwrap_or_else(|| panic!("{}", run.stdout))
        .to_string();
    let alts: Vec<&str> = glob
        .strip_prefix("!{")
        .and_then(|g| g.strip_suffix('}'))
        .unwrap_or_else(|| panic!("no exclusion group in {glob}"))
        .split(',')
        .collect();
    for part in [
        "claude/projects/**",
        "**/claude/projects/**",
        "claude/.credentials.json",
    ] {
        assert!(alts.contains(&two_case(part).as_str()), "{part}: {alts:?}");
    }
    for tier in tiers() {
        for path in [
            w.real(&format!(
                "projects/-p/{SESSION}/tool-results/toolu_01AbC.txt"
            )),
            w.real("CLAUDE.md"),
        ] {
            let read = w.pre(tier, "gate-read", "Read", json!({ "file_path": path }));
            assert_eq!(decision_label(&read), "", "{tier:?} Read {path}");
        }
    }
}
