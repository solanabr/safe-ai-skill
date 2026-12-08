//! A backslash is a path separator on Windows and in a path with a drive (`C:\`) or UNC
//! (`\\server\share`) prefix; elsewhere it is part of a name, so a search pattern such as
//! `a\|\.claude/projects` is not read as a path. The forms a shell turns into a secret path still
//! deny.

mod common;

use common::{decision_label, Invocation, TempDir, Tier, TEST_HOOKS};
use serde_json::json;

/// Tiers the binary can be run at in this build (Off needs the trusted data dir override).
fn tiers() -> Vec<Tier> {
    let mut all = vec![Tier::Relaxed, Tier::Medium, Tier::High];
    if TEST_HOOKS {
        all.insert(0, Tier::Off);
    }
    all
}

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
        std::fs::create_dir_all(w.proj.join(".git")).unwrap();
        std::fs::write(w.proj.join("notes.md"), "transcripts and memory\n").unwrap();
        std::fs::create_dir_all(w.home.join(".ssh")).unwrap();
        std::fs::write(w.home.join(".ssh/id_rsa"), "k\n").unwrap();
        std::fs::create_dir_all(w.home.join(".claude/projects/-p")).unwrap();
        std::fs::write(w.home.join(".claude/projects/-p/t.jsonl"), "x\n").unwrap();
        w
    }

    fn bash(&self, tier: Tier, command: &str) -> String {
        decision_label(
            &Invocation::new(&["gate-bash-secrets"])
                .plugin_data(self.data.path())
                .home(self.home.path())
                .cwd(self.proj.path())
                .tier(tier)
                .stdin(
                    json!({"hook_event_name":"PreToolUse","tool_name":"Bash",
                           "cwd": self.proj.path(), "tool_input":{"command": command}})
                    .to_string(),
                )
                .run(),
        )
    }
}

#[cfg(not(windows))]
#[test]
fn a_search_pattern_with_backslashes_is_not_a_path() {
    let w = World::new("bs-regex");
    for tier in tiers() {
        for command in [
            r"grep -n -i 'transcript\|\.claude/projects\|memory' notes.md",
            r"grep -n '\.claude/projects' notes.md",
            r"rg -n 'id_rsa\|\.ssh/config' notes.md",
        ] {
            assert_eq!(w.bash(tier, command), "", "{tier:?} {command}");
        }
    }
}

#[test]
fn the_forms_a_shell_turns_into_a_secret_path_still_deny() {
    let w = World::new("bs-deny");
    for tier in tiers() {
        // Off turns the hooks off.
        let deny = if tier == Tier::Off { "" } else { "deny" };
        for command in [
            r"cat ~/.ssh\/id_rsa",
            r"cat ~/.s\sh/id_rsa",
            r"cat ~/.claude\/projects/-p/t.jsonl",
            r"cat 'C:\Users\u\.ssh\id_rsa'",
            r"cat 'C:\Users\u\.claude\projects\-p\t.jsonl'",
            r"cat '\\srv\share\.ssh\id_rsa'",
        ] {
            assert_eq!(w.bash(tier, command), deny, "{tier:?} {command}");
        }
    }
}
